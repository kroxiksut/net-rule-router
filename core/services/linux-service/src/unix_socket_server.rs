//! AF_UNIX IPC server — the Linux analog of
//! `windows-service/named_pipe_server.rs`.
//!
//! ## Why this is much simpler than the Windows pipe server
//!
//! A `UnixStream` is already `Read + Write + Send`, so — unlike the Windows
//! named pipe, which needs `FILE_FLAG_OVERLAPPED` + a `PipeIo` adapter + a
//! reader sub-thread to avoid kernel I/O-lock serialisation — the same generic
//! wire codec (`nrr_shared::ipc_wire`) reads and writes the socket directly.
//! The client side (`nrr-ipc-client::client_unix`) already proved this; this is
//! its server mirror.
//!
//! ## Model vs the Windows server (honest inversions)
//!
//! - **No exe-basename whitelist / no per-connection reject.** The Windows pipe
//!   accepts only the product's own executables; on Linux the connecting exe is not
//!   part of the peer credential, and there is no directory gate either: the
//!   daemon is root and its clients are ordinary users, so a `0700` runtime
//!   directory would lock out every client the product has. Any local user may
//!   reach the socket. That is not authority - identity is SO_PEERCRED
//!   (`unix:uid:<n>`), the rules a caller can touch are their own principal's,
//!   and privileged operations go through polkit.
//!   `peer_cred::classify_unix_client` resolves identity but never rejects on
//!   an exe basis.
//! - **Client profile comes from the program, not from the client.** The
//!   Windows server derives `IpcClientProfile` from the peer's exe basename;
//!   here the same answer comes from `/proc/<pid>/exe` for the pid
//!   `SO_PEERCRED` captured at connect. A program we cannot name gets the most
//!   restricted profile, and the caller's own handshake can only narrow it
//!   further. Authorization that matters still flows through
//!   `caller_principal` (`unix:uid:<n>`), `caller_is_elevated` (`uid == 0`)
//!   and — for privileged operations from an ordinary user — polkit, which the
//!   router consults using the pid captured here. Never for `nrr-tui`: a
//!   terminal is not prompted, so it does privileged work only as root.
//!
//! ## Shutdown
//!
//! `accept_one` blocks on `UnixListener::accept`. `request_shutdown` flips the
//! flag and wakes the blocked accept by self-connecting to the socket (the same
//! technique the Windows server uses via `CreateFileW`). The tick then re-checks
//! the flag and returns `ShutdownRequested`. Workers read the same flag between
//! requests, so connected clients are drained rather than waited out.
//!
//! ## Push delivery
//!
//! A subscribed client is owed events it never asked for again, so the worker
//! cannot sit in a blocking read. `try_clone` gives the reader its own fd: a
//! sub-thread does blocking reads and forwards frames over an mpsc, and the main
//! loop alternates between dispatching what arrives and draining the `EventBus`
//! (`nrr_service_runtime::ipc_push`). Read timeouts would be simpler and wrong —
//! one expiring mid-frame loses the bytes already consumed and desynchronises
//! the stream.

#![cfg(target_os = "linux")]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nrr_platform_linux::daemon_lock::DaemonLock;
use nrr_platform_linux::peer_cred::classify_unix_client;
use nrr_service_runtime::connection_slot::PerPrincipalSlots;
use nrr_service_runtime::ipc_inbound::{
    read_request_within, write_response, InboundFrame, FRAME_READ_DEADLINE,
};
use nrr_service_runtime::ipc_push::{
    adopt_subscription, flush_push_frames, SubscriptionChange, PUSH_BATCH_SIZE,
    PUSH_SAFETY_INTERVAL,
};
use nrr_service_runtime::{
    AcceptError, AcceptErrorCategory, AcceptOutcome, CallerProcess, EventBus, IpcAcceptor,
    IpcBindError, IpcError, IpcErrorCode, IpcRequestContext, IpcRequestEnvelope,
    IpcResponseEnvelope, IpcRouter, IpcServer, PushWaker, UserPrincipal,
};
use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::ipc_wire::write_frame;

/// Canonical socket path — the cross-OS endpoint SSOT resolves to the Unix
/// socket form here (`/run/netrulerouter/service-v1.sock`), so server and client
/// can never drift.
pub const SOCKET_PATH: &str = nrr_shared::ipc_transport::SERVICE_ENDPOINT_ADDRESS;

/// Hard limit on concurrent connections (matches the Windows server).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;

/// What an accepted caller may ask for when the program behind the connection
/// cannot be named. The most restricted profile on purpose: a client the
/// service cannot identify is not handed the full surface on the strength of
/// its own word.
const UNKNOWN_CLIENT_PROFILE: IpcClientProfile = IpcClientProfile::AdminConsole;

/// The profile a connection starts at, derived from the program behind it.
///
/// Under `cfg(test)` a test may present itself as one of our surfaces: the test
/// binary is not one, and the tests that exercise push delivery and the
/// handshake are about those flows, not about who is allowed to open them. The
/// override exists only in test builds — production has no way to set it.
fn connection_profile(program: Option<&str>) -> IpcClientProfile {
    #[cfg(test)]
    if let Some(forced) = tests::forced_profile() {
        return forced;
    }
    program
        .and_then(profile_for_program)
        .unwrap_or(UNKNOWN_CLIENT_PROFILE)
}

/// Which of our surfaces `program` is, by executable name. `None` for anything
/// else — including our own daemon, which never connects to itself.
///
/// The Windows transport reads the peer's basename off the pipe; this is the
/// same answer from `/proc/<pid>/exe`. Both derive the names from the
/// product-identity SSOT rather than spelling them here.
fn profile_for_program(program: &str) -> Option<IpcClientProfile> {
    use nrr_shared::product_identity::BinaryRole;
    match program {
        p if p == BinaryRole::Gui.unix_file_name() => Some(IpcClientProfile::GuiInteractive),
        p if p == BinaryRole::Tray.unix_file_name() => Some(IpcClientProfile::TrayLightweight),
        p if p == BinaryRole::Console.unix_file_name() => Some(IpcClientProfile::AdminConsole),
        p if p == BinaryRole::Tui.unix_file_name() => Some(IpcClientProfile::Tui),
        p if p == BinaryRole::Ctl.unix_file_name() => Some(IpcClientProfile::CtlAutomation),
        // A basename is not authentication. This only removes privileges from
        // the default profile before a browser host sends its first request.
        p if nrr_shared::product_identity::BROWSER_NATIVE_HOST_WINDOWS_FILE_NAME
            .strip_suffix(".exe")
            == Some(p) =>
        {
            Some(IpcClientProfile::BrowserNative)
        }
        _ => None,
    }
}

/// How long a freshly accepted connection may stay silent before the slot is
/// taken back. Generous - a GUI starting on a cold machine is slower than one
/// might think - but finite, which is the whole point.
const FIRST_FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// How long one frame may take to reach the peer, responses and push frames
/// alike. A client that stopped reading is indistinguishable from a slow one
/// until the window expires, and an unbounded write parks the worker — with
/// it one of the 32 slots, and the stop that joins every worker — for as long
/// as that peer cares to sulk. Same window as the Windows pipe server.
const PUSH_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Production AF_UNIX IPC server. Holds the router it dispatches to and the
/// socket path to bind. Cheap to construct — the `UnixListener::bind` happens in
/// [`IpcServer::bind`].
pub struct UnixDomainSocketServer {
    router: Arc<IpcRouter>,
    socket_path: PathBuf,
    /// Shared bus the per-connection workers drain for their subscription.
    /// `None` leaves a subscribed client on request/response only.
    event_bus: Option<Arc<EventBus>>,
    /// The machine-wide claim, taken before the path is ever unlinked. Kept
    /// for the server's life so a rebind after an accept error is not refused
    /// by this same daemon.
    instance: Mutex<Option<DaemonLock>>,
    /// Epoch seconds of the last accept any of this server's acceptors
    /// finished; `0` = none yet. The watchdog's evidence the loop is alive.
    accept_heartbeat: Arc<AtomicU64>,
}

impl UnixDomainSocketServer {
    /// Construct a server bound to the canonical [`SOCKET_PATH`].
    pub fn new(router: Arc<IpcRouter>) -> Self {
        Self::new_at(router, SOCKET_PATH)
    }

    /// Hand over the claim the daemon took at start.
    pub fn with_daemon_lock(self, lock: DaemonLock) -> Self {
        if let Ok(mut slot) = self.instance.lock() {
            *slot = Some(lock);
        }
        self
    }

    pub fn accept_heartbeat(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.accept_heartbeat)
    }

    /// Attach the shared `EventBus` so workers can flush push frames after a
    /// `StatusUpdatesSubscribe`.
    pub fn with_event_bus(mut self, event_bus: Arc<EventBus>) -> Self {
        self.event_bus = Some(event_bus);
        self
    }

    /// Construct a server bound to an explicit path — tests bind a throwaway
    /// socket in a temp dir instead of the root-owned `/run` path.
    fn new_at(router: Arc<IpcRouter>, socket_path: impl Into<PathBuf>) -> Self {
        Self {
            router,
            socket_path: socket_path.into(),
            event_bus: None,
            instance: Mutex::new(None),
            accept_heartbeat: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Claim the machine if this server does not hold the claim yet. Without
    /// it the unlink below would take a live daemon's socket.
    fn hold_instance(&self) -> Result<(), IpcBindError> {
        let mut slot = self
            .instance
            .lock()
            .map_err(|_| IpcBindError::Other("instance lock state poisoned".to_owned()))?;
        if slot.is_none() {
            *slot = Some(
                DaemonLock::acquire(&self.socket_path)
                    .map_err(|e| IpcBindError::Other(e.to_string()))?,
            );
        }
        Ok(())
    }
}

/// Create the socket's directory, traversable. `/run/netrulerouter` is
/// systemd's `RuntimeDirectory` in production; a daemon started any other way
/// must not end up with a mode that depends on how it was launched.
pub(crate) fn prepare_socket_dir(socket_path: &std::path::Path) {
    if let Some(parent) = socket_path.parent() {
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
    }
}

impl IpcServer for UnixDomainSocketServer {
    fn bind(&self) -> Result<Box<dyn IpcAcceptor>, IpcBindError> {
        prepare_socket_dir(&self.socket_path);
        self.hold_instance()?;
        // Ours to replace now: a stale file from a dead run makes `bind` fail
        // with EADDRINUSE, and absence is fine.
        match std::fs::remove_file(&self.socket_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(IpcBindError::Other(format!(
                    "cannot clear stale socket {}: {e}",
                    self.socket_path.display()
                )))
            }
        }
        let listener = UnixListener::bind(&self.socket_path).map_err(|e| {
            IpcBindError::Other(format!("bind {} failed: {e}", self.socket_path.display()))
        })?;
        // The socket is the permission surface, and it is set here rather than
        // inherited from the umask: the daemon is root, its clients are not, and
        // a socket that happened to come out 0755 would refuse every one of
        // them. Reaching the socket is not authority - identity is SO_PEERCRED
        // (`unix:uid:<n>`), rules are per principal, and privileged operations
        // go through polkit.
        std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o666))
            .map_err(|e| {
                IpcBindError::Other(format!(
                    "cannot set mode on {}: {e}",
                    self.socket_path.display()
                ))
            })?;
        // Identity of the node we just created. `Drop` unlinks only if the path
        // still resolves to it: an accept-error rebind creates a NEW socket at
        // the same path while the failed acceptor is still alive, and its
        // unlink would delete the replacement, leaving the daemon listening on
        // an anonymous inode with every client getting ENOENT until the unit is
        // restarted.
        let node = std::fs::metadata(&self.socket_path)
            .map(|m| (m.dev(), m.ino()))
            .map_err(|e| {
                IpcBindError::Other(format!("cannot stat {}: {e}", self.socket_path.display()))
            })?;
        Ok(Box::new(UnixDomainSocketAcceptor {
            listener,
            node,
            router: Arc::clone(&self.router),
            event_bus: self.event_bus.clone(),
            socket_path: self.socket_path.clone(),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            active_count: Arc::new(AtomicUsize::new(0)),
            per_uid: Arc::new(PerPrincipalSlots::default()),
            worker_handles: Arc::new(Mutex::new(Vec::new())),
            accept_heartbeat: Arc::clone(&self.accept_heartbeat),
        }))
    }
}

/// Acceptor produced by [`UnixDomainSocketServer::bind`]. Owns the bound
/// listener and the shared shutdown state.
pub struct UnixDomainSocketAcceptor {
    listener: UnixListener,
    router: Arc<IpcRouter>,
    event_bus: Option<Arc<EventBus>>,
    /// The bound path, kept so `request_shutdown` can self-connect to wake a
    /// blocked `accept`, and `Drop` can unlink the socket file.
    socket_path: PathBuf,
    /// `(dev, ino)` of the node this acceptor created, so `Drop` can tell our
    /// socket from a replacement bound at the same path.
    node: (u64, u64),
    shutdown_requested: Arc<AtomicBool>,
    active_count: Arc<AtomicUsize>,
    /// Per-user share of `active_count`, so one account cannot take the lot.
    per_uid: Arc<PerPrincipalSlots<u32>>,
    worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// Shared with the server; see [`UnixDomainSocketServer::accept_heartbeat`].
    accept_heartbeat: Arc<AtomicU64>,
}

impl IpcAcceptor for UnixDomainSocketAcceptor {
    fn accept_one(&self) -> AcceptOutcome {
        let outcome = self.accept_next();
        self.accept_heartbeat.store(epoch_secs(), Ordering::Relaxed);
        outcome
    }

    fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        // Wake a blocked `accept` by self-connecting. Best-effort: if nothing is
        // blocked, the connection is simply accepted and dropped on the
        // shutdown re-check.
        let _ = UnixStream::connect(&self.socket_path);
    }

    fn join_workers(&self) {
        if let Ok(mut guard) = self.worker_handles.lock() {
            let handles = std::mem::take(&mut *guard);
            for h in handles {
                let _ = h.join();
            }
        }
    }

    fn active_connections(&self) -> usize {
        self.active_count.load(Ordering::SeqCst)
    }
}

pub(crate) fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl UnixDomainSocketAcceptor {
    fn accept_next(&self) -> AcceptOutcome {
        if self.shutdown_requested.load(Ordering::SeqCst) {
            return AcceptOutcome::ShutdownRequested;
        }

        let stream = match self.listener.accept() {
            Ok((stream, _addr)) => stream,
            Err(e) => {
                return AcceptOutcome::Err(AcceptError {
                    category: AcceptErrorCategory::Other,
                    message: format!("accept failed: {e}"),
                })
            }
        };

        // Re-check shutdown: the wake may have been our own self-connect from
        // `request_shutdown`, not a real client.
        if self.shutdown_requested.load(Ordering::SeqCst) {
            drop(stream);
            return AcceptOutcome::ShutdownRequested;
        }

        // Throttle: busy-close if at the concurrency cap. Idle — the supervisor
        // keeps ticking without charging the retry budget.
        if self.active_count.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
            let _ = write_busy_response(stream);
            return AcceptOutcome::Idle;
        }

        // Whose connection this is, before any work is done for it: the
        // per-user cap has to be charged at accept, not after a worker exists.
        // An unreadable credential is not attributable and is not served.
        let identity = match classify_unix_client(&stream) {
            Ok(id) => id,
            Err(_) => return AcceptOutcome::Idle,
        };
        let Some(uid_slot) = self.per_uid.claim(&identity.uid) else {
            tracing::warn!(
                target: "nrr::ipc",
                msg_key = "svc-ipc-principal-connection-cap",
                // `sid` is what scopes the line to its owner in the log reader.
                sid = %format!("unix:uid:{}", identity.uid),
                cap = nrr_service_runtime::connection_slot::MAX_CONNECTIONS_PER_PRINCIPAL,
                "refused a connection: this account already holds its share of the service's connection slots"
            );
            let _ = write_busy_response(stream);
            return AcceptOutcome::Idle;
        };

        let router = Arc::clone(&self.router);
        let bus = self.event_bus.clone();
        let shutdown = Arc::clone(&self.shutdown_requested);
        // A guard, so a panic in dispatch cannot leak the slot - see
        // `connection_slot`.
        let slot = nrr_service_runtime::connection_slot::ConnectionSlot::claim(Arc::clone(
            &self.active_count,
        ));
        let spawn = thread::Builder::new()
            .name("nrr-ipc-worker".into())
            .spawn(move || {
                let _slot = slot;
                let _uid_slot = uid_slot;
                handle_connection(stream, identity, router, bus, &shutdown);
            });

        match spawn {
            Ok(handle) => {
                if let Ok(mut guard) = self.worker_handles.lock() {
                    guard.retain(|j| !j.is_finished());
                    guard.push(handle);
                }
                AcceptOutcome::Connected
            }
            Err(e) => {
                // The guard went with the failed closure and released the slot.
                AcceptOutcome::Err(AcceptError {
                    category: AcceptErrorCategory::WorkerSpawn,
                    message: format!("worker thread spawn failed: {e}"),
                })
            }
        }
    }
}

impl Drop for UnixDomainSocketAcceptor {
    fn drop(&mut self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        // Unlink OUR node only. If the path now resolves to a different inode,
        // somebody rebound while we were still alive and the file belongs to
        // them.
        let still_ours = std::fs::metadata(&self.socket_path)
            .map(|m| (m.dev(), m.ino()) == self.node)
            .unwrap_or(false);
        if still_ours {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

/// Frames the reader sub-thread hands to the dispatch loop.
enum ReaderMsg {
    Request(IpcRequestEnvelope),
    /// An operation this service does not know: answered, connection kept.
    Unsupported(Box<IpcResponseEnvelope>),
    Malformed,
    Closed,
    /// The bus published something this connection's subscriber is owed.
    PushWake,
}

/// Per-connection worker: classify the caller once, then serve framed
/// request→response pairs — interleaved with push flushes once the client
/// subscribes — until it disconnects, a frame is malformed or the acceptor
/// shuts down.
fn handle_connection(
    stream: UnixStream,
    identity: nrr_platform_linux::peer_cred::UnixClientIdentity,
    router: Arc<IpcRouter>,
    event_bus: Option<Arc<EventBus>>,
    shutdown: &AtomicBool,
) {
    let original_profile = connection_profile(identity.program_name.as_deref());
    handle_connection_for_profile(
        stream,
        identity,
        router,
        event_bus,
        shutdown,
        original_profile,
    );
}

fn handle_connection_for_profile(
    mut stream: UnixStream,
    identity: nrr_platform_linux::peer_cred::UnixClientIdentity,
    router: Arc<IpcRouter>,
    event_bus: Option<Arc<EventBus>>,
    shutdown: &AtomicBool,
    original_profile: IpcClientProfile,
) {
    let principal: Option<UserPrincipal> = Some(identity.principal.clone());
    // What the OS says the program is — not what the connection claims. A
    // client used to arrive at the full profile and could only narrow itself,
    // so anything on the socket could ask for everything a GUI can simply by
    // saying nothing. An unidentifiable program gets the most restricted
    // profile; its own handshake can still narrow it further, never widen it.
    let mut profile = original_profile;

    let mut reader = match stream.try_clone() {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                target: "nrr::ipc",
                msg_key = "linux-svc-socket-clone-failed",
                error = %e,
                "socket clone failed, dropping connection"
            );
            return;
        }
    };
    let (reader_tx, reader_rx) = std::sync::mpsc::sync_channel::<ReaderMsg>(8);
    let wake_tx = reader_tx.clone();
    // Past the window the write fails, the loop below breaks, and teardown
    // drops the subscription and frees the slot.
    let _ = stream.set_write_timeout(Some(PUSH_WRITE_TIMEOUT));
    // Idle timeout for the FIRST frame only. A connection that says nothing
    // holds one of 32 slots for as long as it likes, and 32 silent connections
    // make the service unreachable without a single malformed byte. After the
    // first frame the timeout comes off: a subscriber legitimately sits quiet
    // for hours waiting to be pushed to, and cutting it would break the very
    // thing the connection is for. Every frame, once begun, has
    // FRAME_READ_DEADLINE to end.
    let reader_thread = thread::Builder::new()
        .name("nrr-ipc-reader".into())
        .spawn(move || {
            let mut first = true;
            loop {
                let idle = first.then_some(FIRST_FRAME_IDLE_TIMEOUT);
                let msg =
                    match read_request_within(&mut reader, idle, FRAME_READ_DEADLINE, |s, t| {
                        let _ = s.set_read_timeout(t);
                    }) {
                        Ok(InboundFrame::Request(req)) => ReaderMsg::Request(req),
                        Ok(InboundFrame::UnsupportedOperation(answer)) => {
                            ReaderMsg::Unsupported(answer)
                        }
                        // EOF, and the first-frame timeout: a client that never
                        // introduced itself gives its slot back without an answer.
                        Err(e) if e.is_transport_dead() => ReaderMsg::Closed,
                        // Garbage is answered even on the first frame, so a client
                        // speaking the wrong protocol hears why instead of a bare
                        // EOF it would retry forever.
                        Err(_) => ReaderMsg::Malformed,
                    };
                if first {
                    first = false;
                }
                let terminal = !matches!(msg, ReaderMsg::Request(_) | ReaderMsg::Unsupported(_));
                if reader_tx.send(msg).is_err() || terminal {
                    break;
                }
            }
        })
        .ok();

    let mut subscription_id: Option<String> = None;
    // A request already being dispatched finishes and is answered; an idle
    // client (an open GUI or tray) otherwise held `join_workers`, and the stop,
    // for the whole supervisor budget. `recv_timeout` bounds the wait for the
    // flag, and the shutdown below hands the client its EOF.
    while !shutdown.load(Ordering::SeqCst) {
        match reader_rx.recv_timeout(PUSH_SAFETY_INTERVAL) {
            Ok(ReaderMsg::Request(request)) => {
                let proposed_profile = narrow_profile_from_handshake(profile, &request);
                // Before its first successful handshake, ctl only has the
                // read-only surface. A rejected handshake must not grant a writer.
                let defer_ctl = profile == IpcClientProfile::CtlAutomation
                    && request.operation == nrr_shared::ipc::IpcOperationName::ContractNegotiate;
                if !defer_ctl {
                    profile = proposed_profile;
                }
                // A declared browser kind can narrow any client to handshake-only
                // use, but it cannot grant access to personal policy.
                let request_profile = if request.operation
                    == nrr_shared::ipc::IpcOperationName::BrowserPolicyGet
                    && profile == IpcClientProfile::BrowserNative
                    && original_profile != IpcClientProfile::BrowserNative
                {
                    IpcClientProfile::AdminConsole
                } else {
                    automation_before_handshake(profile)
                };
                let ctx = IpcRequestContext {
                    client_profile: request_profile,
                    caller_is_elevated: identity.caller_is_elevated,
                    caller_principal: principal.clone(),
                    // Named so the router can ask polkit about this caller: on
                    // this platform an ordinary user cannot elevate a client,
                    // and being authorized for the one action is how they get
                    // to do privileged work at all.
                    caller_pid: u32::try_from(identity.pid).ok().map(|pid| CallerProcess {
                        pid,
                        start_time: identity.start_time,
                    }),
                };
                let response = router.dispatch(request, ctx);
                if defer_ctl && response.ok {
                    profile = proposed_profile;
                }
                match adopt_subscription(&mut subscription_id, &response, event_bus.as_deref()) {
                    SubscriptionChange::Unchanged => {}
                    SubscriptionChange::Opened(sub_id) => {
                        attach_waker(event_bus.as_deref(), &sub_id, &wake_tx);
                        tracing::info!(
                        target: "nrr::ipc-push",
                        msg_key = "push-subscription-opened",
                        subscription_id = %sub_id,
                        bus_wired = event_bus.is_some(),
                        "push subscription opened"
                        );
                    }
                    SubscriptionChange::Replaced { previous, current } => {
                        attach_waker(event_bus.as_deref(), &current, &wake_tx);
                        tracing::debug!(
                            target: "nrr::ipc-push",
                            previous = %previous,
                            subscription_id = %current,
                            "push subscription replaced by a re-subscribe on the same connection"
                        );
                    }
                }
                if write_response(&mut stream, &response).is_err() {
                    break;
                }
            }
            Ok(ReaderMsg::Unsupported(answer)) => {
                if write_frame(&mut stream, answer.as_ref()).is_err() {
                    break;
                }
            }
            Ok(ReaderMsg::Malformed) => {
                let _ = write_frame(
                    &mut stream,
                    &error_response(IpcErrorCode::MalformedRequest, "frame decode failed"),
                );
                break;
            }
            Ok(ReaderMsg::Closed) => break, // EOF / client closed.
            Ok(ReaderMsg::PushWake) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let (Some(sub_id), Some(bus)) = (subscription_id.as_ref(), event_bus.as_ref()) {
                    let failed = flush_push_frames(bus, sub_id, PUSH_BATCH_SIZE, |env| {
                        write_frame(&mut stream, env).map_err(|e| e.to_string())
                    });
                    if failed {
                        break;
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Stop the bus accumulating for a subscription nobody will read.
    if let (Some(sub_id), Some(bus)) = (subscription_id.as_ref(), event_bus.as_ref()) {
        bus.unsubscribe(sub_id);
        tracing::info!(
            target: "nrr::ipc-push",
            msg_key = "push-subscription-closed",
            subscription_id = %sub_id,
            subscribers = bus.subscriber_count(),
            "push subscription closed"
        );
    }
    // The reader holds its own dup of the fd, so dropping ours would leave it
    // blocked until the client happened to disconnect. Shut the socket down
    // instead: the pending read returns EOF and the thread joins at once.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    // Release the queue too: a reader parked in `send` (bounded channel, nobody
    // receiving any more) unblocks with an error and falls out of its loop.
    drop(reader_rx);
    if let Some(handle) = reader_thread {
        let _ = handle.join();
    }
}

/// Have a publish for this subscriber wake the connection thread. A full queue
/// already holds a message that will, so a refused send is not a loss.
fn attach_waker(
    bus: Option<&EventBus>,
    subscription_id: &str,
    wake_tx: &std::sync::mpsc::SyncSender<ReaderMsg>,
) {
    let Some(bus) = bus else { return };
    let tx = wake_tx.clone();
    bus.set_waker(
        subscription_id,
        PushWaker::new(move || {
            let _ = tx.try_send(ReaderMsg::PushWake);
        }),
    );
}

/// Apply a `contract.negotiate` handshake's declared client kind to the
/// connection's profile.
///
/// Narrowing only, and permanently for the connection: a caller cannot regain
/// capability by declaring something wider later, nor by declaring twice. Any
/// other operation, or an unparseable handshake payload, leaves the profile
/// untouched — a declaration is an opportunity to be trusted less, never a
/// requirement.
fn narrow_profile_from_handshake(
    current: IpcClientProfile,
    request: &IpcRequestEnvelope,
) -> IpcClientProfile {
    use nrr_shared::ipc::IpcOperationName;
    use nrr_shared::ipc_payloads::ContractNegotiateRequest;

    if request.operation != IpcOperationName::ContractNegotiate {
        return current;
    }
    match serde_json::from_value::<ContractNegotiateRequest>(request.payload.clone()) {
        Ok(negotiate) => current.narrowed_by(negotiate.client_kind.declared_ceiling()),
        Err(_) => current,
    }
}

fn automation_before_handshake(profile: IpcClientProfile) -> IpcClientProfile {
    if profile == IpcClientProfile::CtlAutomation {
        IpcClientProfile::CtlReadOnly
    } else {
        profile
    }
}

/// Synthetic response written when the concurrency cap rejects a connection
/// before any protocol exchange.
fn write_busy_response(mut stream: UnixStream) -> std::io::Result<()> {
    let _ = stream.set_write_timeout(Some(PUSH_WRITE_TIMEOUT));
    let env = error_response(
        IpcErrorCode::Internal,
        "service is busy; max concurrent connections reached",
    );
    write_frame(&mut stream, &env).map_err(std::io::Error::other)
}

/// Build a well-formed error [`IpcResponseEnvelope`] (empty ids — these are
/// transport-level errors not tied to a decoded request).
fn error_response(code: IpcErrorCode, message: &str) -> IpcResponseEnvelope {
    IpcResponseEnvelope {
        request_id: String::new(),
        correlation_id: String::new(),
        operation_id: None,
        ok: false,
        stale: false,
        diagnostics_id: None,
        user_action_required: false,
        payload: None,
        error: Some(IpcError {
            code,
            message: message.to_string(),
            diagnostics_id: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_service_runtime::ipc_push::extract_subscription_id;
    use nrr_service_runtime::{IpcAuditEmitter, IpcHandlerRegistry, NoopIpcAuditEmitter};
    use nrr_shared::ipc_wire::read_frame;
    use std::sync::atomic::AtomicU32;
    use std::time::{Duration, Instant};

    /// The program decides the profile, so each of our surfaces has to map to
    /// exactly the one it is allowed to be — and the mapping reads the names
    /// from the identity SSOT, so a rename cannot silently demote a surface.
    #[test]
    fn each_surface_maps_to_its_own_profile() {
        use nrr_shared::product_identity::BinaryRole;
        assert_eq!(
            profile_for_program(BinaryRole::Gui.unix_file_name()),
            Some(IpcClientProfile::GuiInteractive)
        );
        assert_eq!(
            profile_for_program(BinaryRole::Tray.unix_file_name()),
            Some(IpcClientProfile::TrayLightweight)
        );
        assert_eq!(
            profile_for_program(BinaryRole::Console.unix_file_name()),
            Some(IpcClientProfile::AdminConsole)
        );
        assert_eq!(
            profile_for_program(BinaryRole::Tui.unix_file_name()),
            Some(IpcClientProfile::Tui)
        );
    }

    #[test]
    fn browser_host_cannot_start_with_console_read_privileges() {
        // A browser host must be restricted before it sends its first request;
        // it cannot be trusted to declare its own profile in a handshake.
        assert_eq!(
            profile_for_program("nrr-browser-native-host"),
            Some(IpcClientProfile::BrowserNative)
        );
        for declared in IpcClientProfile::ALL {
            assert_eq!(
                IpcClientProfile::BrowserNative.narrowed_by(declared),
                if matches!(
                    declared,
                    IpcClientProfile::CtlReadOnly
                        | IpcClientProfile::CtlRulesWriter
                        | IpcClientProfile::CtlConnectionWriter
                        | IpcClientProfile::CtlAutomation
                        | IpcClientProfile::CtlSecurityWriter
                ) {
                    IpcClientProfile::Denied
                } else {
                    IpcClientProfile::BrowserNative
                }
            );
        }
    }

    /// The terminal declaring itself the console is held to the console; a
    /// program we cannot name declaring itself the terminal stays read-only.
    #[test]
    fn a_terminal_handshake_narrows_and_never_widens() {
        use nrr_shared::ipc::IpcOperationName;
        use nrr_shared::ipc_payloads::{ContractNegotiateClientKind, ContractNegotiateRequest};
        let negotiate = |kind: ContractNegotiateClientKind| IpcRequestEnvelope {
            payload: serde_json::to_value(ContractNegotiateRequest {
                client_version: nrr_shared::ipc::IPC_PROTOCOL_VERSION,
                client_kind: kind,
                supported_features: Vec::new(),
                contract_revision: nrr_shared::ipc::IPC_CONTRACT_REVISION,
            })
            .expect("handshake payload"),
            ..request_for(IpcOperationName::ContractNegotiate)
        };
        let tui = IpcClientProfile::Tui;
        assert_eq!(
            narrow_profile_from_handshake(tui, &negotiate(ContractNegotiateClientKind::Tui)),
            IpcClientProfile::Tui
        );
        assert_eq!(
            narrow_profile_from_handshake(tui, &negotiate(ContractNegotiateClientKind::Gui)),
            IpcClientProfile::Tui
        );
        assert_eq!(
            narrow_profile_from_handshake(tui, &negotiate(ContractNegotiateClientKind::Console)),
            IpcClientProfile::AdminConsole
        );
        assert_eq!(
            narrow_profile_from_handshake(
                UNKNOWN_CLIENT_PROFILE,
                &negotiate(ContractNegotiateClientKind::Tui)
            ),
            IpcClientProfile::AdminConsole
        );
    }

    #[test]
    fn automation_connection_writer_cannot_follow_a_narrower_declaration() {
        use nrr_shared::ipc::IpcOperationName;
        use nrr_shared::ipc_payloads::{ContractNegotiateClientKind, ContractNegotiateRequest};
        let negotiate = |kind| IpcRequestEnvelope {
            payload: serde_json::to_value(ContractNegotiateRequest {
                client_version: nrr_shared::ipc::IPC_PROTOCOL_VERSION,
                client_kind: kind,
                supported_features: Vec::new(),
                contract_revision: nrr_shared::ipc::IPC_CONTRACT_REVISION,
            })
            .expect("handshake payload"),
            ..request_for(IpcOperationName::ContractNegotiate)
        };
        let initial = IpcClientProfile::CtlAutomation;
        assert_eq!(
            automation_before_handshake(initial),
            IpcClientProfile::CtlReadOnly
        );
        let read =
            narrow_profile_from_handshake(initial, &negotiate(ContractNegotiateClientKind::Ctl));
        assert_eq!(read, IpcClientProfile::CtlReadOnly);
        assert_eq!(
            narrow_profile_from_handshake(
                read,
                &negotiate(ContractNegotiateClientKind::CtlConnectionWriter)
            ),
            IpcClientProfile::Denied
        );
    }

    #[test]
    fn rejected_automation_handshake_does_not_authorize_writer_on_same_socket() {
        use nrr_service_runtime::ipc::{HandlerOutcome, IpcHandler, IpcRequestContext};
        use nrr_service_runtime::ipc_handlers::ContractNegotiateHandler;
        use nrr_shared::ipc::IpcOperationName;
        use nrr_shared::ipc_payloads::{ContractNegotiateClientKind, ContractNegotiateRequest};

        struct ObserveProfile;
        impl IpcHandler for ObserveProfile {
            fn handle(&self, _: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
                Ok(serde_json::json!({"profile": ctx.client_profile.slug()}))
            }
        }
        let mut registry = IpcHandlerRegistry::new();
        registry.register(
            IpcOperationName::ContractNegotiate,
            ContractNegotiateHandler::new(),
        );
        registry.register(IpcOperationName::CtlConnectionPropose, ObserveProfile);
        let audit: Arc<dyn IpcAuditEmitter> = Arc::new(NoopIpcAuditEmitter);
        let router = Arc::new(IpcRouter::new(registry, audit, 1));
        let (mut client, server) = UnixStream::pair().expect("socket pair");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let identity = nrr_platform_linux::peer_cred::UnixClientIdentity {
            principal: UserPrincipal::from_linux_uid(1000),
            caller_is_elevated: false,
            pid: 1,
            uid: 1000,
            gid: 1000,
            program_name: Some("nrr-ctl".into()),
            start_time: None,
        };
        let worker = thread::spawn(move || {
            handle_connection_for_profile(
                server,
                identity,
                router,
                None,
                &AtomicBool::new(false),
                IpcClientProfile::CtlAutomation,
            )
        });
        let mut handshake = request_for(IpcOperationName::ContractNegotiate);
        handshake.payload = serde_json::to_value(ContractNegotiateRequest {
            client_version: 0,
            client_kind: ContractNegotiateClientKind::CtlConnectionWriter,
            supported_features: Vec::new(),
            contract_revision: nrr_shared::ipc::IPC_CONTRACT_REVISION,
        })
        .expect("handshake");
        write_frame(&mut client, &handshake).expect("send handshake");
        let rejected: IpcResponseEnvelope = read_frame(&mut client).expect("handshake response");
        assert!(!rejected.ok, "unsupported client version must be rejected");
        write_frame(
            &mut client,
            &request_for(IpcOperationName::CtlConnectionPropose),
        )
        .expect("send query");
        let after: IpcResponseEnvelope = read_frame(&mut client).expect("query response");
        assert_eq!(after.payload.expect("payload")["profile"], "ctl-read-only");
        handshake.payload = serde_json::to_value(ContractNegotiateRequest {
            client_version: nrr_shared::ipc::IPC_PROTOCOL_VERSION,
            client_kind: ContractNegotiateClientKind::CtlConnectionWriter,
            supported_features: Vec::new(),
            contract_revision: nrr_shared::ipc::IPC_CONTRACT_REVISION,
        })
        .expect("valid handshake");
        write_frame(&mut client, &handshake).expect("send valid handshake");
        let accepted: IpcResponseEnvelope = read_frame(&mut client).expect("accepted handshake");
        assert!(accepted.ok);
        write_frame(
            &mut client,
            &request_for(IpcOperationName::CtlConnectionPropose),
        )
        .expect("send query after handshake");
        let after_success: IpcResponseEnvelope =
            read_frame(&mut client).expect("query after handshake");
        assert_eq!(
            after_success.payload.expect("payload")["profile"],
            "ctl-connection-writer"
        );
        drop(client);
        worker.join().expect("worker");
    }

    /// Anything else — including the daemon itself, which never connects to
    /// itself — is not one of our surfaces, and the caller that runs it falls
    /// to the profile that may only read.
    #[test]
    fn an_unnamed_program_gets_the_profile_that_cannot_mutate() {
        use nrr_shared::ipc_transport::IpcOperationClass;
        use nrr_shared::product_identity::BinaryRole;
        assert_eq!(profile_for_program("curl"), None);
        assert_eq!(
            profile_for_program(BinaryRole::Service.unix_file_name()),
            None
        );
        assert!(!UNKNOWN_CLIENT_PROFILE.permits(IpcOperationClass::UserScopedMutation));
        assert!(UNKNOWN_CLIENT_PROFILE.permits(IpcOperationClass::ReadSnapshot));
    }

    /// Profile a test connection presents as, when it needs to be one of our
    /// surfaces. `None` (the default) leaves the real derivation in place.
    static FORCED_PROFILE: std::sync::Mutex<Option<IpcClientProfile>> = std::sync::Mutex::new(None);

    pub(super) fn forced_profile() -> Option<IpcClientProfile> {
        FORCED_PROFILE.lock().ok().and_then(|g| *g)
    }

    /// Present as `profile` for the rest of the process. Tests that need it all
    /// ask for the same one, so there is nothing to restore.
    fn present_as(profile: IpcClientProfile) {
        if let Ok(mut g) = FORCED_PROFILE.lock() {
            *g = Some(profile);
        }
    }

    /// Hand-rolled temp dir (zero dev-deps, same idiom as `peer_cred`).
    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn temp_dir() -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "nrr-unixsrv-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        TempDir(p)
    }

    fn empty_router() -> Arc<IpcRouter> {
        let reg = IpcHandlerRegistry::new();
        let audit: Arc<dyn IpcAuditEmitter> = Arc::new(NoopIpcAuditEmitter);
        Arc::new(IpcRouter::new(reg, audit, 1))
    }

    /// The daemon's own registry, over a caller-supplied bus so a test can
    /// publish into the same one the workers drain.
    fn serving_router(event_bus: Arc<EventBus>) -> Arc<IpcRouter> {
        let audit: Arc<dyn IpcAuditEmitter> = Arc::new(NoopIpcAuditEmitter);
        let health = Arc::new(nrr_service_runtime::HealthAggregator::new());
        Arc::new(IpcRouter::new(
            crate::run::serving_registry_with(health, event_bus),
            audit,
            1,
        ))
    }

    /// Connect with a retry window — the acceptor may not have reached
    /// `accept` yet when the test's client dials.
    fn connect(sock: &std::path::Path) -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match UnixStream::connect(sock) {
                Ok(s) => return s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("client connect failed: {e}"),
            }
        }
    }

    fn sample_request() -> IpcRequestEnvelope {
        request_for(nrr_shared::ipc::IpcOperationName::ContractNegotiate)
    }

    /// The class is DERIVED, the way the client derives it and the way the
    /// router admits it: a hand-picked one is refused as a malformed envelope.
    fn request_for(operation: nrr_shared::ipc::IpcOperationName) -> IpcRequestEnvelope {
        let payload = serde_json::json!({});
        IpcRequestEnvelope {
            protocol_version: 1,
            request_id: "req-1".into(),
            correlation_id: None,
            operation,
            operation_class: nrr_service_runtime::ipc::canonical_operation_class(
                operation, &payload,
            ),
            confirmation_token: None,
            payload,
        }
    }

    /// An accept error rebinds: the failed acceptor is still alive while the
    /// replacement binds a NEW socket at the same path, and the old one's
    /// unlink used to delete it. The daemon then listened on an anonymous inode
    /// and every client got ENOENT until the unit was restarted, while health
    /// reported a successful rebind.
    /// A connection that says nothing holds one of 32 slots for as long as it
    /// likes. Thirty-two silent connections make the service unreachable
    /// without sending a single malformed byte.
    #[test]
    fn a_connection_that_never_speaks_gives_its_slot_back() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());
        // Connect and stay silent.
        let quiet = connect(&sock);
        assert!(matches!(
            ticker.join().expect("tick"),
            AcceptOutcome::Connected
        ));

        // The worker is parked on the first frame. Give it a moment and check
        // the slot is still held - the timeout is measured in seconds, so this
        // proves the guard is not released early.
        thread::sleep(Duration::from_millis(50));
        assert_eq!(acceptor.active_connections(), 1);
        drop(quiet);
        // A closed peer is the fast path out; the timeout covers the peer that
        // stays open and silent, which no unit test should wait 20 s for.
        for _ in 0..200 {
            if acceptor.active_connections() == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            acceptor.active_connections(),
            0,
            "the worker must release its slot once the peer goes away",
        );
    }

    /// A client newer than the daemon asks for an operation it does not know:
    /// it is told so, and the same connection serves its next request.
    #[test]
    fn an_unknown_operation_is_answered_and_the_connection_stays_open() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));
        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());

        let mut client = connect(&sock);
        let mut unknown = serde_json::to_value(sample_request()).expect("envelope");
        unknown["operation"] = serde_json::json!("rules.from-the-future");
        write_frame(&mut client, &unknown).expect("client writes request");
        let response: IpcResponseEnvelope = read_frame(&mut client).expect("an answer, not EOF");
        assert_eq!(
            response.error.map(|e| e.code),
            Some(IpcErrorCode::UnsupportedOperation)
        );
        assert_eq!(response.request_id, "req-1");

        write_frame(&mut client, &sample_request()).expect("client writes request");
        let next: IpcResponseEnvelope = read_frame(&mut client).expect("the connection lives on");
        // The router answered it (the empty registry has no handler), not the
        // frame decoder.
        let message = next.error.map(|e| e.message).unwrap_or_default();
        assert!(message.contains("has no handler"), "{message}");

        drop(client);
        let _ = ticker.join();
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// A client speaking the wrong protocol hears why, not a bare EOF.
    #[test]
    fn garbage_on_the_first_frame_is_answered_as_malformed() {
        use std::io::Write;
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        for garbage in [&0u32.to_be_bytes()[..], b"\x00\x00\x00\x05hello"] {
            let acc = Arc::clone(&acceptor);
            let ticker = thread::spawn(move || acc.accept_one());
            let mut client = connect(&sock);
            client.write_all(garbage).expect("write garbage");
            let response: IpcResponseEnvelope =
                read_frame(&mut client).expect("an answer, not EOF");
            assert_eq!(
                response.error.map(|e| e.code),
                Some(IpcErrorCode::MalformedRequest)
            );
            let _ = ticker.join();
        }
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// A second daemon used to unlink the live socket and bind its own, leaving
    /// the first one serving an anonymous inode.
    #[test]
    fn a_second_server_cannot_take_a_live_socket() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let first_server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let first = first_server.bind().expect("first bind");
        let node = std::fs::metadata(&sock).expect("stat").ino();

        let intruder = UnixDomainSocketServer::new_at(empty_router(), &sock);
        assert!(intruder.bind().is_err(), "a live daemon's socket was taken");
        assert_eq!(std::fs::metadata(&sock).expect("stat").ino(), node);
        assert!(UnixStream::connect(&sock).is_ok());

        // Positive control: once the first daemon is gone, the next one starts.
        drop(first);
        drop(first_server);
        let successor = UnixDomainSocketServer::new_at(empty_router(), &sock);
        successor
            .bind()
            .expect("bind after the previous daemon exited");
    }

    #[test]
    fn every_accept_refreshes_the_heartbeat() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let heartbeat = server.accept_heartbeat();
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));
        assert_eq!(heartbeat.load(Ordering::Relaxed), 0);

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());
        drop(connect(&sock));
        let _ = ticker.join();
        assert!(heartbeat.load(Ordering::Relaxed) > 0);
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    #[test]
    fn a_rebind_does_not_lose_its_socket_to_the_acceptor_it_replaced() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);

        let first = server.bind().expect("first bind");
        let second = server.bind().expect("rebind");
        drop(first);

        assert!(
            sock.exists(),
            "the replacement's socket must survive the old acceptor's drop",
        );
        assert!(
            UnixStream::connect(&sock).is_ok(),
            "and still be connectable"
        );
        drop(second);
        assert!(!sock.exists(), "the last acceptor cleans up after itself");
    }

    /// The daemon runs as root and its clients do not, so a socket left at the
    /// umask's mercy refuses every client the product has.
    #[test]
    fn the_socket_is_reachable_by_an_ordinary_user() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor = server.bind().expect("bind");
        let mode = std::fs::metadata(&sock).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o666, "socket mode");
        let parent_mode = std::fs::metadata(dir.0.as_path())
            .expect("stat parent")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o755, "runtime dir must be traversable");
        drop(acceptor);
    }

    #[test]
    fn socket_path_is_versioned_unix_socket() {
        assert!(SOCKET_PATH.ends_with("-v1.sock"));
        assert!(SOCKET_PATH.starts_with('/'));
    }

    #[test]
    fn bind_creates_the_socket_and_join_with_no_workers_is_noop() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor = server.bind().expect("bind");
        assert!(sock.exists(), "bind must create the socket node");
        acceptor.join_workers();
        acceptor.request_shutdown();
    }

    #[test]
    fn accept_one_after_request_shutdown_returns_shutdown() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor = server.bind().expect("bind");
        acceptor.request_shutdown();
        match acceptor.accept_one() {
            AcceptOutcome::ShutdownRequested => {}
            other => panic!("expected ShutdownRequested, got {other:?}"),
        }
    }

    /// Full transport round-trip: bind a temp socket, tick the acceptor on a
    /// thread, connect a real client, send a framed request, and read the
    /// framed response. The empty router replies with an error (no handler
    /// registered), which still proves accept → peer_cred → read_frame →
    /// dispatch → write_frame end to end.
    #[test]
    fn real_socket_roundtrip_dispatches_and_responds() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());

        // Connect a real client and exchange one framed request/response.
        let mut client = connect(&sock);
        write_frame(&mut client, &sample_request()).expect("client writes request");
        let response: IpcResponseEnvelope = read_frame(&mut client).expect("client reads response");
        // Empty registry → the op is unhandled → a well-formed error envelope.
        assert!(!response.ok);
        assert!(response.error.is_some());

        // Client drop → server worker sees EOF and exits.
        drop(client);

        let outcome = ticker.join().expect("ticker thread");
        assert!(
            matches!(outcome, AcceptOutcome::Connected),
            "got {outcome:?}"
        );

        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// The daemon's real registry answers the handshake instead of refusing it.
    ///
    /// The distinction this pins down: an "unhandled operation" error and a
    /// broken transport look identical to a client, so a daemon that only ever
    /// errors is indistinguishable from one that never connected.
    #[test]
    fn the_serving_registry_answers_the_handshake() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let router = serving_router(Arc::new(EventBus::new()));
        let server = UnixDomainSocketServer::new_at(router, &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());

        let mut client = connect(&sock);
        // A real handshake payload — the empty one the transport test uses is
        // rejected by the handler, which would prove nothing about routing.
        let mut request = sample_request();
        request.payload = serde_json::json!({
            "client-version": 1,
            "client-kind": "gui",
            "supported-features": [],
            "contract-revision": nrr_shared::ipc::IPC_CONTRACT_REVISION,
        });
        write_frame(&mut client, &request).expect("client writes request");
        let response: IpcResponseEnvelope = read_frame(&mut client).expect("client reads response");
        assert!(
            response.ok,
            "contract.negotiate must be answered, got {:?}",
            response.error
        );

        drop(client);
        let _ = ticker.join().expect("ticker thread");
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// A subscribed client is handed events it never asked for again.
    ///
    /// The distinction that matters: without the pump the connection still
    /// answers `status.updates.subscribe` with a subscription id, so a client
    /// sees a healthy subscription and silently never receives anything.
    #[test]
    fn a_subscribed_client_receives_a_published_event_as_a_push_frame() {
        use nrr_shared::ipc::IpcOperationName;
        use nrr_shared::ipc_payloads::{StatusUpdateEvent, StatusUpdatePushFrame};

        // Push subscriptions belong to the window and the tray; this test is
        // about delivery, so it presents as the window.
        present_as(IpcClientProfile::GuiInteractive);
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let bus = Arc::new(EventBus::new());
        let server = UnixDomainSocketServer::new_at(serving_router(Arc::clone(&bus)), &sock)
            .with_event_bus(Arc::clone(&bus));
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());

        let mut client = connect(&sock);
        let mut request = request_for(IpcOperationName::StatusUpdatesSubscribe);
        request.payload = serde_json::json!({ "client-id": "test-client" });
        write_frame(&mut client, &request).expect("client writes subscribe");
        let response: IpcResponseEnvelope = read_frame(&mut client).expect("client reads response");
        assert!(
            response.ok,
            "subscribe must succeed, got {:?}",
            response.error
        );

        // Publish AFTER the subscription exists, so the frame can only arrive
        // via the pump rather than as part of the response.
        let event_id = bus.publish(StatusUpdateEvent::AdaptersChanged {
            data_source: "netlink".into(),
        });
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let push: IpcResponseEnvelope = read_frame(&mut client).expect("client reads push frame");
        assert!(push.request_id.is_empty(), "a push answers no request");
        assert_eq!(
            push.correlation_id,
            extract_subscription_id(&response).expect("sub id")
        );
        let frame: StatusUpdatePushFrame =
            serde_json::from_value(push.payload.expect("push payload")).expect("decode push");
        assert_eq!(frame.event_id, event_id);

        drop(client);
        let _ = ticker.join().expect("ticker thread");
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// A subscriber that stops reading used to hold its worker in `write` for
    /// good: the slot stayed taken and a stop waited on it in `join_workers`.
    #[test]
    fn a_subscriber_that_stops_reading_gives_its_slot_back() {
        use nrr_shared::ipc::IpcOperationName;
        use nrr_shared::ipc_payloads::StatusUpdateEvent;

        present_as(IpcClientProfile::GuiInteractive);
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let bus = Arc::new(EventBus::new());
        let server = UnixDomainSocketServer::new_at(serving_router(Arc::clone(&bus)), &sock)
            .with_event_bus(Arc::clone(&bus));
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());

        let mut client = connect(&sock);
        let mut request = request_for(IpcOperationName::StatusUpdatesSubscribe);
        request.payload = serde_json::json!({ "client-id": "sulking-client" });
        write_frame(&mut client, &request).expect("client writes subscribe");
        let response: IpcResponseEnvelope = read_frame(&mut client).expect("client reads response");
        assert!(
            response.ok,
            "subscribe must succeed, got {:?}",
            response.error
        );
        let _ = ticker.join().expect("ticker thread");

        // From here the client reads nothing. Frames well past any socket
        // buffer: the push pump fills it and then sits in `write`.
        for _ in 0..8 {
            bus.publish(StatusUpdateEvent::AdaptersChanged {
                data_source: "x".repeat(64 * 1024),
            });
        }

        let deadline = Instant::now() + PUSH_WRITE_TIMEOUT + Duration::from_secs(10);
        while acceptor.active_connections() != 0 {
            assert!(
                Instant::now() < deadline,
                "the worker is still parked on a peer that stopped reading",
            );
            thread::sleep(Duration::from_millis(50));
        }
        // The stop no longer has anybody to wait for.
        acceptor.request_shutdown();
        acceptor.join_workers();
        assert_eq!(
            bus.subscriber_count(),
            0,
            "the dead subscription was dropped"
        );
        drop(client);
    }

    /// `request_shutdown` unblocks a pending `accept_one` (via self-connect)
    /// even when no real client ever arrives.
    #[test]
    fn request_shutdown_unblocks_pending_accept() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());
        // Let the ticker reach the blocking accept.
        thread::sleep(Duration::from_millis(100));
        acceptor.request_shutdown();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ticker.is_finished() {
            if Instant::now() >= deadline {
                panic!("accept did not unblock after request_shutdown");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let outcome = ticker.join().expect("ticker thread");
        assert!(
            matches!(outcome, AcceptOutcome::ShutdownRequested),
            "got {outcome:?}"
        );
        acceptor.join_workers();
    }

    /// An open GUI or tray sits connected and silent. Its worker never looked
    /// at the shutdown flag, so a stop waited out the whole supervisor budget
    /// and left the connection undrained.
    #[test]
    fn a_stop_drains_an_idle_connected_client_promptly() {
        let dir = temp_dir();
        let sock = dir.0.join("service.sock");
        let server = UnixDomainSocketServer::new_at(empty_router(), &sock);
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc = Arc::clone(&acceptor);
        let ticker = thread::spawn(move || acc.accept_one());
        // Spoken once, like a real client, so the first-frame timeout is off
        // and nothing but the stop can end this connection.
        let mut client = connect(&sock);
        write_frame(&mut client, &sample_request()).expect("client writes request");
        let _: IpcResponseEnvelope = read_frame(&mut client).expect("client reads response");
        assert!(matches!(
            ticker.join().expect("ticker thread"),
            AcceptOutcome::Connected
        ));

        // Positive control: an idle client keeps its worker alive on its own.
        thread::sleep(Duration::from_millis(500));
        assert_eq!(acceptor.active_connections(), 1);

        let started = Instant::now();
        acceptor.request_shutdown();
        let joiner = {
            let acc = Arc::clone(&acceptor);
            thread::spawn(move || acc.join_workers())
        };
        let deadline = started + Duration::from_secs(2);
        while !joiner.is_finished() {
            assert!(
                Instant::now() < deadline,
                "join_workers still waiting on an idle client after a stop"
            );
            thread::sleep(Duration::from_millis(10));
        }
        joiner.join().expect("joiner thread");
        assert_eq!(acceptor.active_connections(), 0);

        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        let mut byte = [0u8; 1];
        let n = std::io::Read::read(&mut client, &mut byte).expect("EOF, not a timeout");
        assert_eq!(n, 0, "the client must see the connection closed");
    }
}
