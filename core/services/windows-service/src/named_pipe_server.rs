//! Windows named-pipe IPC server.
//!
//! Binds `\\.\pipe\NetRuleRouter\service-v1` with the canonical DACL from
//! `named_pipe_acl` (LocalSystem + Administrators full, Authenticated Users
//! read/write but never a new instance, no-write-up). Each connection gets a
//! dedicated worker thread (no pool), capped at 32 concurrent.
//!
//! ## Tick-model accept loop
//!
//! `bind()` returns a `WindowsNamedPipeAcceptor` with a single-tick accept
//! primitive the `ServiceSupervisor` drives: each tick connects a client,
//! stays idle, or reports shutdown/error so the caller's retry policy
//! decides whether to rebind or retire.
//!
//! Wire format (4-byte BE u32 length + UTF-8 JSON, `IPC_MAX_MESSAGE_BYTES`),
//! DACL, identity whitelist, and busy-close at the concurrency cap match
//! `nrr-ipc-client`'s protocol bit-for-bit.
//!
//! Per connection: identify the caller via
//! `named_pipe_identity::classify_pipe_client`; reject → audit log + close;
//! otherwise loop `read_request` → `IpcRouter::dispatch` → `write_frame` until
//! EOF, a transport error, or the worker-shutdown signal.
//!
//! ## Pipe instance lifecycle
//!
//! Each `accept_one` tick blocks on `ConnectNamedPipe` over one listening
//! instance; once a client connects, the NEXT instance is created before the
//! connected one goes to a worker or is closed, and it waits for the next
//! tick. The name never falls to zero instances, so no other process can
//! claim it between ticks: the DACL lets nobody else add an instance, and
//! only the very first create, with `FILE_FLAG_FIRST_PIPE_INSTANCE`, could
//! race them, and fails loudly with `ACCESS_DENIED` if it lost. The held
//! instance belongs to the server, so a rebind keeps the name too. At the
//! cap, a new connection is busy-closed and the tick returns `Idle` without
//! charging the supervisor's retry budget.
//!
//! ## Shutdown
//!
//! `request_shutdown()` sets a flag, closes the held instance and wakes any
//! pending `ConnectNamedPipe` by self-connecting via `CreateFileW`; the woken
//! tick re-checks the flag and returns `ShutdownRequested` instead of handing
//! off the self connection. Workers watch the same flag and exit their
//! dispatch loop.
//!
//! ## Testability
//!
//! The Windows transport (`cfg(target_os = "windows")`) is production;
//! cross-platform unit tests use `InMemoryNamedPipeTransport`
//! (`named_pipe_inmem.rs`), which implements the same accept/read/write
//! contract over `mpsc` channels. Real-pipe smoke tests below bind a private
//! pipe name per server, never [`PIPE_NAME`].

#![cfg(target_os = "windows")]
#![allow(unsafe_code)]

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_NONE, OPEN_EXISTING};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    NAMED_PIPE_MODE, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use nrr_service_runtime::connection_slot::{PerPrincipalSlots, MAX_CONNECTIONS_PER_PRINCIPAL};
use nrr_service_runtime::ipc_push::{
    adopt_subscription, flush_push_frames, SubscriptionChange, PUSH_BATCH_SIZE,
    PUSH_SAFETY_INTERVAL,
};
use nrr_service_runtime::task_liveness::TickWatch;
use nrr_service_runtime::{
    AcceptError, AcceptErrorCategory, AcceptOutcome, ActiveSidRegistry, EventBus, IpcAcceptor,
    IpcAuditEmitter, IpcBindError, IpcError, IpcErrorCode, IpcRequestContext, IpcRequestEnvelope,
    IpcResponseEnvelope, IpcRouter, IpcServer, PushWaker,
};

use crate::named_pipe_acl::PipeSecurityAttributes;
use crate::named_pipe_identity::{classify_pipe_client, ClientRejectReason};
use nrr_service_runtime::ipc_inbound::{
    read_request_within, write_response, InboundFrame, FRAME_READ_DEADLINE,
};
use nrr_shared::ipc_wire::{write_frame, WireError};

/// Canonical pipe path. Derived from the cross-OS endpoint SSOT in
/// `nrr-shared::ipc_transport` so the server and the client
/// (`nrr-ipc-client`) can never drift. This module is `#[cfg(windows)]`, so
/// the SSOT resolves to the named-pipe address here. The versioned `-v1`
/// suffix lets us migrate the protocol without breaking running clients.
pub const PIPE_NAME: &str = nrr_shared::ipc_transport::SERVICE_ENDPOINT_ADDRESS;

/// Hard limit on concurrent connections. 32 covers GUI + Tray + a few
/// dev tools comfortably; beyond that the server starts rejecting.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;

/// Pipe in/out buffer size (bytes). Smaller than max message because
/// `PIPE_TYPE_MESSAGE` will fragment on the wire as needed.
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;

/// Read as a byte stream: frames carry their own length. In message read mode
/// a read shorter than the message ends in `ERROR_MORE_DATA`, which read as a
/// dead pipe, so every request past 64 KiB (a large rule set) dropped the
/// connection before the service saw it.
const PIPE_MODE: NAMED_PIPE_MODE =
    NAMED_PIPE_MODE(PIPE_TYPE_MESSAGE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0);

/// How long a freshly connected client may stay silent before the slot is
/// taken back. Generous — a GUI starting on a cold machine is slower than one
/// might think — but finite, which is the whole point. Mirrors the AF_UNIX
/// server's window; the two transports must not disagree on how patient the
/// service is.
const FIRST_FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// How long one push frame may take to reach a subscriber. A client that
/// stopped reading must not park the worker thread that serves it: past this
/// window the subscription is dropped and the connection slot freed.
const PUSH_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// `HANDLE` newtype that is `Send` so we can move pipe handles into
/// worker threads. The underlying handle is exclusively owned by one
/// thread at a time (acceptor hands it off when it spawns the worker;
/// the worker is the sole owner thereafter).
struct SendableHandle(HANDLE);

// SAFETY: HANDLE wraps a *mut c_void. We never share a handle between
// threads concurrently — the accept tick relinquishes ownership when
// it spawns the worker; the worker is the sole owner thereafter.
unsafe impl Send for SendableHandle {}

/// The listening instance that holds the pipe name between accept ticks.
#[derive(Default)]
struct HeldInstance(Mutex<Option<SendableHandle>>);

impl HeldInstance {
    fn take(&self) -> Option<HANDLE> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map(|h| h.0)
    }

    fn hold(&self, pipe: HANDLE) {
        let previous = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(SendableHandle(pipe));
        close_unconnected(previous.map(|h| h.0));
    }

    fn release(&self) {
        close_unconnected(self.take());
    }
}

impl Drop for HeldInstance {
    fn drop(&mut self) {
        self.release();
    }
}

fn close_unconnected(pipe: Option<HANDLE>) {
    if let Some(pipe) = pipe {
        // SAFETY: an instance we created and no worker owns; closed once.
        unsafe {
            let _ = CloseHandle(pipe);
        }
    }
}

/// Null-terminated UTF-16 form of a pipe path, built once per server rather
/// than on every accept tick.
fn wide_pipe_name(name: &str) -> Arc<[u16]> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Production named-pipe IPC server. Holds router + audit references,
/// constructs an acceptor on demand via `bind()`. Cheap to construct —
/// real Win32 work happens in `bind()` and per-tick in `accept_one()`.
pub struct WindowsNamedPipeServer {
    router: Arc<IpcRouter>,
    audit: Arc<dyn IpcAuditEmitter>,
    /// Tracks per-SID active connections. Worker threads call `on_connect`
    /// after identity classification and `on_disconnect` before the pipe
    /// closes. `None` for transports that don't need the registry.
    active_sids: Option<Arc<ActiveSidRegistry>>,
    /// Shared `EventBus` so per-connection worker threads can poll pending
    /// push events for the connection's subscription (if any) and write
    /// push frames on the same pipe. `None` disables push delivery.
    event_bus: Option<Arc<EventBus>>,
    /// Connections per SID. Owned by the server, not the acceptor, so a rebind
    /// does not hand a caller a fresh allowance while its old workers live.
    per_sid: Arc<PerPrincipalSlots<String>>,
    /// [`PIPE_NAME`] in production; a private name per server in tests, so a
    /// test never reaches a live service or a neighbour test's instance.
    pipe_name: Arc<[u16]>,
    /// The accept ticks the hang watchdog watches. A watched server takes a
    /// connection from its own process as the watchdog's poke.
    accept_watch: Option<TickWatch>,
    held: Arc<HeldInstance>,
}

impl WindowsNamedPipeServer {
    /// Construct a server without the per-SID active-connection registry.
    /// The live runtime always wires the registry via
    /// [`Self::new_with_active_sid_registry`]; this registry-less
    /// constructor only survives for unit tests that don't exercise SID
    /// accounting.
    #[cfg(test)]
    pub fn new(router: Arc<IpcRouter>, audit: Arc<dyn IpcAuditEmitter>) -> Self {
        Self {
            router,
            audit,
            active_sids: None,
            event_bus: None,
            per_sid: Arc::default(),
            pipe_name: wide_pipe_name(&Self::unique_test_pipe_name()),
            accept_watch: None,
            held: Arc::default(),
        }
    }

    #[cfg(test)]
    fn unique_test_pipe_name() -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            r"\\.\pipe\NetRuleRouter\test-server-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// The pipe path this server binds, without the terminating NUL.
    #[cfg(test)]
    fn pipe_name(&self) -> String {
        String::from_utf16_lossy(&self.pipe_name[..self.pipe_name.len() - 1])
    }

    /// Attach the shared `EventBus` so worker threads can flush push
    /// frames after a `StatusUpdatesSubscribe` request.
    pub fn with_event_bus(mut self, event_bus: Arc<EventBus>) -> Self {
        self.event_bus = Some(event_bus);
        self
    }

    /// Construct a server that updates `active_sids` for every connection,
    /// so the per-SID apply orchestrator and route coordinator see
    /// membership transitions — a tray connection marks its SID
    /// routing-active, which is what lets enforcement target the user.
    pub fn new_with_active_sid_registry(
        router: Arc<IpcRouter>,
        audit: Arc<dyn IpcAuditEmitter>,
        active_sids: Arc<ActiveSidRegistry>,
    ) -> Self {
        Self {
            router,
            audit,
            active_sids: Some(active_sids),
            event_bus: None,
            per_sid: Arc::default(),
            pipe_name: wide_pipe_name(PIPE_NAME),
            accept_watch: None,
            held: Arc::default(),
        }
    }

    /// Let the hang watchdog see every accept tick.
    pub fn with_accept_watch(mut self, watch: TickWatch) -> Self {
        self.accept_watch = Some(watch);
        self
    }
}

impl IpcServer for WindowsNamedPipeServer {
    fn bind(&self) -> Result<Box<dyn IpcAcceptor>, IpcBindError> {
        let security = PipeSecurityAttributes::for_pipe()
            .map_err(|e| IpcBindError::SecurityDescriptor(e.to_string()))?;
        Ok(Box::new(WindowsNamedPipeAcceptor {
            router: Arc::clone(&self.router),
            audit: Arc::clone(&self.audit),
            security: Arc::new(security),
            active_sids: self.active_sids.clone(),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            worker_shutdown: Arc::new(AtomicBool::new(false)),
            active_count: Arc::new(AtomicUsize::new(0)),
            first_frame_closed_reported: Arc::new(AtomicBool::new(false)),
            first_frame_invalid_reported: Arc::new(AtomicBool::new(false)),
            global_cap_reported: AtomicBool::new(false),
            worker_handles: Arc::new(Mutex::new(Vec::new())),
            event_bus: self.event_bus.clone(),
            per_sid: Arc::clone(&self.per_sid),
            pipe_name: Arc::clone(&self.pipe_name),
            accept_watch: self.accept_watch.clone(),
            held: Arc::clone(&self.held),
            in_connect: Arc::new(AtomicBool::new(false)),
        }))
    }
}

/// Windows-specific acceptor produced by `WindowsNamedPipeServer::bind`.
///
/// Holds the security descriptor (built once per `bind` so SDDL parse
/// errors surface during bind, not on every tick) and the shared shutdown
/// state. `Send + Sync` — the supervisor moves it into a dedicated thread
/// to call `accept_one`, but `request_shutdown` may be called from the
/// supervisor's main thread.
pub struct WindowsNamedPipeAcceptor {
    router: Arc<IpcRouter>,
    audit: Arc<dyn IpcAuditEmitter>,
    /// Owned security descriptor. Wrapped in `Arc` so it survives if the
    /// acceptor is moved across threads. `PipeSecurityAttributes` is
    /// `Send + Sync` (see `named_pipe_acl.rs`).
    security: Arc<PipeSecurityAttributes>,
    /// Per-SID active-connection registry. Workers notify it of connect /
    /// disconnect so the per-user routing orchestrator sees membership
    /// changes.
    active_sids: Option<Arc<ActiveSidRegistry>>,
    /// Set by `request_shutdown`. Checked at the start of `accept_one`
    /// and again after `ConnectNamedPipe` wakes (whether by real client
    /// or self-connect wake from `request_shutdown`).
    shutdown_requested: Arc<AtomicBool>,
    /// Propagates to per-connection worker threads via the `shutdown`
    /// argument of `handle_connection`. Workers break out of their
    /// dispatch loop on the next observation.
    worker_shutdown: Arc<AtomicBool>,
    /// Concurrent connection count. Accept ticks busy-close inbound
    /// connections when the count is at `MAX_CONCURRENT_CONNECTIONS`.
    active_count: Arc<AtomicUsize>,
    first_frame_closed_reported: Arc<AtomicBool>,
    first_frame_invalid_reported: Arc<AtomicBool>,
    global_cap_reported: AtomicBool,
    per_sid: Arc<PerPrincipalSlots<String>>,
    /// Worker handles for `join_workers`. Periodically pruned of
    /// finished entries so the vec does not grow unboundedly.
    worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// Shared `EventBus`. Per-connection workers use it to flush push
    /// frames after their `StatusUpdatesSubscribe` request.
    event_bus: Option<Arc<EventBus>>,
    /// Null-terminated UTF-16 pipe path, shared with the server.
    pipe_name: Arc<[u16]>,
    accept_watch: Option<TickWatch>,
    held: Arc<HeldInstance>,
    /// A tick is waiting in `ConnectNamedPipe`, so a shutdown must wake it.
    in_connect: Arc<AtomicBool>,
}

impl WindowsNamedPipeAcceptor {
    fn create_instance(&self, first: bool) -> Result<HANDLE, AcceptOutcome> {
        // FILE_FLAG_OVERLAPPED: the worker reads on one thread and writes
        // responses and push frames on another; on a synchronous handle the
        // kernel serialises both on one lock and the connection deadlocks after
        // the first round-trip.
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: self.pipe_name is null-terminated UTF-16; the security
        // pointer is valid for the call (held by Arc<self>).
        let pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(self.pipe_name.as_ptr()),
                open_mode,
                PIPE_MODE | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                Some(self.security.as_ptr()),
            )
        };
        if !pipe.is_invalid() {
            return Ok(pipe);
        }
        // SAFETY: GetLastError is thread-local; safe to read.
        let code = unsafe { windows::Win32::Foundation::GetLastError().0 };
        if first && code == ERROR_ACCESS_DENIED.0 {
            tracing::error!(
                target: "nrr::ipc",
                msg_key = "svc-ipc-pipe-name-taken",
                "the service pipe name is held by another process; clients may be talking to it"
            );
            return Err(AcceptOutcome::Err(AcceptError {
                category: AcceptErrorCategory::PipeNameTaken,
                message: "pipe name is held by another process".to_string(),
            }));
        }
        Err(AcceptOutcome::Err(AcceptError {
            category: AcceptErrorCategory::PipeCreate,
            message: format!("CreateNamedPipeW failed: 0x{code:08X}"),
        }))
    }

    /// Claim the next instance while the current one is still open. Without
    /// it the name is merely un-held for a moment, as before: the next tick
    /// creates one, demanding the first instance if no worker holds any.
    fn hold_next(&self) {
        match self.create_instance(false) {
            Ok(next) => self.held.hold(next),
            Err(_) => tracing::warn!(
                target: "nrr::ipc",
                "the next service pipe instance could not be created ahead of the handoff"
            ),
        }
    }
}

impl IpcAcceptor for WindowsNamedPipeAcceptor {
    fn accept_one(&self) -> AcceptOutcome {
        if self.shutdown_requested.load(Ordering::SeqCst) {
            self.held.release();
            return AcceptOutcome::ShutdownRequested;
        }
        let _tick = self.accept_watch.as_ref().map(TickWatch::tick);
        tracing::trace!(
            target: "nrr::ipc",
            active_count = self.active_count.load(Ordering::SeqCst),
            "accept tick"
        );

        let pipe = match self.held.take() {
            Some(pipe) => pipe,
            // Holding nothing at all, only the first instance will do.
            None => match self.create_instance(self.active_count.load(Ordering::SeqCst) == 0) {
                Ok(pipe) => pipe,
                Err(outcome) => return outcome,
            },
        };
        // Published before the flag is read, as `request_shutdown` does the
        // reverse: one of the two always sees the other.
        self.in_connect.store(true, Ordering::SeqCst);
        if self.shutdown_requested.load(Ordering::SeqCst) {
            self.in_connect.store(false, Ordering::SeqCst);
            close_unconnected(Some(pipe));
            return AcceptOutcome::ShutdownRequested;
        }

        tracing::trace!(target: "nrr::ipc", "pipe instance created, awaiting connect");
        // Overlapped ConnectNamedPipe: create a transient event, pass it
        // via OVERLAPPED. If the call returns ERROR_IO_PENDING the wait
        // is performed via GetOverlappedResult; ERROR_PIPE_CONNECTED means
        // the client raced ahead and is already attached. The event handle
        // is closed before we move on.
        //
        // SAFETY: pipe is a valid overlapped pipe handle; overlapped struct
        // lives on this stack frame until the wait completes; event handle
        // is owned and closed below.
        let connect_event = unsafe { CreateEventW(None, false, false, PCWSTR::null()) };
        let connect_event = match connect_event {
            Ok(h) if !h.is_invalid() => h,
            _ => {
                let code = unsafe { windows::Win32::Foundation::GetLastError().0 };
                unsafe {
                    let _ = CloseHandle(pipe);
                }
                return AcceptOutcome::Err(AcceptError {
                    category: AcceptErrorCategory::PipeCreate,
                    message: format!("CreateEventW failed: 0x{code:08X}"),
                });
            }
        };
        let mut overlapped: OVERLAPPED = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
        overlapped.hEvent = connect_event;
        let connect_result = unsafe { ConnectNamedPipe(pipe, Some(&mut overlapped)) };
        let connected = match connect_result {
            Ok(()) => true,
            Err(e) => {
                let code = e.code().0 as u32;
                if code == 0x80070217 || code == 535 {
                    // ERROR_PIPE_CONNECTED — client already attached. The
                    // Windows bindings normally return the HRESULT form.
                    true
                } else if code == 0x800703E5 || code == 997 {
                    // ERROR_IO_PENDING (997 / 0x800703E5 HRESULT form) —
                    // wait for completion via GetOverlappedResult.
                    let mut transferred: u32 = 0;
                    match unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, true) }
                    {
                        Ok(()) => true,
                        Err(_) => false,
                    }
                } else {
                    false
                }
            }
        };
        unsafe {
            let _ = CloseHandle(connect_event);
        }
        self.in_connect.store(false, Ordering::SeqCst);
        tracing::trace!(target: "nrr::ipc", connected, "connect completed");

        // Re-check shutdown — if request_shutdown ran during ConnectNamedPipe,
        // the wake came from our own self-connect, not a real client.
        if self.shutdown_requested.load(Ordering::SeqCst) {
            // SAFETY: pipe is the handle we created above.
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            return AcceptOutcome::ShutdownRequested;
        }

        // Before this instance is closed or handed over, whichever way the
        // tick goes from here.
        self.hold_next();

        if !connected {
            // SAFETY: pipe is valid; we close on transient error path. The
            // supervisor will tick again without charging policy budget.
            unsafe {
                let _ = CloseHandle(pipe);
            }
            return AcceptOutcome::Idle;
        }

        // The watchdog's poke has done its job by ending this tick; served, it
        // would be rejected and logged at every look.
        if self.accept_watch.is_some() && client_is_this_process(pipe) {
            // SAFETY: pipe is the handle we created above.
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            return AcceptOutcome::Idle;
        }

        // Throttle: busy-close if at cap. Idle outcome — the supervisor keeps
        // ticking; this is normal load shedding, not policy failure.
        if self.active_count.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
            if !self.global_cap_reported.swap(true, Ordering::Relaxed) {
                tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-global-connection-cap", "service connection capacity reached");
            }
            send_busy_close(pipe);
            return AcceptOutcome::Idle;
        }

        tracing::debug!(target: "nrr::ipc", "client connected, spawning worker");
        // Hand off to a per-connection worker thread.
        let router_clone = Arc::clone(&self.router);
        let audit_clone = Arc::clone(&self.audit);
        let active_clone = Arc::clone(&self.active_count);
        let worker_shutdown_clone = Arc::clone(&self.worker_shutdown);
        let registry_clone = self.active_sids.clone();
        let event_bus_clone = self.event_bus.clone();
        let per_sid_clone = Arc::clone(&self.per_sid);
        let first_frame_closed_reported = Arc::clone(&self.first_frame_closed_reported);
        let first_frame_invalid_reported = Arc::clone(&self.first_frame_invalid_reported);
        // The slot is a GUARD, not a pair of counter writes: a panic in
        // dispatch unwinds past a trailing `fetch_sub` and leaks the slot, and
        // thirty-two of those close the transport for good.
        let slot = nrr_service_runtime::connection_slot::ConnectionSlot::claim(active_clone);
        let pipe_send = SendableHandle(pipe);
        let spawn_result = thread::Builder::new()
            .name("nrr-ipc-worker".into())
            .spawn(move || {
                let _slot = slot;
                handle_connection(
                    pipe_send,
                    router_clone,
                    audit_clone,
                    worker_shutdown_clone,
                    registry_clone,
                    event_bus_clone,
                    ConnectionGuardState {
                        per_sid: per_sid_clone,
                        first_frame_closed_reported,
                        first_frame_invalid_reported,
                    },
                );
            });

        match spawn_result {
            Ok(handle) => {
                if let Ok(mut guard) = self.worker_handles.lock() {
                    // Opportunistically prune finished workers.
                    guard.retain(|j| !j.is_finished());
                    guard.push(handle);
                }
                AcceptOutcome::Connected
            }
            Err(e) => {
                // The guard was moved into the closure that failed to spawn, so
                // it has already released the slot.
                send_busy_close(pipe);
                AcceptOutcome::Err(AcceptError {
                    category: AcceptErrorCategory::WorkerSpawn,
                    message: format!("worker thread spawn failed: {e}"),
                })
            }
        }
    }

    fn request_shutdown(&self) {
        // Order matters: flip flags first so any thread that wakes immediately
        // after our self-connect sees them and exits.
        self.shutdown_requested.store(true, Ordering::SeqCst);
        self.worker_shutdown.store(true, Ordering::SeqCst);
        // Closed before the wake, or the wake could connect to it instead of
        // the instance the tick waits on.
        self.held.release();
        if self.in_connect.load(Ordering::SeqCst) {
            wake_pending_accept(&self.pipe_name);
        }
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

impl Drop for WindowsNamedPipeAcceptor {
    fn drop(&mut self) {
        // Best-effort: signal shutdown so any pending accept_one tick exits.
        // Workers are NOT joined here — supervisor owns drain ordering and
        // must call join_workers() explicitly. The held instance stays with
        // the server: a rebind drops this acceptor and keeps the name.
        self.shutdown_requested.store(true, Ordering::SeqCst);
        self.worker_shutdown.store(true, Ordering::SeqCst);
        if self.in_connect.load(Ordering::SeqCst) {
            wake_pending_accept(&self.pipe_name);
        }
    }
}

/// Unblock a pending `ConnectNamedPipe` by connecting to it ourselves; the
/// woken tick sees the shutdown flag. Best-effort: with no instance up the
/// open fails and the next tick's flag check does the job.
fn wake_pending_accept(pipe_name_wide: &[u16]) {
    if let Some(client) = open_client(pipe_name_wide) {
        // SAFETY: the handle was just opened here and is closed once.
        unsafe {
            let _ = CloseHandle(client);
        }
    }
}

/// A client end of our own pipe; `None` when no instance is listening. Never
/// waits for one.
fn open_client(pipe_name_wide: &[u16]) -> Option<HANDLE> {
    // SAFETY: `pipe_name_wide` is null-terminated UTF-16; the caller owns the
    // returned handle.
    unsafe {
        CreateFileW(
            PCWSTR(pipe_name_wide.as_ptr()),
            nrr_shared::ipc_transport::SERVICE_PIPE_CLIENT_ACCESS,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            HANDLE::default(),
        )
    }
    .ok()
}

/// Whether the client on `pipe` is this process.
fn client_is_this_process(pipe: HANDLE) -> bool {
    let mut pid: u32 = 0;
    // SAFETY: `pipe` is a connected pipe handle we own; `pid` outlives the call.
    let found = unsafe { GetNamedPipeClientProcessId(pipe, &mut pid as *mut u32) }.is_ok();
    found && pid == std::process::id()
}

/// The hang watchdog's poke at the service pipe: it ends a waiting accept tick,
/// so a live acceptor turns once per look. The client end is held until the
/// next poke, so the acceptor reads its pid from an open connection.
pub struct SelfPoke {
    pipe_name: Arc<[u16]>,
    held: Mutex<Option<SendableHandle>>,
}

impl SelfPoke {
    pub fn service_pipe() -> Self {
        Self::of(wide_pipe_name(PIPE_NAME))
    }

    fn of(pipe_name: Arc<[u16]>) -> Self {
        Self {
            pipe_name,
            held: Mutex::new(None),
        }
    }

    pub fn poke(&self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        close_held(held.take());
        *held = open_client(&self.pipe_name).map(SendableHandle);
    }
}

impl Drop for SelfPoke {
    fn drop(&mut self) {
        let held = self.held.get_mut().unwrap_or_else(PoisonError::into_inner);
        close_held(held.take());
    }
}

fn close_held(handle: Option<SendableHandle>) {
    if let Some(handle) = handle {
        // SAFETY: opened by `open_client`, owned by the poke, closed once.
        unsafe {
            let _ = CloseHandle(handle.0);
        }
    }
}

/// Send a busy-close on a pipe instance and shut it down: the global cap, or
/// the caller's own share of it.
fn send_busy_close(pipe: HANDLE) {
    // Best-effort: no router involvement here, just a synthetic
    // response to communicate the rejection to a client that opened
    // the pipe expecting normal protocol.
    let _ = write_busy_response(pipe);
    // SAFETY: pipe is a valid handle we own.
    unsafe {
        let _ = DisconnectNamedPipe(pipe);
        let _ = CloseHandle(pipe);
    }
}

fn write_busy_response(pipe: HANDLE) -> Result<(), WireError> {
    let mut writer = PipeIo::new(pipe).map_err(WireError::Io)?;
    writer.set_timeout(Some(PUSH_WRITE_TIMEOUT));
    let env = IpcResponseEnvelope {
        request_id: String::new(),
        correlation_id: String::new(),
        operation_id: None,
        ok: false,
        stale: false,
        diagnostics_id: None,
        user_action_required: false,
        payload: None,
        error: Some(IpcError {
            code: IpcErrorCode::Internal,
            message: "service is busy; max concurrent connections reached".into(),
            diagnostics_id: None,
        }),
    };
    write_frame(&mut writer, &env)
}

struct ConnectionGuardState {
    per_sid: Arc<PerPrincipalSlots<String>>,
    first_frame_closed_reported: Arc<AtomicBool>,
    first_frame_invalid_reported: Arc<AtomicBool>,
}

/// Worker per-connection loop: identity check, then frame-by-frame dispatch.
fn handle_connection(
    pipe: SendableHandle,
    router: Arc<IpcRouter>,
    audit: Arc<dyn IpcAuditEmitter>,
    shutdown: Arc<AtomicBool>,
    active_sids: Option<Arc<ActiveSidRegistry>>,
    event_bus: Option<Arc<EventBus>>,
    guards: ConnectionGuardState,
) {
    let ConnectionGuardState {
        per_sid,
        first_frame_closed_reported,
        first_frame_invalid_reported,
    } = guards;
    let pipe = pipe.0;
    // TODO: `audit` is unused; a rejected client (svc-ipc-client-rejected) is
    // only logged, and a transport-level emitter would put it in the audit trail.
    let _ = audit;

    // Step 1: identity check. On reject, write a Forbidden response and close.
    let identity = match classify_pipe_client(pipe) {
        Ok(id) => {
            tracing::debug!(
                target: "nrr::ipc",
                profile = ?id.profile,
                elevated = id.caller_is_elevated,
                pid = id.process_id,
                "client accepted"
            );
            id
        }
        Err(reason) => {
            tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-client-rejected", ?reason, "client rejected");
            let _ = write_reject_response(pipe, &reason);
            close_pipe(pipe);
            return;
        }
    };

    let Some(_sid_slot) = per_sid.claim(&identity.caller_sid) else {
        tracing::warn!(
            target: "nrr::ipc",
            msg_key = "svc-ipc-principal-connection-cap",
            sid = %identity.caller_sid,
            cap = MAX_CONNECTIONS_PER_PRINCIPAL,
            "refused a connection: this account already holds its share of the service's connection slots"
        );
        send_busy_close(pipe);
        return;
    };

    // Register this connection with the per-SID registry. RAII guard
    // pattern so on_disconnect always runs, including on early `break`
    // from the dispatch loop.
    let registry_profile = if identity.profile == nrr_shared::ipc::IpcClientProfile::TrayLightweight
        && crate::named_pipe_identity::in_service_session(identity.process_id)
    {
        // Known to the registry, but not a routing signal.
        nrr_shared::ipc::IpcClientProfile::GuiInteractive
    } else {
        identity.profile
    };
    let _registry_guard = active_sids.as_ref().map(|reg| {
        ActiveSidConnectionGuard::new(Arc::clone(reg), &identity.caller_sid, registry_profile)
    });

    // Reader sub-thread: the main loop needs to interleave request reads
    // with periodic EventBus polls, which isn't feasible with blocking
    // ReadFile on a synchronous pipe handle. A dedicated reader thread
    // does blocking reads and forwards each frame via mpsc; the main loop
    // uses recv_timeout to alternate between dispatching requests and
    // flushing push frames.
    let reader_pipe = SendableHandle(pipe);
    let reader_identity = identity.message_identity.clone();
    let (reader_tx, reader_rx) = std::sync::mpsc::sync_channel::<ReaderMsg>(8);
    let wake_tx = reader_tx.clone();
    // Helper fn boundary defeats Rust 2021 disjoint capture, which would
    // otherwise capture only the inner `HANDLE` field of `SendableHandle`
    // and bypass the `unsafe impl Send` on the wrapper.
    let reader_handle = thread::Builder::new()
        .name("nrr-ipc-reader".into())
        .spawn(move || {
            run_reader_loop(
                reader_pipe,
                reader_identity,
                reader_tx,
                first_frame_closed_reported,
                first_frame_invalid_reported,
            )
        })
        .ok();

    let mut writer = match PipeIo::new(pipe) {
        Ok(mut w) => {
            // Bound every write to this client, responses as well as push
            // frames. A peer that stopped reading is indistinguishable from a
            // slow one until the window expires, and an unbounded write parks
            // the worker thread — with it, one of the 32 connection slots — for
            // as long as that peer cares to sulk. Past the window the write
            // fails, the loop breaks, and teardown drops the subscription.
            w.set_timeout(Some(PUSH_WRITE_TIMEOUT));
            w
        }
        Err(e) => {
            tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-writer-setup-failed", error = %e, "writer setup failed, dropping connection");
            close_pipe(pipe);
            return;
        }
    };
    let mut subscription_id: Option<String> = None;
    // The executable proves the ctl ceiling. Until it successfully declares a
    // kind, admit only its existing read-only surface on this connection.
    let mut ctl_declared_profile = None;

    // Step 2: serve frames until error or shutdown.
    while !shutdown.load(Ordering::SeqCst) {
        match reader_rx.recv_timeout(PUSH_SAFETY_INTERVAL) {
            Ok(ReaderMsg::Request(request)) => {
                tracing::trace!(
                    target: "nrr::ipc",
                    op = request.operation.slug(),
                    request_id = %request.request_id,
                    "request received"
                );
                let ctl_next_profile = if identity.profile
                    == nrr_shared::ipc::IpcClientProfile::CtlAutomation
                    && request.operation == nrr_shared::ipc::IpcOperationName::ContractNegotiate
                {
                    serde_json::from_value::<nrr_shared::ipc_payloads::ContractNegotiateRequest>(
                        request.payload.clone(),
                    )
                    .ok()
                    .map(|negotiation| {
                        narrowed_ctl_profile(
                            identity.profile,
                            ctl_declared_profile,
                            negotiation.client_kind.declared_ceiling(),
                        )
                    })
                } else {
                    None
                };
                let request_profile = if identity.profile
                    == nrr_shared::ipc::IpcClientProfile::CtlAutomation
                {
                    ctl_declared_profile.unwrap_or(nrr_shared::ipc::IpcClientProfile::CtlReadOnly)
                } else {
                    identity.profile
                };
                let ctx = IpcRequestContext {
                    client_profile: request_profile,
                    caller_is_elevated: identity.caller_is_elevated,
                    caller_principal: nrr_service_runtime::UserPrincipal::from_windows_sid(
                        &identity.caller_sid,
                    )
                    .ok(),
                    // The caller elevates itself here (the broker), so the
                    // service never has to ask an authority about it.
                    caller_pid: None,
                };

                let response = router.dispatch(request, ctx);
                if response.ok {
                    if let Some(profile) = ctl_next_profile {
                        ctl_declared_profile = Some(profile);
                    }
                }
                tracing::trace!(
                    target: "nrr::ipc",
                    ok = response.ok,
                    has_error = response.error.is_some(),
                    "request dispatched"
                );

                // The push pump flushes the connection's newest subscription;
                // the handler returns its id in the payload.
                match adopt_subscription(&mut subscription_id, &response, event_bus.as_deref()) {
                    SubscriptionChange::Unchanged => {}
                    SubscriptionChange::Opened(sub_id) => {
                        attach_waker(event_bus.as_deref(), &sub_id, &wake_tx);
                        tracing::info!(
                        target: "nrr::ipc-push",
                        msg_key = "push-subscription-opened",
                        subscription_id = %sub_id,
                        profile = ?identity.profile,
                        subscribers = event_bus.as_ref().map(|b| b.subscriber_count()).unwrap_or(0),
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
                            profile = ?identity.profile,
                            "push subscription replaced by a re-subscribe on the same connection"
                        );
                    }
                }

                if let Err(e) = write_response(&mut writer, &response) {
                    tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-response-write-failed", error = %e, "response write failed, closing connection");
                    break;
                }
            }
            Ok(ReaderMsg::Unsupported(answer)) => {
                if let Err(e) = write_frame(&mut writer, answer.as_ref()) {
                    tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-response-write-failed", error = %e, "response write failed, closing connection");
                    break;
                }
            }
            Ok(ReaderMsg::Malformed) => {
                let _ = write_frame(
                    &mut writer,
                    &IpcResponseEnvelope {
                        request_id: String::new(),
                        correlation_id: String::new(),
                        operation_id: None,
                        ok: false,
                        stale: false,
                        diagnostics_id: None,
                        user_action_required: false,
                        payload: None,
                        error: Some(IpcError {
                            code: IpcErrorCode::MalformedRequest,
                            message: "frame decode failed".into(),
                            diagnostics_id: None,
                        }),
                    },
                );
                break;
            }
            Ok(ReaderMsg::Closed) => break,
            Ok(ReaderMsg::PushWake) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // A publish woke us, or the safety tick fired. Only flushes
                // when this connection has subscribed AND the bus is wired.
                if let (Some(sub_id), Some(bus)) = (subscription_id.as_ref(), event_bus.as_ref()) {
                    let failed = flush_push_frames(bus, sub_id, PUSH_BATCH_SIZE, |env| {
                        write_frame(&mut writer, env).map_err(|e| e.to_string())
                    });
                    if failed {
                        break;
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Drop subscription so EventBus stops accumulating events for it.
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

    // Disconnect, cancel, JOIN, and only then close.
    //
    // The reader may be parked in an overlapped `ReadFile` on this handle.
    // Closing it underneath and walking away leaves that thread reading a handle
    // VALUE the next `CreateNamedPipeW` is free to reuse — a live reader on
    // someone else's kernel object. So the reader has to be joined; the ordering
    // is what makes that join finite.
    //
    // `DisconnectNamedPipe` comes FIRST because `CancelIoEx` alone only kills
    // what is pending RIGHT NOW: the reader could submit a fresh read in the
    // window between the cancel and the join, and that read — past the
    // first-frame window, so unbounded — would never return. A disconnected
    // instance fails a read immediately instead of parking it, which closes the
    // window. `CancelIoEx` then releases whatever was already in flight.
    //
    // SAFETY: `pipe` is still open and owned here — that is precisely why the
    // close comes last, after the only other thread that touches it has exited.
    unsafe {
        let _ = DisconnectNamedPipe(pipe);
        let _ = CancelIoEx(pipe, None);
    }
    if let Some(reader) = reader_handle {
        let _ = reader.join();
    }
    // SAFETY: the reader has exited, so nothing else holds this handle.
    unsafe {
        let _ = CloseHandle(pipe);
    }
    // _registry_guard drops here → on_disconnect.
}

fn narrowed_ctl_profile(
    observed: nrr_shared::ipc::IpcClientProfile,
    current: Option<nrr_shared::ipc::IpcClientProfile>,
    declared: nrr_shared::ipc::IpcClientProfile,
) -> nrr_shared::ipc::IpcClientProfile {
    current.unwrap_or(observed).narrowed_by(declared)
}

/// Message types from the reader sub-thread to the main connection loop.
/// Bounded mpsc keeps the reader from racing too far ahead of the
/// dispatcher.
enum ReaderMsg {
    Request(IpcRequestEnvelope),
    /// An operation this service does not know: answered, connection kept.
    Unsupported(Box<IpcResponseEnvelope>),
    Malformed,
    Closed,
    /// The bus published something this connection's subscriber is owed.
    PushWake,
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

/// Body of the per-connection reader thread. Lives behind a fn boundary
/// so Rust 2021's disjoint capture analysis does not flag the closure as
/// `!Send` when it accesses the `HANDLE` field of `SendableHandle`.
fn run_reader_loop(
    pipe: SendableHandle,
    expected_identity: Option<crate::named_pipe_identity::MessageIdentity>,
    reader_tx: std::sync::mpsc::SyncSender<ReaderMsg>,
    first_frame_closed_reported: Arc<AtomicBool>,
    first_frame_invalid_reported: Arc<AtomicBool>,
) {
    let mut io = match PipeIo::new(pipe.0) {
        Ok(io) => io,
        Err(e) => {
            tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-reader-setup-failed", error = %e, "reader setup failed, closing connection");
            let _ = reader_tx.send(ReaderMsg::Closed);
            return;
        }
    };
    // Idle window for the FIRST frame only. A connection that says nothing holds
    // one of 32 slots for as long as it likes, and 32 silent connections make
    // the service unreachable without a single malformed byte. After the first
    // frame the window comes off: a subscriber legitimately sits quiet for hours
    // waiting to be pushed to, and cutting it would break the very thing the
    // connection is for. Every frame, once begun, has FRAME_READ_DEADLINE to end.
    let mut first = true;
    loop {
        let idle = first.then_some(FIRST_FRAME_IDLE_TIMEOUT);
        let msg = match read_request_within(&mut io, idle, FRAME_READ_DEADLINE, |io, t| {
            io.set_timeout(t)
        }) {
            Ok(InboundFrame::Request(req)) => {
                let needs_identity = matches!(
                    req.operation,
                    nrr_shared::ipc::IpcOperationName::DnsObservationStart
                        | nrr_shared::ipc::IpcOperationName::DnsObservationGet
                );
                if needs_identity
                    && !crate::named_pipe_identity::verify_pipe_message(
                        pipe.0,
                        expected_identity.as_ref(),
                    )
                {
                    tracing::warn!(target: "nrr::ipc", "DNS request message identity was not confirmed");
                    ReaderMsg::Closed
                } else {
                    ReaderMsg::Request(req)
                }
            }
            Ok(InboundFrame::UnsupportedOperation(answer)) => ReaderMsg::Unsupported(answer),
            Err(e) if first && e.is_transport_dead() => {
                if !first_frame_closed_reported.swap(true, Ordering::Relaxed) {
                    tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-first-frame-closed", "client connection closed before the first frame");
                }
                ReaderMsg::Closed
            }
            Err(e) if e.is_transport_dead() => ReaderMsg::Closed,
            // Nothing arrived in the window — a read that timed out reaches us
            // as a broken frame. Treat it as a client that never introduced
            // itself and give the slot back, rather than as a protocol offence.
            Err(_) if first => {
                if !first_frame_invalid_reported.swap(true, Ordering::Relaxed) {
                    tracing::warn!(target: "nrr::ipc", msg_key = "svc-ipc-first-frame-invalid", "client sent an invalid first frame");
                }
                ReaderMsg::Closed
            }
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
}

/// RAII guard that calls `ActiveSidRegistry::on_connect` on construction
/// and `on_disconnect` on drop, keeping connection accounting balanced
/// even when the dispatch loop exits via `break` from a malformed frame,
/// EOF, or supervisor shutdown.
struct ActiveSidConnectionGuard {
    registry: Arc<ActiveSidRegistry>,
    sid: String,
    profile: nrr_shared::ipc::IpcClientProfile,
}

impl ActiveSidConnectionGuard {
    fn new(
        registry: Arc<ActiveSidRegistry>,
        sid: &str,
        profile: nrr_shared::ipc::IpcClientProfile,
    ) -> Self {
        registry.on_connect(sid, profile);
        Self {
            registry,
            sid: sid.to_string(),
            profile,
        }
    }
}

impl Drop for ActiveSidConnectionGuard {
    fn drop(&mut self) {
        self.registry.on_disconnect(&self.sid, self.profile);
    }
}

fn write_reject_response(pipe: HANDLE, reason: &ClientRejectReason) -> Result<(), WireError> {
    let mut io = PipeIo::new(pipe).map_err(WireError::Io)?;
    io.set_timeout(Some(PUSH_WRITE_TIMEOUT));
    let env = IpcResponseEnvelope {
        request_id: String::new(),
        correlation_id: String::new(),
        operation_id: None,
        ok: false,
        stale: false,
        diagnostics_id: None,
        user_action_required: false,
        payload: None,
        error: Some(IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!("client rejected: {reason}"),
            diagnostics_id: None,
        }),
    };
    write_frame(&mut io, &env)
}

fn close_pipe(pipe: HANDLE) {
    // SAFETY: pipe is a valid handle owned by the worker.
    unsafe {
        let _ = DisconnectNamedPipe(pipe);
        let _ = CloseHandle(pipe);
    }
}

/// `Read`/`Write` adapter for an overlapped Windows pipe handle.
///
/// The pipe is created with `FILE_FLAG_OVERLAPPED` so that the reader
/// sub-thread and the main worker thread can perform ReadFile / WriteFile
/// concurrently without kernel I/O lock
/// serialisation. Each PipeIo owns its own auto-reset event used as
/// the `OVERLAPPED.hEvent` for every call; the event is closed on drop.
struct PipeIo {
    pipe: HANDLE,
    event: HANDLE,
    /// Deadline for a single I/O. `None` waits as long as it takes — correct for
    /// a subscriber that legitimately sits quiet for hours, wrong for a client
    /// that has stopped reading.
    timeout: Option<Duration>,
}

impl PipeIo {
    fn new(pipe: HANDLE) -> std::io::Result<Self> {
        // SAFETY: bManualReset=false, bInitialState=false — auto-reset
        // event that starts unsignaled. Owned by this PipeIo and closed
        // on drop.
        let event = unsafe { CreateEventW(None, false, false, PCWSTR::null()) }
            .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
        if event.is_invalid() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            pipe,
            event,
            timeout: None,
        })
    }

    fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    /// Wait for the pending operation to finish, giving up after `self.timeout`.
    ///
    /// A named pipe has no `set_read_timeout`, so the window is enforced by
    /// waiting on the operation's own event and cancelling what has not
    /// completed. The reap after `CancelIoEx` is NOT optional and NOT a
    /// courtesy: until the kernel reports the operation finished it may still
    /// write into `overlapped` and the caller's buffer, both of which live on a
    /// stack frame that is about to go away.
    fn await_overlapped(
        &self,
        overlapped: &mut OVERLAPPED,
        transferred: &mut u32,
    ) -> std::io::Result<()> {
        let Some(timeout) = self.timeout else {
            // SAFETY: the operation is pending on `overlapped`, which outlives
            // this call; blocking here is what keeps that true.
            return unsafe { GetOverlappedResult(self.pipe, overlapped, transferred, true) }
                .map_err(|e| std::io::Error::from_raw_os_error(e.code().0));
        };
        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: `self.event` is this PipeIo's own auto-reset event, set as
        // `overlapped.hEvent` by the caller before submitting the I/O.
        let waited = unsafe { WaitForSingleObject(self.event, millis) };
        if waited == WAIT_OBJECT_0 {
            // SAFETY: the event is signalled, so the operation has completed.
            return unsafe { GetOverlappedResult(self.pipe, overlapped, transferred, false) }
                .map_err(|e| std::io::Error::from_raw_os_error(e.code().0));
        }
        // SAFETY: cancels only this operation on this handle, then blocks until
        // the kernel is done with `overlapped` — see the note above.
        unsafe {
            let _ = CancelIoEx(self.pipe, Some(&*overlapped));
            let _ = GetOverlappedResult(self.pipe, overlapped, transferred, true);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "named pipe I/O exceeded its window",
        ))
    }
}

impl Drop for PipeIo {
    fn drop(&mut self) {
        if !self.event.is_invalid() {
            // SAFETY: event handle came from CreateEventW in `new`.
            unsafe {
                let _ = CloseHandle(self.event);
            }
        }
    }
}

// SAFETY: PipeIo wraps a raw HANDLE which is `*mut c_void` and not
// auto-`Send`. PipeIo must move into a reader sub-thread so the main
// connection loop can use `mpsc::recv_timeout` to interleave
// request dispatch with EventBus push pumps. The handle is exclusively
// owned by whichever thread holds the PipeIo at any moment — the main
// thread keeps a writer-side PipeIo while the reader thread owns its
// own (built from the same HANDLE; with FILE_FLAG_OVERLAPPED the two
// concurrent I/Os do not serialise at the kernel I/O lock).
unsafe impl Send for PipeIo {}

impl Read for PipeIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows::Win32::Storage::FileSystem::ReadFile;
        // SAFETY: OVERLAPPED is zeroed; we set hEvent before submitting.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
        overlapped.hEvent = self.event;
        // SAFETY: pipe is a valid overlapped handle for the lifetime of
        // this PipeIo; overlapped+event live on the stack until the
        // wait completes via GetOverlappedResult.
        let result = unsafe { ReadFile(self.pipe, Some(buf), None, Some(&mut overlapped)) };
        let mut bytes_read: u32 = 0;
        match result {
            Ok(()) => {
                unsafe {
                    GetOverlappedResult(self.pipe, &overlapped, &mut bytes_read, false)
                        .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
                }
                Ok(bytes_read as usize)
            }
            Err(_) => {
                let last = unsafe { windows::Win32::Foundation::GetLastError().0 };
                // ERROR_IO_PENDING (997) — wait for completion.
                if last == 997 {
                    self.await_overlapped(&mut overlapped, &mut bytes_read)?;
                    Ok(bytes_read as usize)
                } else {
                    Err(std::io::Error::from_raw_os_error(last as i32))
                }
            }
        }
    }
}

impl Write for PipeIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use windows::Win32::Storage::FileSystem::WriteFile;
        // SAFETY: same lifetime contract as `read` above.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
        overlapped.hEvent = self.event;
        let result = unsafe { WriteFile(self.pipe, Some(buf), None, Some(&mut overlapped)) };
        let mut bytes_written: u32 = 0;
        match result {
            Ok(()) => {
                unsafe {
                    GetOverlappedResult(self.pipe, &overlapped, &mut bytes_written, false)
                        .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
                }
                Ok(bytes_written as usize)
            }
            Err(_) => {
                let last = unsafe { windows::Win32::Foundation::GetLastError().0 };
                if last == 997 {
                    self.await_overlapped(&mut overlapped, &mut bytes_written)?;
                    Ok(bytes_written as usize)
                } else {
                    Err(std::io::Error::from_raw_os_error(last as i32))
                }
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        use windows::Win32::Storage::FileSystem::FlushFileBuffers;
        // SAFETY: pipe is a valid handle.
        unsafe { FlushFileBuffers(self.pipe) }
            .map_err(|e: windows::core::Error| std::io::Error::from_raw_os_error(e.code().0))
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_handshake_never_widens_an_earlier_declaration() {
        use nrr_shared::ipc::IpcClientProfile::{
            CtlReadOnly, CtlRulesWriter, Denied, GuiInteractive,
        };
        assert_eq!(
            narrowed_ctl_profile(CtlRulesWriter, None, CtlReadOnly),
            CtlReadOnly
        );
        assert_eq!(
            narrowed_ctl_profile(CtlRulesWriter, None, CtlRulesWriter),
            CtlRulesWriter
        );
        assert_eq!(
            narrowed_ctl_profile(CtlRulesWriter, Some(CtlReadOnly), CtlRulesWriter),
            Denied
        );
        assert_eq!(
            narrowed_ctl_profile(CtlRulesWriter, None, GuiInteractive),
            Denied
        );
        assert_eq!(
            narrowed_ctl_profile(CtlRulesWriter, Some(Denied), CtlRulesWriter),
            Denied
        );
    }

    #[test]
    fn connection_writer_cannot_change_a_prior_rules_or_read_only_declaration() {
        use nrr_shared::ipc::IpcClientProfile::{
            CtlAutomation, CtlConnectionWriter, CtlReadOnly, CtlRulesWriter, Denied,
        };
        assert_eq!(
            narrowed_ctl_profile(CtlAutomation, None, CtlConnectionWriter),
            CtlConnectionWriter
        );
        assert_eq!(
            narrowed_ctl_profile(CtlAutomation, Some(CtlReadOnly), CtlConnectionWriter),
            Denied
        );
        assert_eq!(
            narrowed_ctl_profile(CtlAutomation, Some(CtlRulesWriter), CtlConnectionWriter),
            Denied
        );
    }
    use nrr_service_runtime::{IpcHandlerRegistry, NoopIpcAuditEmitter};
    use nrr_shared::ipc_wire::read_frame;

    #[test]
    fn pipe_name_is_versioned() {
        assert!(PIPE_NAME.ends_with("-v1"));
        assert!(PIPE_NAME.starts_with(r"\\.\pipe\"));
    }

    #[test]
    fn max_concurrent_connections_is_documented_value() {
        assert_eq!(MAX_CONCURRENT_CONNECTIONS, 32);
    }

    #[test]
    fn a_peer_closed_before_its_first_frame_leaves_a_bounded_diagnostic() {
        use tracing_subscriber::layer::SubscriberExt;
        let dir = tempfile::TempDir::new().expect("temp dir");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        tracing::subscriber::with_default(subscriber, || {
            let reported = Arc::new(AtomicBool::new(false));
            for _ in 0..2 {
                let (server, client) = overlapped_pipe_pair("first-frame-diagnostic");
                // SAFETY: this test owns the connected client handle.
                unsafe {
                    let _ = CloseHandle(client);
                }
                let (tx, _rx) = std::sync::mpsc::sync_channel(8);
                run_reader_loop(
                    SendableHandle(server),
                    None,
                    tx,
                    Arc::clone(&reported),
                    Arc::new(AtomicBool::new(false)),
                );
                // SAFETY: the reader returned and this test owns the server handle.
                unsafe {
                    let _ = CloseHandle(server);
                }
            }
        });
        let logs = std::fs::read_dir(dir.path())
            .expect("logs")
            .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
            .collect::<String>();
        assert_eq!(
            logs.matches("diag.event.svc-ipc-first-frame-closed")
                .count(),
            1,
            "{logs}"
        );
    }

    #[test]
    fn a_malformed_first_frame_leaves_a_bounded_diagnostic_without_content() {
        use tracing_subscriber::layer::SubscriberExt;
        let dir = tempfile::TempDir::new().expect("temp dir");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        tracing::subscriber::with_default(subscriber, || {
            let reported = Arc::new(AtomicBool::new(false));
            for _ in 0..2 {
                let (server, client) = overlapped_pipe_pair("first-frame-invalid");
                let mut peer = PipeIo::new(client).expect("pipe io");
                peer.write_all(&[0, 0, 0, 0]).expect("zero-length frame");
                let (tx, _rx) = std::sync::mpsc::sync_channel(8);
                run_reader_loop(
                    SendableHandle(server),
                    None,
                    tx,
                    Arc::new(AtomicBool::new(false)),
                    Arc::clone(&reported),
                );
                drop(peer);
                // SAFETY: this test owns both handles after the reader returned.
                unsafe {
                    let _ = CloseHandle(client);
                    let _ = CloseHandle(server);
                }
            }
        });
        let logs = std::fs::read_dir(dir.path())
            .expect("logs")
            .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
            .collect::<String>();
        assert_eq!(
            logs.matches("diag.event.svc-ipc-first-frame-invalid")
                .count(),
            1,
            "{logs}"
        );
    }

    #[test]
    fn global_connection_capacity_refusal_leaves_a_bounded_diagnostic() {
        use tracing_subscriber::layer::SubscriberExt;
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let name = server.pipe_name();
        let acceptor = WindowsNamedPipeAcceptor {
            router: Arc::clone(&server.router),
            audit: Arc::clone(&server.audit),
            security: Arc::new(PipeSecurityAttributes::for_pipe().expect("security")),
            active_sids: None,
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            worker_shutdown: Arc::new(AtomicBool::new(false)),
            active_count: Arc::new(AtomicUsize::new(MAX_CONCURRENT_CONNECTIONS)),
            first_frame_closed_reported: Arc::new(AtomicBool::new(false)),
            first_frame_invalid_reported: Arc::new(AtomicBool::new(false)),
            global_cap_reported: AtomicBool::new(false),
            worker_handles: Arc::new(Mutex::new(Vec::new())),
            event_bus: None,
            per_sid: Arc::clone(&server.per_sid),
            pipe_name: Arc::clone(&server.pipe_name),
            accept_watch: None,
            held: Arc::clone(&server.held),
            in_connect: Arc::new(AtomicBool::new(false)),
        };
        let dir = tempfile::TempDir::new().expect("temp dir");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..2 {
                let pipe_name = name.clone();
                let peer = std::thread::spawn(move || {
                    let pipe = connect_test_client(&pipe_name).expect("connect");
                    let mut io = PipeIo::new(pipe).expect("pipe io");
                    let _: serde_json::Value = read_frame(&mut io).expect("busy response");
                    // SAFETY: this test owns the client handle.
                    unsafe {
                        let _ = CloseHandle(pipe);
                    }
                });
                assert!(matches!(acceptor.accept_one(), AcceptOutcome::Idle));
                peer.join().expect("peer");
            }
        });
        let logs = std::fs::read_dir(dir.path())
            .expect("logs")
            .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
            .collect::<String>();
        assert_eq!(
            logs.matches("diag.event.svc-ipc-global-connection-cap")
                .count(),
            1,
            "{logs}"
        );
    }

    fn empty_router() -> Arc<IpcRouter> {
        let reg = IpcHandlerRegistry::new();
        let audit: Arc<dyn IpcAuditEmitter> = Arc::new(NoopIpcAuditEmitter);
        Arc::new(IpcRouter::new(reg, audit, 1))
    }

    fn empty_audit() -> Arc<dyn IpcAuditEmitter> {
        Arc::new(NoopIpcAuditEmitter)
    }

    /// Bind builds the security descriptor and returns an acceptor
    /// without performing any pipe I/O. Drop must not panic.
    #[test]
    fn bind_returns_acceptor_with_no_io_side_effects() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let acceptor = server.bind().expect("bind succeeds");
        // Immediate request_shutdown is idempotent and safe before any tick.
        acceptor.request_shutdown();
        acceptor.request_shutdown();
        // Drop runs the same shutdown signal harmlessly.
    }

    /// Calling `accept_one` after `request_shutdown` short-circuits to
    /// `ShutdownRequested` without doing any pipe work.
    #[test]
    fn accept_one_after_request_shutdown_returns_shutdown() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let acceptor = server.bind().expect("bind succeeds");
        acceptor.request_shutdown();
        match acceptor.accept_one() {
            AcceptOutcome::ShutdownRequested => {}
            other => panic!("expected ShutdownRequested, got {other:?}"),
        }
    }

    /// Calling `join_workers` on an acceptor that never spawned any
    /// workers is a no-op and must not block or panic.
    #[test]
    fn join_workers_with_no_workers_is_noop() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let acceptor = server.bind().expect("bind succeeds");
        acceptor.join_workers();
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    #[test]
    fn bind_can_be_called_multiple_times() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let a = server.bind().expect("first bind");
        a.request_shutdown();
        drop(a);
        let b = server.bind().expect("second bind");
        b.request_shutdown();
    }

    // ── Real-pipe smoke tests ────────────────────────────────────────────
    //
    // These exercise the full Win32 transport — CreateNamedPipeW,
    // ConnectNamedPipe, real client via CreateFileW, identity check, wire
    // codec. Each server binds its own pipe name, so the tests run in parallel
    // and neither a neighbour's shutdown wake nor a live service on the machine
    // can reach the instance a test is waiting on.

    use std::time::{Duration, Instant};

    #[test]
    fn test_servers_never_bind_the_service_pipe() {
        let a = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let b = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        assert_ne!(a.pipe_name(), PIPE_NAME);
        assert_ne!(b.pipe_name(), PIPE_NAME);
        assert_ne!(
            a.pipe_name(),
            b.pipe_name(),
            "every test server gets its own pipe"
        );
    }

    /// Open a client side of `name` from the test process. Used to exercise the
    /// server's accept path — the test exe is not on the identity whitelist, so
    /// the server replies with `Forbidden`, which is precisely the round-trip
    /// we want to assert.
    fn connect_test_client(name: &str) -> windows::core::Result<HANDLE> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // Retry: if the test thread races ahead of the server's
        // CreateNamedPipeW, CreateFileW returns ERROR_FILE_NOT_FOUND. A loaded
        // gate machine took longer than 2 s; only a failure waits this long.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // SAFETY: wide is null-terminated UTF-16; we open with standard
            // duplex access.
            let result = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    nrr_shared::ipc_transport::SERVICE_PIPE_CLIENT_ACCESS,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                    HANDLE::default(),
                )
            };
            match result {
                Ok(h) => return Ok(h),
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// A private overlapped pipe pair, so the deadline can be exercised without
    /// the connection worker's identity check writing a frame first.
    fn overlapped_pipe_pair(suffix: &str) -> (HANDLE, HANDLE) {
        overlapped_pipe_pair_with_flags(
            suffix,
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
        )
    }

    fn overlapped_pipe_pair_with_flags(
        suffix: &str,
        flags: windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES,
    ) -> (HANDLE, HANDLE) {
        let name = format!(
            r"\\.\pipe\NetRuleRouter\test-{suffix}-{}",
            std::process::id()
        );
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is null-terminated UTF-16 and outlives the call; a null
        // security pointer means the default DACL, which is this user only.
        let server = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_MODE,
                1,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                None,
            )
        };
        assert!(!server.is_invalid(), "test pipe created");
        // SAFETY: same name, opened while the instance above is listening.
        let client = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                nrr_shared::ipc_transport::SERVICE_PIPE_CLIENT_ACCESS,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                flags,
                HANDLE::default(),
            )
        }
        .expect("test client connects");
        (server, client)
    }

    #[test]
    fn dns_message_identity_is_read_from_the_real_pipe() {
        use windows::Win32::Storage::FileSystem::{
            SECURITY_CONTEXT_TRACKING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        };
        let expected =
            crate::named_pipe_identity::current_process_message_identity().expect("process token");
        let (server, client) = overlapped_pipe_pair_with_flags(
            "message-identity",
            FILE_FLAG_OVERLAPPED
                | SECURITY_SQOS_PRESENT
                | SECURITY_IDENTIFICATION
                | SECURITY_CONTEXT_TRACKING,
        );
        let mut peer = PipeIo::new(client).expect("client io");
        peer.write_all(b"request").expect("write");
        let mut reader = PipeIo::new(server).expect("server io");
        let mut bytes = [0; 7];
        reader.read_exact(&mut bytes).expect("read");
        assert!(crate::named_pipe_identity::verify_pipe_message(
            server,
            Some(&expected)
        ));
        assert!(!crate::named_pipe_identity::verify_pipe_message(
            server, None
        ));
        drop(reader);
        drop(peer);
        // SAFETY: both handles are owned by this test and closed once.
        unsafe {
            let _ = CloseHandle(client);
            let _ = CloseHandle(server);
        }
    }

    /// A request longer than the pipe buffer arrives whole: a rule set of a few
    /// hundred entries is one, and it used to drop the connection.
    #[test]
    fn a_frame_longer_than_the_pipe_buffer_is_read_whole() {
        let (server, client) = overlapped_pipe_pair("big-frame");
        let body = "x".repeat(3 * PIPE_BUFFER_SIZE as usize);
        let sent = serde_json::json!({ "rules-json": body });
        let raw = client.0 as isize;
        let frame = sent.clone();
        let writer = thread::spawn(move || {
            let mut io = PipeIo::new(HANDLE(raw as *mut _)).expect("client io");
            nrr_shared::ipc_wire::write_frame(&mut io, &frame).expect("write");
        });
        let mut io = PipeIo::new(server).expect("server io");
        let got: serde_json::Value = read_frame(&mut io).expect("the whole frame");
        writer.join().expect("writer");
        assert_eq!(got, sent);
        // SAFETY: both handles belong to this test and are not used again.
        unsafe {
            let _ = CloseHandle(client);
            let _ = CloseHandle(server);
        }
    }

    /// The deadline exists so a peer that stops talking cannot park a worker
    /// thread — and with it one of the 32 connection slots — indefinitely.
    ///
    /// The second half is the part worth pinning: after a timeout the cancelled
    /// read must have been REAPED, not merely abandoned. An abandoned overlapped
    /// read leaves the kernel free to write into a stack frame that is already
    /// gone, and the only cheap observable proof that it did not is that the
    /// handle still behaves.
    #[test]
    fn a_read_past_its_deadline_gives_up_and_leaves_the_handle_usable() {
        let (server, client) = overlapped_pipe_pair("deadline");
        let mut io = PipeIo::new(server).expect("server io");
        io.set_timeout(Some(Duration::from_millis(150)));

        let started = Instant::now();
        let mut buf = [0u8; 32];
        let err = io.read(&mut buf).expect_err("nothing was ever sent");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the read returned on its own deadline, not on some other event"
        );

        // Same handle, now with data waiting: the cancelled read left nothing behind.
        let mut peer = PipeIo::new(client).expect("client io");
        peer.write_all(b"ping").expect("client writes");
        io.set_timeout(Some(Duration::from_secs(5)));
        let read = io.read(&mut buf).expect("the handle still reads");
        assert_eq!(&buf[..read], b"ping");

        // SAFETY: both handles are owned by this test.
        unsafe {
            let _ = CloseHandle(client);
            let _ = CloseHandle(server);
        }
    }

    /// With no deadline the wait is unbounded — that is the correct behaviour
    /// for a subscriber sitting quiet for hours, and the reason the window is
    /// opt-in rather than always on.
    #[test]
    fn a_pipe_without_a_deadline_does_not_time_out() {
        let (server, client) = overlapped_pipe_pair("no-deadline");
        let mut io = PipeIo::new(server).expect("server io");
        let mut peer = PipeIo::new(client).expect("client io");
        peer.write_all(b"pong").expect("client writes");
        let mut buf = [0u8; 32];
        let read = io.read(&mut buf).expect("read without a deadline");
        assert_eq!(&buf[..read], b"pong");
        // SAFETY: both handles are owned by this test.
        unsafe {
            let _ = CloseHandle(client);
            let _ = CloseHandle(server);
        }
    }

    /// Real-pipe roundtrip: bind → spawn supervisor that ticks once →
    /// connect a client from this test process → server identifies the
    /// caller as not-whitelisted and writes a Forbidden response → client
    /// reads the frame → request_shutdown → join_workers → drop.
    ///
    /// Validates the whole new tick path including ConnectNamedPipe wake,
    /// per-connection worker spawn, identity rejection, and wire codec.
    #[test]
    fn real_pipe_roundtrip_returns_forbidden_for_test_process() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let pipe_name = server.pipe_name();
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc_for_thread = Arc::clone(&acceptor);
        let supervisor = thread::spawn(move || acc_for_thread.accept_one());

        // Give the supervisor a moment to call CreateNamedPipeW + ConnectNamedPipe.
        thread::sleep(Duration::from_millis(50));

        let client = connect_test_client(&pipe_name).expect("client connects to pipe");
        let mut io = PipeIo::new(client).expect("test PipeIo::new");

        // Server's identity check writes Forbidden frame on its own — the
        // test client just reads.
        let response: IpcResponseEnvelope = read_frame(&mut io).expect("read forbidden frame");
        assert!(!response.ok);
        let err = response.error.expect("error present");
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert!(err.message.contains("client rejected"));

        // SAFETY: client handle owned by this test.
        unsafe {
            let _ = CloseHandle(client);
        }

        let outcome = supervisor.join().expect("supervisor thread");
        assert!(matches!(outcome, AcceptOutcome::Connected));

        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    #[test]
    fn client_connected_before_accept_receives_the_server_reply() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let pipe_name = server.pipe_name();
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));
        let first_acceptor = Arc::clone(&acceptor);
        let first = thread::spawn(move || first_acceptor.accept_one());
        thread::sleep(Duration::from_millis(50));
        let first_client = connect_test_client(&pipe_name).expect("first client connects");
        let mut first_io = PipeIo::new(first_client).expect("first client pipe");
        first_io.set_timeout(Some(Duration::from_secs(5)));
        let _: IpcResponseEnvelope = read_frame(&mut first_io).expect("first reply");
        unsafe {
            let _ = CloseHandle(first_client);
        }
        assert!(matches!(
            first.join().expect("first accept"),
            AcceptOutcome::Connected
        ));
        let client = connect_test_client(&pipe_name).expect("client connects before accept");
        let acc_for_thread = Arc::clone(&acceptor);
        let supervisor = thread::spawn(move || acc_for_thread.accept_one());
        let mut io = PipeIo::new(client).expect("client pipe");
        io.set_timeout(Some(Duration::from_secs(5)));
        let response: IpcResponseEnvelope =
            read_frame(&mut io).expect("server replies to the already connected client");
        assert_eq!(
            response.error.expect("rejection").code,
            IpcErrorCode::Forbidden
        );
        unsafe {
            let _ = CloseHandle(client);
        }
        assert!(matches!(
            supervisor.join().expect("supervisor"),
            AcceptOutcome::Connected
        ));
        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// Whoever asks for the first instance of the name between ticks — after a
    /// served client left, and across a rebind — is refused: the service still
    /// holds it. A process that got it would sit where clients look for the
    /// service.
    #[test]
    fn the_pipe_name_stays_held_between_ticks_and_across_a_rebind() {
        fn first_instance_free(name: &str) -> bool {
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: wide is null-terminated UTF-16; a handle we get is closed.
            let pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_MODE,
                    PIPE_UNLIMITED_INSTANCES,
                    PIPE_BUFFER_SIZE,
                    PIPE_BUFFER_SIZE,
                    0,
                    None,
                )
            };
            let free = !pipe.is_invalid();
            close_unconnected(free.then_some(pipe));
            free
        }

        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let pipe_name = server.pipe_name();
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));
        let acc_for_thread = Arc::clone(&acceptor);
        let supervisor = thread::spawn(move || acc_for_thread.accept_one());
        let client = connect_test_client(&pipe_name).expect("client connects");
        let mut io = PipeIo::new(client).expect("test PipeIo::new");
        let _: IpcResponseEnvelope = read_frame(&mut io).expect("read forbidden frame");
        // SAFETY: client handle owned by this test.
        unsafe {
            let _ = CloseHandle(client);
        }
        assert!(matches!(
            supervisor.join().expect("supervisor"),
            AcceptOutcome::Connected
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        while acceptor.active_connections() > 0 {
            assert!(Instant::now() < deadline, "the worker never finished");
            thread::sleep(Duration::from_millis(10));
        }

        assert!(
            !first_instance_free(&pipe_name),
            "no tick runs and no client is served, yet the name is held"
        );
        drop(acceptor);
        let rebound = server.bind().expect("rebind");
        assert!(!first_instance_free(&pipe_name), "a rebind keeps the name");

        rebound.request_shutdown();
        assert!(
            first_instance_free(&pipe_name),
            "a stopped service lets the name go"
        );
    }

    /// Pending `accept_one` returns `ShutdownRequested` after
    /// `request_shutdown` is called — supervisor's stop signal is honoured
    /// even when the tick is mid-`ConnectNamedPipe`.
    #[test]
    fn request_shutdown_unblocks_pending_accept_one() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc_for_thread = Arc::clone(&acceptor);
        let started = Arc::new(AtomicBool::new(false));
        let started_clone = Arc::clone(&started);
        let supervisor = thread::spawn(move || {
            started_clone.store(true, Ordering::SeqCst);
            acc_for_thread.accept_one()
        });

        // Wait until the supervisor has at least started its tick. Without
        // a synchronisation point we could race past the started flag and
        // call request_shutdown before accept_one even runs.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(100));

        acceptor.request_shutdown();

        let join_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if supervisor.is_finished() {
                break;
            }
            if Instant::now() >= join_deadline {
                panic!("supervisor did not unblock after request_shutdown");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let outcome = supervisor.join().expect("supervisor thread");
        assert!(
            matches!(outcome, AcceptOutcome::ShutdownRequested),
            "expected ShutdownRequested, got {outcome:?}",
        );

        acceptor.join_workers();
    }

    /// Two sequential clients each get a frame back. Validates that
    /// `accept_one` can be called repeatedly on the same acceptor and
    /// produce independent worker threads.
    #[test]
    fn multiple_sequential_clients_each_receive_response() {
        let server = WindowsNamedPipeServer::new(empty_router(), empty_audit());
        let pipe_name = server.pipe_name();
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        for round in 0..2 {
            let acc_for_thread = Arc::clone(&acceptor);
            let supervisor = thread::spawn(move || acc_for_thread.accept_one());

            thread::sleep(Duration::from_millis(50));

            let client = connect_test_client(&pipe_name).expect("client connects");
            let mut io = PipeIo::new(client).expect("test PipeIo::new");
            let response: IpcResponseEnvelope =
                read_frame(&mut io).unwrap_or_else(|_| panic!("round {round} read"));
            assert!(!response.ok, "round {round} should be Forbidden");
            assert_eq!(response.error.unwrap().code, IpcErrorCode::Forbidden);
            // SAFETY: client owned by test.
            unsafe {
                let _ = CloseHandle(client);
            }

            let outcome = supervisor.join().expect("supervisor join");
            assert!(
                matches!(outcome, AcceptOutcome::Connected),
                "round {round} expected Connected, got {outcome:?}",
            );
        }

        acceptor.request_shutdown();
        acceptor.join_workers();
    }

    /// The hang watchdog's poke ends a waiting tick, and a watched acceptor
    /// takes it quietly: no worker, no rejection.
    #[test]
    fn a_self_poke_ends_a_watched_accept_tick_without_serving_it() {
        let board = Arc::new(nrr_service_runtime::task_liveness::TaskLiveness::new(
            Arc::new(nrr_service_runtime::HealthAggregator::new()),
        ));
        let watch = board.tick_watch(
            nrr_service_runtime::service_tasks::ServiceTaskKind::IpcAcceptLoop,
            "accept",
            Duration::from_secs(60),
        );
        let server =
            WindowsNamedPipeServer::new(empty_router(), empty_audit()).with_accept_watch(watch);
        let poke = SelfPoke::of(Arc::clone(&server.pipe_name));
        let acceptor: Arc<dyn IpcAcceptor> = Arc::from(server.bind().expect("bind"));

        let acc_for_thread = Arc::clone(&acceptor);
        let supervisor = thread::spawn(move || acc_for_thread.accept_one());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !supervisor.is_finished() {
            assert!(Instant::now() < deadline, "the poke never ended the tick");
            poke.poke();
            thread::sleep(Duration::from_millis(50));
        }
        let outcome = supervisor.join().expect("supervisor thread");
        assert!(
            matches!(outcome, AcceptOutcome::Idle),
            "expected Idle, got {outcome:?}"
        );
        assert_eq!(acceptor.active_connections(), 0);

        acceptor.request_shutdown();
        acceptor.join_workers();
    }
}
