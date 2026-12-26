//! `NamedPipeIpcClient` — sync request/response client.
//!
//! ## Threading model
//!
//! - **Caller thread:** invokes `client.call(operation, payload, timeout)`
//!   synchronously. Returns when the response arrives (or timeout).
//! - **Worker thread:** owned by the client. Drains pending requests
//!   from a `mpsc::sync_channel`, writes them on the pipe, reads the
//!   response, dispatches it to the originating caller via the
//!   per-request `oneshot` channel.
//! - **State guard:** an `Arc<RwLock<ConnectionStatus>>` lets any thread
//!   read the current connection status without blocking the worker.
//!
//! Concurrent calls from multiple threads are serialised through the
//! single worker thread. We do not pipeline requests on the same
//! connection (one in-flight at a time) — simpler than tracking
//! per-`request_id` correlation, and the round-trip time on a local
//! pipe is already < 1ms.
//!
//! ## Reconnect
//!
//! Worker thread state machine:
//!
//! 1. **Disconnected**: invoke `transport::connect()`. On success →
//!    Connecting. On failure → consult `scm_probe::probe()` to decide
//!    if we drop into NotInstalled / ServiceStopped, then back off.
//! 2. **Connecting**: refuse a pipe served by anything but the service
//!    (`transport::impostor_reason`), then send `ContractNegotiate`, expect ack. On success →
//!    Connected. On version mismatch → ProtocolMismatch (terminal).
//! 3. **Connected**: drain pending requests until error / EOF / shutdown.
//!    On read error → close handle, transition to Disconnected.
//! 4. **NotInstalled / ServiceStopped**: poll SCM at `slow` backoff.
//!    Transition to Disconnected when SCM reports Running / StartPending.
//!
//! Pending requests held in the queue at the moment of disconnect get
//! `Err(IpcClientError::Disconnected)` at once, before the reconnect pause.

#![cfg(target_os = "windows")]
#![allow(unsafe_code)]

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value;

use nrr_shared::ipc::IpcOperationName;

use crate::connection::{
    ConnectionStatus, DropBackoff, IpcClientError, NegotiateInfo, ReconnectBackoff,
};
use crate::protocol::{
    build_contract_negotiate, build_request_envelope, contract_write_refusal,
    interpret_negotiate_response, new_request_serial, parse_response, NegotiateParse,
    RequestResponse, CLIENT_PROTOCOL_VERSION,
};
use crate::scm_probe::{self, ServiceProbe};
use crate::transport::{self, PipeIo, SendableHandle};
use crate::wire::{read_frame, write_frame};

/// Capacity of the per-request channel between caller threads and the
/// worker thread. 32 is generous for GUI / Tray traffic.
const REQUEST_CHANNEL_CAPACITY: usize = 32;

/// Hard ceiling on one response read. Well above the slowest operation the
/// service admits (a mutation budgets 30 s), so it never cuts a legitimate
/// answer short — it exists to end the wait when there will BE no answer.
const RESPONSE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The handshake is a fixed, cheap exchange; anything slower than this is a
/// pipe that will not serve us.
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);

// ── Public client ────────────────────────────────────────────────────────────

/// Sync IPC client. Cheap to clone — internal state lives behind `Arc`.
#[derive(Clone)]
pub struct NamedPipeIpcClient {
    inner: Arc<ClientInner>,
    /// Dropped by the LAST public handle, which is what ends the worker.
    ///
    /// Counting `inner` instead never worked: the worker thread holds an
    /// `Arc<ClientInner>` for its whole life, so the count could not reach one
    /// and the shutdown in `Drop` never ran — every `start()` left a live
    /// thread and an open pipe until the process exited. This handle is held
    /// only by clones of the client, so its count is a count of USERS.
    #[allow(
        dead_code,
        reason = "held for its Drop: ends the worker with the last handle"
    )]
    lifetime: Arc<ClientLifetime>,
}

/// Shuts the worker down when the last client handle goes away.
struct ClientLifetime {
    inner: Arc<ClientInner>,
}

impl Drop for ClientLifetime {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        // Safe to join: a blocked read watches the same shutdown flag and
        // cancels its pending I/O, so the worker cannot outlive this call by
        // more than one wait tick.
        if let Ok(mut g) = self.inner.worker_handle.lock() {
            if let Some(h) = g.take() {
                let _ = h.join();
            }
        }
    }
}

impl NamedPipeIpcClient {
    /// Spawn a worker thread that maintains the connection in the
    /// background. Returns immediately; status starts as `Disconnected`.
    pub fn start() -> Self {
        let inner = Arc::new(ClientInner::new());
        let inner_for_worker = Arc::clone(&inner);
        // Failing to spawn the single client worker thread at startup is fatal
        // and unrecoverable — there is no degraded mode without it.
        #[allow(clippy::expect_used)]
        let handle = thread::Builder::new()
            .name("nrr-ipc-client".into())
            .spawn(move || worker_loop(inner_for_worker))
            .expect("spawn ipc client worker");
        if let Ok(mut g) = inner.worker_handle.lock() {
            *g = Some(handle);
        }
        let lifetime = Arc::new(ClientLifetime {
            inner: Arc::clone(&inner),
        });
        Self { inner, lifetime }
    }

    /// Current connection status. Cheap RwLock read.
    pub fn connection_status(&self) -> ConnectionStatus {
        self.inner
            .status
            .read()
            .map(|g| g.clone())
            .unwrap_or(ConnectionStatus::Disconnected {
                last_error: "client status lock poisoned".into(),
            })
    }

    /// Submit one operation; block up to `timeout` waiting for a response.
    ///
    /// Errors:
    /// - `Disconnected` — client isn't connected. Caller may show fallback UI.
    /// - `Timeout` — server didn't reply in time.
    /// - `ServerError(...)` — server returned a structured error envelope.
    pub fn call(
        &self,
        operation: IpcOperationName,
        payload: Value,
        timeout: Duration,
    ) -> Result<Value, IpcClientError> {
        if !self.connection_status().is_connected() {
            return Err(IpcClientError::Disconnected);
        }
        if let Some(refusal) =
            contract_write_refusal(operation, &payload, self.negotiate_info().as_ref())
        {
            return Err(refusal);
        }

        let request_id = format!("req-{}", new_request_serial());
        let envelope = build_request_envelope(operation, &request_id, payload);

        let (tx, rx) = sync_channel::<RequestResponse>(1);
        let abandoned = Arc::new(AtomicBool::new(false));
        let pending = PendingRequest {
            envelope,
            response_tx: tx,
            abandoned: Arc::clone(&abandoned),
        };

        // A full queue is a busy client, not a dead one: reporting
        // `Disconnected` painted the "no connection to the service" banner
        // while the pipe was healthy and a long mutation was simply in front.
        if let Err(e) = self.inner.request_tx.try_send(pending) {
            return Err(match e {
                std::sync::mpsc::TrySendError::Full(_) => IpcClientError::Timeout,
                std::sync::mpsc::TrySendError::Disconnected(_) => IpcClientError::Disconnected,
            });
        }

        match rx.recv_timeout(timeout) {
            Ok(RequestResponse::Ok(payload)) => Ok(payload),
            Ok(RequestResponse::ServerError { op, code, message }) => {
                Err(IpcClientError::ServerError { op, code, message })
            }
            Ok(RequestResponse::BadResponse(reason)) => Err(IpcClientError::BadResponse { reason }),
            Ok(RequestResponse::Disconnected) => Err(IpcClientError::Disconnected),
            Err(RecvTimeoutError::Timeout) => {
                abandoned.store(true, Ordering::SeqCst);
                Err(IpcClientError::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(IpcClientError::ClientShutdown),
        }
    }

    /// Force the worker to drop the current connection and reconnect.
    /// Used by GUI "Retry connection" button.
    pub fn force_reconnect(&self) {
        self.inner.force_reconnect.store(true, Ordering::SeqCst);
    }

    /// Snapshot of the most recent successful `ContractNegotiate` handshake.
    /// `None` until the first handshake completes; never cleared back to
    /// `None` — a stale negotiate from a previous service binary is still
    /// useful for the compatibility banner.
    pub fn negotiate_info(&self) -> Option<NegotiateInfo> {
        self.inner
            .negotiate_info
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Register a push-frame receiver. Only one subscriber per client is
    /// supported; calling twice replaces
    /// the previous channel (previous subscriber's `Receiver` becomes
    /// disconnected). Push frames arrive as the parsed JSON `payload`
    /// value of the response envelope (`StatusUpdatePushFrame`).
    ///
    /// Bounded channel capacity 64 — the GUI generally drains push
    /// frames within ms; this is just slack for transient bursts. On
    /// overflow the worker drops new frames and logs.
    /// Prepare a push channel. It carries nothing until [`Self::commit_push`];
    /// the channel currently in force keeps delivering until then.
    pub fn subscribe_push(&self) -> std::sync::mpsc::Receiver<Value> {
        let (tx, rx) = sync_channel::<Value>(64);
        if let Ok(mut g) = self.inner.pending_push_tx.lock() {
            *g = Some(tx);
        }
        rx
    }

    /// Put the prepared channel in force. Called once the subscribe has been
    /// answered — the id in that answer is what the frames will be stamped with.
    pub fn commit_push(&self) {
        crate::push_handover::commit_pending_push(&self.inner.pending_push_tx, &self.inner.push_tx);
    }

    /// Throw the prepared channel away: the subscribe did not go through, so
    /// whatever was delivering before goes on delivering.
    pub fn abandon_push(&self) {
        crate::push_handover::abandon_pending_push(&self.inner.pending_push_tx);
    }

    /// Trigger client shutdown. Worker thread exits, in-flight requests
    /// receive `Disconnected`. Idempotent.
    pub fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
    }
}

impl crate::connection::IpcClient for NamedPipeIpcClient {
    fn call(
        &self,
        operation: IpcOperationName,
        payload: Value,
        timeout: Duration,
    ) -> Result<Value, IpcClientError> {
        Self::call(self, operation, payload, timeout)
    }

    fn connection_status(&self) -> ConnectionStatus {
        Self::connection_status(self)
    }

    fn force_reconnect(&self) {
        Self::force_reconnect(self);
    }

    fn subscribe_push(&self) -> Option<std::sync::mpsc::Receiver<Value>> {
        Some(Self::subscribe_push(self))
    }

    fn commit_push(&self) {
        Self::commit_push(self);
    }

    fn abandon_push(&self) {
        Self::abandon_push(self);
    }

    fn negotiate_info(&self) -> Option<NegotiateInfo> {
        Self::negotiate_info(self)
    }

    fn active_subscription_id(&self) -> Option<String> {
        self.inner
            .subscription_id
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }
}

// ── Internal types ───────────────────────────────────────────────────────────

struct ClientInner {
    status: RwLock<ConnectionStatus>,
    request_tx: SyncSender<PendingRequest>,
    request_rx: Mutex<Option<Receiver<PendingRequest>>>,
    /// `Arc` rather than a plain flag because the pipe adapter watches it while
    /// blocked in a read — that is what makes shutdown and "reconnect now"
    /// take effect on a connection that has gone quiet.
    shutdown: Arc<AtomicBool>,
    force_reconnect: Arc<AtomicBool>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
    /// Push channel sender, set once the client subscribes via
    /// [`NamedPipeIpcClient::subscribe_push`]. Push frames seen on the wire
    /// (`request_id == ""`) are forwarded here; if `None`, they are dropped.
    push_tx: Mutex<Option<SyncSender<Value>>>,
    /// The sender a subscribe has prepared but whose call has not answered yet.
    ///
    /// Registering the new channel straight into `push_tx` destroyed the live
    /// one before anyone knew whether the subscribe would succeed: a call that
    /// then failed left the client with no channel at all, and events stopped
    /// arriving until some later subscribe happened to work. Frames that arrive
    /// while the call is in flight keep going to the CURRENT channel, which is
    /// exactly where they were going a moment earlier.
    pending_push_tx: Mutex<Option<SyncSender<Value>>>,
    /// A push frame was dropped because the subscriber's channel was full.
    /// Cleared by emitting one `push-gap` event, which tells the GUI that what
    /// it holds may be behind and a re-read is due.
    push_gap: AtomicBool,
    /// Last successful `ContractNegotiate` response payload (server protocol
    /// + service semver), feeding the GUI's compatibility banner.
    negotiate_info: RwLock<Option<NegotiateInfo>>,
    /// Envelope of the last accepted status subscription, replayed after a
    /// reconnect. A subscription belongs to the pipe connection, so a caller
    /// that subscribed once and went quiet (the tray) would otherwise stay
    /// silently unsubscribed for the rest of its life.
    last_subscribe: Mutex<Option<Value>>,
    /// Id the SERVER allocated for the live subscription. Re-read (not cached)
    /// by whoever labels forwarded push frames, because a replay after a
    /// reconnect creates a new subscription with a new id.
    subscription_id: Mutex<Option<String>>,
    /// Counter behind the replayed subscription's `request-id`, so a replay
    /// never collides with an in-flight caller request.
    replay_seq: AtomicU64,
    delivered_trace: crate::FrameTraceBudget,
}

impl ClientInner {
    fn new() -> Self {
        let (tx, rx) = sync_channel::<PendingRequest>(REQUEST_CHANNEL_CAPACITY);
        Self {
            status: RwLock::new(ConnectionStatus::Disconnected {
                last_error: "client just started".into(),
            }),
            request_tx: tx,
            request_rx: Mutex::new(Some(rx)),
            shutdown: Arc::new(AtomicBool::new(false)),
            force_reconnect: Arc::new(AtomicBool::new(false)),
            worker_handle: Mutex::new(None),
            push_tx: Mutex::new(None),
            pending_push_tx: Mutex::new(None),
            push_gap: AtomicBool::new(false),
            negotiate_info: RwLock::new(None),
            last_subscribe: Mutex::new(None),
            subscription_id: Mutex::new(None),
            replay_seq: AtomicU64::new(0),
            delivered_trace: crate::FrameTraceBudget::default(),
        }
    }

    fn set_status(&self, s: ConnectionStatus) {
        if let Ok(mut g) = self.status.write() {
            *g = s;
        }
    }
}

struct PendingRequest {
    envelope: Value,
    response_tx: SyncSender<RequestResponse>,
    /// Raised by the caller when it stops waiting. A queued request that has
    /// not been written yet is then dropped instead of being sent later — on a
    /// new connection, even. That mattered most for mutations: the caller gave
    /// up, retried, and the service applied the same policy twice.
    abandoned: Arc<AtomicBool>,
}

// ── Worker loop ──────────────────────────────────────────────────────────────

fn worker_loop(inner: Arc<ClientInner>) {
    let request_rx = match inner.request_rx.lock() {
        Ok(mut g) => match g.take() {
            Some(r) => r,
            None => return,
        },
        Err(_) => return,
    };

    let mut backoff = ReconnectBackoff::fast();
    let mut slow_backoff = ReconnectBackoff::slow();
    let mut drop_backoff = DropBackoff::new();

    while !inner.shutdown.load(Ordering::SeqCst) {
        // Try to connect.
        inner.set_status(ConnectionStatus::Connecting);
        let pipe = match transport::connect() {
            Ok(h) => SendableHandle(h),
            Err(code) => {
                handle_connect_failure(&inner, code, &mut backoff, &mut slow_backoff);
                continue;
            }
        };

        if let Some(reason) = transport::impostor_reason(pipe.0) {
            transport::close_pipe(pipe.0);
            inner.set_status(ConnectionStatus::Refused { reason });
            let delay = slow_backoff.next_delay();
            sleep_observing_shutdown(&inner, delay);
            continue;
        }

        // Handshake: ContractNegotiate.
        match handshake(&pipe) {
            HandshakeResult::Ok(info) => {
                // Cache the parsed negotiate body before flipping to Connected
                // so any reader reacting to the status transition sees it.
                if let Ok(mut g) = inner.negotiate_info.write() {
                    *g = Some(info);
                }
                inner.set_status(ConnectionStatus::Connected);
                backoff.reset();
                slow_backoff.reset();
            }
            HandshakeResult::ProtocolMismatch { server_version } => {
                // Status first: whoever sees the pipe close already reads why.
                inner.set_status(ConnectionStatus::ProtocolMismatch {
                    server_version,
                    client_version: CLIENT_PROTOCOL_VERSION,
                });
                transport::close_pipe(pipe.0);
                // Terminal: stop reconnect attempts. Wait for shutdown
                // signal (block on request channel with periodic checks).
                wait_for_shutdown_or_force_reconnect(&inner, &request_rx);
                continue;
            }
            HandshakeResult::Refused { message } => {
                inner.set_status(ConnectionStatus::Refused { reason: message });
                transport::close_pipe(pipe.0);
                // Deliberately the slow schedule: the service is up and has
                // already answered. Hammering it re-runs the refusal — and the
                // audit entry that goes with it — several times a minute.
                let delay = slow_backoff.next_delay();
                sleep_observing_shutdown(&inner, delay);
                continue;
            }
            HandshakeResult::TransportError(reason) => {
                transport::close_pipe(pipe.0);
                inner.set_status(ConnectionStatus::Disconnected {
                    last_error: format!("handshake failed: {reason}"),
                });
                let delay = backoff.next_delay();
                sleep_observing_shutdown(&inner, delay);
                continue;
            }
        }

        let connected_at = Instant::now();
        serve_requests(&inner, &request_rx, pipe);

        // Without a pause a service that is going down, or closes right after
        // the handshake, is met with connect + handshake at full speed —
        // burning its connection slots and its audit trail.
        fail_queued_requests(&inner, &request_rx);
        if !inner.shutdown.load(Ordering::SeqCst) {
            let delay = drop_backoff.after_drop(connected_at.elapsed());
            sleep_observing_shutdown(&inner, delay);
        }
    }

    // Drain any remaining pending requests on shutdown.
    while let Ok(p) = request_rx.try_recv() {
        let _ = p.response_tx.send(RequestResponse::Disconnected);
    }
}

fn handle_connect_failure(
    inner: &Arc<ClientInner>,
    last_code: u32,
    fast: &mut ReconnectBackoff,
    slow: &mut ReconnectBackoff,
) {
    // Decide between fast retry vs slow SCM-aware polling.
    let probe = scm_probe::probe();
    let (status, delay) = match probe {
        ServiceProbe::NotFound => (ConnectionStatus::NotInstalled, slow.next_delay()),
        ServiceProbe::Stopped => (ConnectionStatus::ServiceStopped, slow.next_delay()),
        // A transition is normally over in a second or two, so the first
        // retries stay quick — but SCM can sit in `StartPending` indefinitely
        // when a service is wedged, and a fixed 500 ms poll would keep probing
        // it twice a second for as long as the machine is up.
        ServiceProbe::StartPending | ServiceProbe::StopPending => (
            ConnectionStatus::Connecting,
            fast.next_delay().max(Duration::from_millis(500)),
        ),
        ServiceProbe::Running | ServiceProbe::Unknown { .. } => (
            ConnectionStatus::Disconnected {
                last_error: format!("connect failed (Win32 0x{last_code:08X})"),
            },
            fast.next_delay(),
        ),
    };
    inner.set_status(status);
    sleep_observing_shutdown(inner, delay);
}

enum HandshakeResult {
    Ok(NegotiateInfo),
    ProtocolMismatch {
        server_version: u32,
    },
    /// The service answered, and the answer was "no": the caller was refused
    /// by identity, or every server instance was taken. Distinct from a
    /// transport failure because retrying at full speed is exactly the wrong
    /// response — each attempt writes another refusal into the service's audit
    /// trail.
    Refused {
        message: String,
    },
    TransportError(String),
}

fn handshake(pipe: &SendableHandle) -> HandshakeResult {
    // No progress printing here. This library runs inside binaries whose stdout
    // and stderr ARE their interface — the console's output is what a script
    // reads — so a stray line from the transport is output nobody asked for.
    // Every failure below already travels back as a typed `TransportError`,
    // which the caller renders where it belongs.
    let request = build_contract_negotiate(CLIENT_PROTOCOL_VERSION);
    let mut io = match PipeIo::new(pipe.0) {
        Ok(io) => io,
        Err(e) => return HandshakeResult::TransportError(format!("handshake setup failed: {e}")),
    };
    // A handshake that never answers must not hold the worker: the whole point
    // of this call is to decide quickly whether the pipe is usable.
    io.set_read_timeout(Some(HANDSHAKE_READ_TIMEOUT));
    let response = match handshake_exchange(&mut io, &request) {
        Ok(r) => r,
        Err(reason) => return HandshakeResult::TransportError(reason),
    };

    // Interpretation is transport-neutral, shared with the Unix client.
    match interpret_negotiate_response(&response) {
        NegotiateParse::Ok(info) => HandshakeResult::Ok(info),
        NegotiateParse::ProtocolMismatch { server_version } => {
            HandshakeResult::ProtocolMismatch { server_version }
        }
        NegotiateParse::Refused { message } => HandshakeResult::Refused { message },
        NegotiateParse::Unexpected(msg) => HandshakeResult::TransportError(msg),
    }
}

fn handshake_exchange<T: Read + Write>(io: &mut T, request: &Value) -> Result<Value, String> {
    write_frame(io, request).map_err(|e| format!("handshake write failed: {e}"))?;
    read_frame(io).map_err(|e| format!("handshake read failed: {e}"))
}

fn serve_requests(
    inner: &Arc<ClientInner>,
    request_rx: &Receiver<PendingRequest>,
    pipe: SendableHandle,
) {
    let pipe_handle = pipe.0;
    let mut io = match PipeIo::new(pipe_handle) {
        Ok(io) => io,
        Err(e) => {
            client_trace!("nrr-ipc-client: serve_requests PipeIo::new failed: {e}");
            transport::close_pipe(pipe_handle);
            inner.set_status(ConnectionStatus::Disconnected {
                last_error: format!("serve_requests PipeIo init: {e}"),
            });
            return;
        }
    };

    // A read must not outlive the caller's patience, and it must end the
    // moment the client is told to shut down or reconnect — otherwise a
    // service that accepts a request and goes silent parks this thread for
    // good, with the status still saying `Connected`.
    io.set_read_timeout(Some(RESPONSE_READ_TIMEOUT));
    io.set_abort_flag(Arc::clone(&inner.shutdown));

    // A subscription lives and dies with the pipe connection, so the client
    // that owns reconnect owns restoring it — callers subscribe once.
    if !replay_subscription(inner, &mut io) {
        inner.set_status(ConnectionStatus::Disconnected {
            last_error: "resubscribe failed".to_string(),
        });
        transport::close_pipe(pipe_handle);
        return;
    }

    loop {
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        if inner.force_reconnect.swap(false, Ordering::SeqCst) {
            break;
        }

        // Pull next request with a small timeout so we re-check shutdown.
        let pending = match request_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(p) => p,
            Err(RecvTimeoutError::Timeout) => {
                // Idle tick. A subscriber's push frames arrive whenever the
                // service decides, not when we happen to be mid-request, so
                // drain them here — otherwise a client that subscribes and
                // then goes quiet (the tray does exactly that) never reads a
                // single event and the subscription is silently useless.
                if !drain_push_frames(inner, &mut io) {
                    break;
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };

        // The caller may have given up while this sat in the queue. Sending it
        // now would apply a change nobody is waiting for.
        if pending.abandoned.load(Ordering::SeqCst) {
            continue;
        }

        if let Err(e) = write_frame(&mut io, &pending.envelope) {
            // Only an I/O failure means the pipe is gone. A refusal by the
            // codec — an oversized payload, say — never reached the wire, so
            // the connection is fine and the caller deserves to hear WHAT went
            // wrong instead of a blanket "disconnected" plus a reconnect that
            // fixes nothing. `WireError::is_transport_dead` exists for exactly
            // this split.
            if !e.is_transport_dead() {
                let _ = pending
                    .response_tx
                    .send(RequestResponse::BadResponse(format!(
                        "request rejected: {e}"
                    )));
                continue;
            }
            let _ = pending.response_tx.send(RequestResponse::Disconnected);
            inner.set_status(ConnectionStatus::Disconnected {
                last_error: format!("write failed: {e}"),
            });
            break;
        }

        // Read frames in a loop until we find one whose `request_id` matches
        // ours. Frames with empty `request_id` are push frames and get
        // routed to the push channel; frames with a mismatched request_id
        // are discarded with a warning (shouldn't happen on a healthy
        // single-in-flight pipe).
        // Wire envelope serialises with `rename_all = "kebab-case"` so
        // the JSON field name is `request-id`, NOT snake_case. The
        // envelope we built locally uses `request-id` (see
        // `build_request_envelope`) — read it back with the same key.
        // Fallback to snake_case is defensive for older payload shapes.
        let request_op = crate::protocol::envelope_operation(&pending.envelope);
        let request_id = pending
            .envelope
            .get("request-id")
            .or_else(|| pending.envelope.get("request_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut transport_dead = false;
        loop {
            let frame: Value = match read_frame(&mut io) {
                Ok(r) => r,
                Err(e) => {
                    let _ = pending.response_tx.send(RequestResponse::Disconnected);
                    inner.set_status(ConnectionStatus::Disconnected {
                        last_error: format!("read failed: {e}"),
                    });
                    transport_dead = true;
                    break;
                }
            };
            // Same kebab-case wire key as `request_id` above; server
            // uses `IpcResponseEnvelope` which carries `request-id`.
            let frame_request_id = frame
                .get("request-id")
                .or_else(|| frame.get("request_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if frame_request_id.is_empty() {
                // A refusal the server issues before it knows our request id
                // (connection cap, identity reject, malformed frame) belongs to
                // the caller waiting right here, not to the push channel.
                if crate::protocol::is_server_refusal(&frame) {
                    let _ = pending.response_tx.send(parse_response(&frame, request_op));
                    break;
                }
                route_push_frame(inner, &frame, "inline");
                continue;
            }
            if frame_request_id == request_id {
                let parsed = parse_response(&frame, request_op);
                if matches!(parsed, RequestResponse::Ok(_)) {
                    remember_subscription(inner, &pending.envelope);
                    if is_subscribe_envelope(&pending.envelope) {
                        remember_subscription_id(inner, &frame);
                    }
                }
                let _ = pending.response_tx.send(parsed);
                break;
            }
            // Mismatched request_id on the wire — log and continue.
            client_trace!(
                "nrr-ipc-client: discarding frame with unexpected request_id={frame_request_id}",
            );
        }
        if transport_dead {
            break;
        }
    }

    transport::close_pipe(pipe_handle);
}

/// Read every complete frame already buffered on the pipe and route the push
/// frames among them to the subscriber. Called only when no request is in
/// flight, so any frame found here is server-initiated.
///
/// Returns `false` when the transport died and the caller must reconnect.
///
/// Only frames whose length prefix is already present are read: the peek
/// guarantees we never enter a blocking read on an idle pipe, which would
/// stall the next outgoing request for as long as the service stays quiet.
fn drain_push_frames(inner: &Arc<ClientInner>, io: &mut PipeIo) -> bool {
    loop {
        match io.peek_available() {
            // Fewer than four bytes cannot even carry a length prefix; leave
            // the partial frame for the next tick.
            Ok(available) if available < 4 => return true,
            Ok(_) => {}
            Err(e) => {
                inner.set_status(ConnectionStatus::Disconnected {
                    last_error: format!("peek failed: {e}"),
                });
                return false;
            }
        }
        let frame: Value = match read_frame(io) {
            Ok(f) => f,
            Err(e) => {
                inner.set_status(ConnectionStatus::Disconnected {
                    last_error: format!("idle read failed: {e}"),
                });
                return false;
            }
        };
        let frame_request_id = frame
            .get("request-id")
            .or_else(|| frame.get("request_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !frame_request_id.is_empty() {
            // A response with nothing waiting for it — the request that owned
            // it is long gone. Dropping it is the only sane action, but it
            // means the two ends disagree about what is in flight.
            client_trace!(
                "nrr-ipc-client: discarding unsolicited response frame request_id={frame_request_id}",
            );
            continue;
        }
        route_push_frame(inner, &frame, "idle");
    }
}

/// True when this request envelope is a status subscription.
fn is_subscribe_envelope(envelope: &Value) -> bool {
    envelope
        .get("operation")
        .and_then(|v| v.as_str())
        .map(|op| op == IpcOperationName::StatusUpdatesSubscribe.slug())
        .unwrap_or(false)
}

/// Remember an accepted subscription request so it can be replayed on the
/// next connection.
fn remember_subscription(inner: &Arc<ClientInner>, envelope: &Value) {
    if !is_subscribe_envelope(envelope) {
        return;
    }
    if let Ok(mut g) = inner.last_subscribe.lock() {
        *g = Some(envelope.clone());
    }
}

/// Record the id the server allocated for the subscription just accepted. Every
/// accepted subscribe — the caller's first one and each replay after a
/// reconnect — gets a fresh id, so this is overwritten, never appended to.
fn remember_subscription_id(inner: &Arc<ClientInner>, frame: &Value) {
    let id = frame
        .get("payload")
        .and_then(|p| {
            p.get("subscription-id")
                .or_else(|| p.get("subscription_id"))
        })
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if id.is_none() {
        return;
    }
    if let Ok(mut g) = inner.subscription_id.lock() {
        *g = id;
    }
}

/// Re-issue the remembered subscription on a freshly opened pipe, before the
/// dispatch loop, so events emitted right after reconnect are not missed.
///
/// Returns `false` only when the pipe is dead or out of step. A subscription
/// the service DECLINES (subscriber cap, identity) keeps the connection:
/// reconnecting would earn the same answer forever, while ordinary requests on
/// this pipe still work.
fn replay_subscription<S: Read + Write>(inner: &Arc<ClientInner>, io: &mut S) -> bool {
    let Ok(guard) = inner.last_subscribe.lock() else {
        return true;
    };
    let Some(envelope) = guard.as_ref() else {
        return true;
    };
    let mut replay = envelope.clone();
    let seq = inner.replay_seq.fetch_add(1, Ordering::SeqCst);
    let request_id = format!("resubscribe-{seq}");
    replay["request-id"] = Value::String(request_id.clone());
    drop(guard);

    // The new subscription starts at the service's current head: nothing
    // published while the connection was down is replayed, so the stream has a
    // hole in it whatever else happens, and the subscriber hears so first.
    inner.push_gap.store(true, Ordering::SeqCst);
    if let Err(e) = write_frame(io, &replay) {
        client_trace!("nrr-ipc-client: resubscribe write failed: {e}");
        return !e.is_transport_dead();
    }
    // Read until the matching response arrives; push frames may already be
    // queued ahead of it and must not be discarded.
    loop {
        if inner.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let frame: Value = match read_frame(io) {
            Ok(f) => f,
            Err(e) => {
                client_trace!("nrr-ipc-client: resubscribe read failed: {e}");
                return false;
            }
        };
        let frame_request_id = frame
            .get("request-id")
            .or_else(|| frame.get("request_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if frame_request_id.is_empty() {
            if crate::protocol::is_server_refusal(&frame) {
                client_trace!("nrr-ipc-client: resubscribe refused by the service");
                return false;
            }
            route_push_frame(inner, &frame, "resubscribe");
            continue;
        }
        if frame_request_id == request_id {
            let ok = frame.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if ok {
                // The server allocated a NEW subscription for this connection;
                // the id from the caller's original subscribe is dead.
                remember_subscription_id(inner, &frame);
                // A quiet service sends nothing for a while; the hole is
                // announced now, not ahead of a frame that may be hours away.
                flush_push_gap(inner);
            }
            client_trace!(
                "nrr-ipc-client: resubscribed after reconnect, ok={ok} (subscription={})",
                inner
                    .subscription_id
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| "unknown".to_string())
            );
            return true;
        }
        // A frame belonging to some other request: on a single-in-flight pipe
        // this means the two ends are out of step, and continuing to read on it
        // would pair later answers with the wrong requests.
        client_trace!(
            "nrr-ipc-client: resubscribe saw a foreign request_id={frame_request_id}; reconnecting"
        );
        return false;
    }
}

/// Hand a server-initiated frame to the subscriber. Every outcome is
/// reported: a silently dropped push is indistinguishable from one that
/// never arrived, and that ambiguity has cost us two test runs.
fn route_push_frame(inner: &Arc<ClientInner>, frame: &Value, source: &str) {
    let Some(payload) = frame.get("payload").cloned() else {
        client_trace!("nrr-ipc-client: push frame without payload (source={source})");
        return;
    };
    let event_type = payload
        .get("event")
        .and_then(|e| e.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let Ok(guard) = inner.push_tx.lock() else {
        client_trace!("nrr-ipc-client: push {event_type} lost — subscriber lock poisoned");
        return;
    };
    let Some(tx) = guard.as_ref() else {
        client_trace!("nrr-ipc-client: push {event_type} discarded — nobody subscribed");
        return;
    };
    send_pending_gap(inner, tx);
    match tx.try_send(payload) {
        Ok(()) => {
            if let Some(n) = inner.delivered_trace.note() {
                client_trace!(
                    "nrr-ipc-client: push {event_type} delivered (source={source}, frame {n})"
                );
            }
        }
        Err(e) => {
            client_trace!("nrr-ipc-client: push {event_type} dropped — channel full ({e})");
            inner.push_gap.store(true, Ordering::SeqCst);
        }
    }
}

/// A dropped frame or a replayed subscription is a hole in the event stream,
/// and the subscriber has no way of knowing it. Announce the hole once, so the
/// surface re-reads the snapshots it would otherwise keep rendering from stale
/// pushes. On a full channel the debt stays for the next attempt.
fn send_pending_gap(inner: &Arc<ClientInner>, tx: &SyncSender<Value>) {
    if inner.push_gap.swap(false, Ordering::SeqCst) {
        let gap = serde_json::json!({ "event": { "type": "push-gap" } });
        if tx.try_send(gap).is_err() {
            inner.push_gap.store(true, Ordering::SeqCst);
        }
    }
}

/// Deliver a pending hole now rather than ahead of the next frame.
fn flush_push_gap(inner: &Arc<ClientInner>) {
    let Ok(guard) = inner.push_tx.lock() else {
        return;
    };
    if let Some(tx) = guard.as_ref() {
        send_pending_gap(inner, tx);
    }
}

/// The connection is gone: nothing queued may wait out the backoff, nor be sent
/// later on a connection its caller never saw. The status flips first so that
/// no new request is admitted behind the drain.
fn fail_queued_requests(inner: &Arc<ClientInner>, request_rx: &Receiver<PendingRequest>) {
    if inner.status.read().is_ok_and(|s| s.is_connected()) {
        inner.set_status(ConnectionStatus::Disconnected {
            last_error: "connection closed".into(),
        });
    }
    while let Ok(p) = request_rx.try_recv() {
        let _ = p.response_tx.send(RequestResponse::Disconnected);
    }
}

fn wait_for_shutdown_or_force_reconnect(
    inner: &Arc<ClientInner>,
    request_rx: &Receiver<PendingRequest>,
) {
    while !inner.shutdown.load(Ordering::SeqCst) {
        if inner.force_reconnect.swap(false, Ordering::SeqCst) {
            break;
        }
        // Drain any pending requests so callers don't hang.
        match request_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(p) => {
                let _ = p.response_tx.send(RequestResponse::Disconnected);
            }
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn sleep_observing_shutdown(inner: &Arc<ClientInner>, total: Duration) {
    let granularity = Duration::from_millis(50);
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if inner.shutdown.load(Ordering::SeqCst) {
            return;
        }
        // Consume the flag, not just observe it: callers nudge on every failed
        // call, and a nudge left set during backoff made the NEXT connection
        // tear itself down in `serve_requests` before serving anything — a
        // reconnect/disconnect livelock for as long as callers kept nudging.
        if inner.force_reconnect.swap(false, Ordering::SeqCst) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(granularity));
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod resubscribe_scripted_pipe_tests;

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingHandshakeIo {
        fail_write: bool,
    }

    impl Read for FailingHandshakeIo {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
        }
    }

    impl Write for FailingHandshakeIo {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            } else {
                Ok(bytes.len())
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn handshake_reports_whether_writing_or_reading_failed() {
        let request = build_contract_negotiate(CLIENT_PROTOCOL_VERSION);
        for (fail_write, expected) in [
            (true, "handshake write failed:"),
            (false, "handshake read failed:"),
        ] {
            let mut io = FailingHandshakeIo { fail_write };
            let error = handshake_exchange(&mut io, &request).expect_err("the transport fails");
            assert!(error.starts_with(expected), "{error}");
        }
    }

    #[test]
    fn handshake_on_a_real_pipe_distinguishes_a_silent_peer() {
        use std::os::windows::io::FromRawHandle;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        fn serve(
            server: transport::SendableHandle,
            silent: bool,
            release: std::sync::mpsc::Receiver<()>,
        ) {
            // SAFETY: ownership of the connected server handle passes to File.
            let mut pipe = unsafe { std::fs::File::from_raw_handle(server.0 .0) };
            let _: Value = read_frame(&mut pipe).expect("read handshake request");
            if !silent {
                write_frame(&mut pipe, &serde_json::json!({"ok": true}))
                    .expect("write handshake response");
            }
            let _ = release.recv_timeout(Duration::from_secs(3));
        }

        for silent in [false, true] {
            let name = format!(
                r"\\.\pipe\nrr-handshake-stage-{}-{silent}",
                std::process::id()
            );
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: the test owns this unique pipe and transfers the server handle to File.
            let server = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    1,
                    4096,
                    4096,
                    0,
                    None,
                )
            };
            assert!(!server.is_invalid());
            let client = transport::open_pipe(&wide).expect("connect test client");
            // SAFETY: the client is already connected to this server instance.
            unsafe {
                let _ = ConnectNamedPipe(server, None);
            }
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let server = transport::SendableHandle(server);
            let worker = thread::spawn(move || serve(server, silent, release_rx));
            let mut io = PipeIo::new(client).expect("client adapter");
            io.set_read_timeout(Some(Duration::from_millis(500)));
            let started = Instant::now();
            let result =
                handshake_exchange(&mut io, &build_contract_negotiate(CLIENT_PROTOCOL_VERSION));
            client_trace!(
                "silent={silent} elapsed_ms={}",
                started.elapsed().as_millis()
            );
            if silent {
                assert!(result
                    .expect_err("silent peer must time out")
                    .starts_with("handshake read failed:"));
            } else {
                assert_eq!(
                    result.expect("responsive peer"),
                    serde_json::json!({"ok": true})
                );
            }
            let _ = release_tx.send(());
            worker.join().expect("server thread");
            drop(io);
            transport::close_pipe(client);
        }
    }

    // The transport-neutral protocol helpers (envelope building, operation-class
    // resolution, handshake/response parsing) live in `crate::protocol` and are
    // tested there. Only the Windows client's own lifecycle behaviour is
    // exercised here.

    #[test]
    fn call_returns_disconnected_when_status_not_connected() {
        // Client just started → status is Disconnected. Calling
        // immediately should return Disconnected (we don't try to
        // produce a real pipe in this unit test).
        let client = NamedPipeIpcClient::start();
        let result = client.call(
            IpcOperationName::ServiceHealthGet,
            serde_json::json!({}),
            Duration::from_millis(50),
        );
        assert!(matches!(result, Err(IpcClientError::Disconnected)));
        client.shutdown();
    }

    #[test]
    fn force_reconnect_does_not_panic() {
        let client = NamedPipeIpcClient::start();
        client.force_reconnect();
        assert!(
            client.connection_status().is_reconnecting()
                || matches!(
                    client.connection_status(),
                    ConnectionStatus::ServiceStopped | ConnectionStatus::NotInstalled
                )
        );
        client.shutdown();
    }

    // Regression: a `force_reconnect()` nudge fired while the worker was
    // backing off must not survive the early wake-up it causes.
    // `sleep_observing_shutdown` has to consume the flag, not just read it —
    // otherwise a stale `true` tears down the next successful
    // `serve_requests()` before it serves a single request, livelocking the
    // client between "reconnect" and "instant disconnect" whenever a caller
    // keeps nudging on every failed call.
    #[test]
    fn sleep_observing_shutdown_consumes_force_reconnect_flag() {
        let inner = Arc::new(ClientInner::new());
        inner.force_reconnect.store(true, Ordering::SeqCst);

        let started = Instant::now();
        sleep_observing_shutdown(&inner, Duration::from_secs(10));

        // Woke early because of the flag, not because the 10s elapsed.
        assert!(started.elapsed() < Duration::from_secs(1));
        // The flag must be cleared — otherwise the caller's next
        // `serve_requests()` cycle observes it as a second, unintended
        // "force reconnect now" and self-disconnects immediately.
        assert!(!inner.force_reconnect.load(Ordering::SeqCst));
    }

    // A stale flag from a nudge that landed while backing off must not
    // survive into the connected phase: `serve_requests`'s own top-of-loop
    // check already swaps-and-clears, so simulating "the flag was left set
    // and then a fresh serve_requests cycle starts" must observe `false`
    // after `sleep_observing_shutdown` ran in between, not the stale `true`.
    #[test]
    fn sleep_observing_shutdown_does_not_busy_spin_without_the_flag() {
        let inner = Arc::new(ClientInner::new());
        let started = Instant::now();
        sleep_observing_shutdown(&inner, Duration::from_millis(150));
        assert!(started.elapsed() >= Duration::from_millis(120));
    }

    #[test]
    fn dropping_the_last_handle_stops_the_worker() {
        // `Arc::strong_count(&inner) == 1` was unreachable (the worker holds an
        // `inner` of its own), so every `start()` leaked a thread and a pipe.
        let client = NamedPipeIpcClient::start();
        let inner = Arc::clone(&client.inner);
        let second = client.clone();
        drop(client);
        assert!(
            !inner.shutdown.load(Ordering::SeqCst),
            "a surviving handle must keep the worker running"
        );
        drop(second);
        assert!(
            inner.shutdown.load(Ordering::SeqCst),
            "worker was told to stop"
        );
        assert!(
            inner
                .worker_handle
                .lock()
                .expect("worker handle lock")
                .is_none(),
            "the worker thread was joined"
        );
    }

    #[test]
    fn shutdown_is_idempotent() {
        let client = NamedPipeIpcClient::start();
        client.shutdown();
        client.shutdown(); // no panic
    }
}
