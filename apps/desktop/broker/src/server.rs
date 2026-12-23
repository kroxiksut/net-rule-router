//! The elevated broker process (`NetRuleRouter.exe --nrr-elevated-broker`).
//!
//! Lifecycle:
//! 1. Read + delete the session nonce from the token file.
//! 2. Open one long-lived privileged `NamedPipeIpcClient` to the service.
//! 3. Open the parent launcher process handle (liveness watch).
//! 4. Accept loop — one owner-restricted pipe instance per connection,
//!    waited alongside the parent handle so the broker dies the instant the
//!    launcher exits.
//!
//! Every connection is checked three ways before its request is honoured
//! (connecting PID == parent launcher PID, token user SID == expected SID,
//! request nonce == session nonce). Control ops (`broker.ping`,
//! `broker.shutdown`) are answered locally; everything else is resolved to
//! an `IpcOperationName` and relayed to the service.

#![cfg(target_os = "windows")]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use nrr_ipc_client::wire::{read_frame, write_frame};
use nrr_ipc_client::{ipc_error_to_wire, NamedPipeIpcClient};
use nrr_shared::client_error_codes::{
    SERVICE_CONTROL_FAILED, SERVICE_RELOCATION_FAILED, UNKNOWN_OPERATION,
};
use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_transport::IpcErrorCode;
use nrr_shared::product_identity::BinaryRole;

use nrr_platform_windows::trusted_location::{
    first_reparse_point, lock_down_service_tree, open_to_everyone, owner_is_trusted,
};

use crate::log_location::{log_dir_refusal, open_dir_refusal, PathFact};
use crate::protocol::{
    relay_timeout, BrokerRequest, BrokerResponse, BrokerServerArgs, ANSWER_MARGIN, BROKER_PING,
    BROKER_SERVICE_CONTROL, BROKER_SHUTDOWN, MAX_FORWARD_TIMEOUT, SERVICE_CONTROL_BUDGET,
};
use crate::spawn::read_and_delete_token_file;
use crate::windows_sys::{
    accept_with_parent_watch, client_process_id, create_owner_restricted_pipe,
    disconnect_and_close, open_parent_process, pipe_client_user_sid, AcceptResult, NoFlush, PipeIo,
};

/// How long to wait at startup for the privileged service client to reach
/// `Connected` before entering the accept loop. The dispatcher only routes
/// to the broker after the service already answered `Forbidden`, so the
/// service is up; this just lets our own client finish its handshake so the
/// first forwarded mutation finds a live connection.
const SERVICE_CONNECT_WAIT: Duration = Duration::from_secs(3);

/// How long one connection may spend reading its request, and separately
/// taking its answer. The broker serves on one thread: a client that goes
/// quiet would otherwise hold it, and a revoke queued behind it, for good.
const CONNECTION_IO_BUDGET: Duration =
    Duration::from_secs(MAX_FORWARD_TIMEOUT.as_secs() + ANSWER_MARGIN.as_secs());

enum Served {
    Continue,
    Shutdown,
}

/// Whitelisted service-control verbs the broker will run. Anything else is
/// rejected — the broker must never become an arbitrary elevated exec.
const ALLOWED_SERVICE_ACTIONS: &[&str] = &[
    "install",
    "uninstall",
    "start",
    "stop",
    "restart",
    // Re-point the registration at the service binary next to this broker and
    // restart it. Single-token: the path is always the broker's own sibling.
    "reinstall",
    // Single-token start-mode verbs.
    "set-start-auto",
    "set-start-demand",
    // Emergency network recovery: strips leftover packet filters, the DNS
    // redirect and our routes after a crash. Runs the service binary's own
    // teardown — the same one the console drives — so there is exactly one
    // implementation of "undo what we applied".
    "cleanup",
    // The same recovery while the service runs: a clean stop, the process ended
    // if it hangs, then the sweep.
    "stop-and-cleanup",
];

/// Verbs whose first act is to stop a running service. This process is the one
/// the UAC prompt started, so its first such run is the one that must not begin
/// while the desktop is still switching back from the prompt.
const ACTIONS_THAT_STOP_THE_SERVICE: &[&str] = &[
    "stop",
    "restart",
    "reinstall",
    "uninstall",
    "stop-and-cleanup",
];

const MALFORMED_REQUEST: &str = IpcErrorCode::MalformedRequest.client_slug();
const UNAUTHORIZED: &str = IpcErrorCode::Unauthorized.client_slug();

/// The settle belongs to the prompt, not to every command after it.
static SETTLE_SPENT: AtomicBool = AtomicBool::new(false);

/// Whether this run owes the post-elevation wait, marking it spent if so.
fn claim_post_elevation_settle(action: &str, spent: &AtomicBool) -> bool {
    ACTIONS_THAT_STOP_THE_SERVICE.contains(&action) && !spent.swap(true, Ordering::SeqCst)
}

/// Directories the broker may log into, most preferred first, each paired with
/// the first directory of our own on its path.
///
/// NOT `%TEMP%`: a fixed name in a directory the unprivileged user can write
/// lets a planted link turn every elevated append into a write elsewhere.
/// The machine's ProgramData root comes first, the install directory second.
fn log_dir_candidates() -> Vec<(PathBuf, PathBuf)> {
    let mut candidates = Vec::with_capacity(2);
    if let Some(root) = crate::trusted_env::machine_program_data() {
        let product = root.join(nrr_shared::product_identity::PRODUCT_NAME);
        candidates.push((product.join("logs"), product));
    }
    if let Some(dir) = current_exe_dir() {
        candidates.push((dir.clone(), dir));
    }
    candidates
}

/// Path of the broker's own lifecycle log, or `None` for stderr only.
///
/// Resolved once: a directory that passed is owned by SYSTEM or Administrators,
/// so the user cannot swap it afterwards.
fn broker_log_path() -> Option<PathBuf> {
    static RESOLVED: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    RESOLVED
        .get_or_init(|| {
            for (dir, owned_from) in log_dir_candidates() {
                match prepare_trusted_log_dir(&dir, &owned_from) {
                    Ok(()) => return Some(dir.join(nrr_platform_api::paths::BROKER_LOG_FILE)),
                    // Not `broker_log`: it would re-enter this initialiser.
                    Err(reason) => eprintln!("[nrr-broker] not logging to a file there: {reason}"),
                }
            }
            None
        })
        .clone()
}

/// Creates `dir` if needed, checking before and after that no component is a
/// link and that our own directories are owned by SYSTEM or Administrators.
///
/// Only the last component is ever created, under a parent that already
/// exists: a missing ancestor could be claimed as a junction between the
/// check and the create, and the elevated create would follow it.
fn prepare_trusted_log_dir(dir: &Path, owned_from: &Path) -> Result<(), String> {
    let parent = dir.parent().unwrap_or(dir);
    if let Some(reason) = log_dir_refusal(parent, owned_from, false, probe_log_path) {
        return Err(reason);
    }
    if let Some(reason) = log_dir_refusal(dir, owned_from, true, probe_log_path) {
        return Err(reason);
    }
    match std::fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("create {}: {e}", dir.display())),
    }
    // Again after creating: the leaf could have been claimed by the user
    // between the check and the create.
    if let Some(reason) = log_dir_refusal(dir, owned_from, false, probe_log_path) {
        return Err(reason);
    }
    match first_reparse_point(dir) {
        Ok(None) => {}
        Ok(Some(link)) => return Err(format!("{} is a link to somewhere else", link.display())),
        Err(e) => return Err(e),
    }
    // Under ProgramData the directory inherits "Users may create files": it is
    // locked down to SYSTEM and Administrators before anything is appended.
    // The install directory is left to its own permissions.
    if dir != owned_from {
        lock_down_service_tree(dir).map_err(|e| format!("lock down {}: {e}", dir.display()))?;
        if let Some(reason) = open_dir_refusal(dir, open_to_everyone(dir)) {
            return Err(reason);
        }
    }
    Ok(())
}

fn probe_log_path(path: &Path, owner_matters: bool) -> PathFact {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return PathFact::Missing,
        Err(e) => return PathFact::Unreadable(e.to_string()),
    };
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return PathFact::Link;
    }
    if !meta.is_dir() {
        return PathFact::NotADirectory;
    }
    if !owner_matters {
        return PathFact::Directory {
            trusted_owner: true,
        };
    }
    match owner_is_trusted(path) {
        Ok(trusted_owner) => PathFact::Directory { trusted_owner },
        Err(e) => PathFact::Unreadable(e),
    }
}

/// Append one lifecycle line to the broker log file and also echo to stderr.
/// The broker is spawned with null stdio, so the file is the only durable
/// record — used to confirm the broker's lifetime (e.g. that it dies with
/// the launcher) without attaching a debugger.
fn broker_log(msg: &str) {
    let millis = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let line = format!("{millis} pid={} {msg}", std::process::id());
    eprintln!("[nrr-broker] {line}");
    let Some(path) = broker_log_path() else {
        return;
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "{line}");
    }
}

/// Rotates the broker log so a fresh broker process only accumulates lines
/// from the current elevation session: an existing file is renamed to
/// `nrr-broker.prev.log` (replacing an older one). Best-effort — a locked
/// file is left in place and the next [`broker_log`] call falls back to
/// plain append, same as before this existed. Every `run_broker_server`
/// invocation IS a new session (there is no "secondary broker" concept —
/// the dispatcher spawns at most one, tied to the parent launcher's
/// liveness), so this is safe to call unconditionally at startup.
fn rotate_broker_log(path: &std::path::Path) {
    if !path.is_file() {
        return;
    }
    let Some(extension) = path.extension().and_then(|ext| ext.to_str()) else {
        return;
    };
    let prev_path = path.with_extension(format!("prev.{extension}"));
    let _ = std::fs::remove_file(&prev_path);
    let _ = std::fs::rename(path, &prev_path);
}

/// The directory this broker runs from — the product's install directory, since
/// the broker is an elevated copy of the launcher.
fn current_exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

/// The service binary the broker runs: always the sibling of this executable.
///
/// A path from the wire is never executed. Checking it and then running it
/// left a window in which a junction swapped under the checked directory made
/// the elevated broker run any binary of the caller's choosing. The client's
/// path survives only as a hint that must agree with ours.
fn resolve_service_binary(
    hint: Option<&Path>,
    broker_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(broker_dir) = broker_dir else {
        return Err("the application's own directory is unknown".to_string());
    };
    if let Some(hint) = hint {
        check_service_binary(hint, Some(broker_dir))?;
    }
    Ok(broker_dir.join(BinaryRole::Service.host_file_name()))
}

/// Whether the client's `candidate` names the service binary beside the broker:
/// named like the service binary and living in the broker's own directory.
fn check_service_binary(candidate: &Path, broker_dir: Option<&Path>) -> Result<(), String> {
    let expected = BinaryRole::Service.host_file_name();
    let name = candidate
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Windows compares file names case-insensitively; matching that here keeps
    // the check from rejecting a legitimate `NRR-SERVICE.EXE`.
    if !name.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "service binary must be named `{expected}`, got `{name}`"
        ));
    }
    let Some(broker_dir) = broker_dir else {
        // The name alone is free to forge: without the install directory there
        // is nothing tying the binary to this installation.
        return Err("the application's own directory is unknown".to_string());
    };
    let parent = candidate.parent().unwrap_or(Path::new(""));
    if !same_directory(parent, broker_dir) {
        return Err(format!(
            "service binary must sit next to the application ({}), got `{}`",
            broker_dir.display(),
            parent.display()
        ));
    }
    Ok(())
}

/// Whether the client's `hint` spells our own directory `own`.
///
/// Compared as text: the hint is never opened, so a UNC or pipe path cannot
/// make the elevated broker connect anywhere. Only our own directory is
/// resolved on disk, for a caller that spells it canonically.
fn same_directory(hint: &Path, own: &Path) -> bool {
    let hint = normalised_dir(hint);
    if hint == normalised_dir(own) {
        return true;
    }
    std::fs::canonicalize(own).is_ok_and(|resolved| normalised_dir(&resolved) == hint)
}

/// Comparable spelling of a directory: one separator, no trailing one, no
/// verbatim prefix, and — on Windows, where the file system is
/// case-insensitive — one case.
fn normalised_dir(path: &Path) -> String {
    let text = path.to_string_lossy();
    let unified = if cfg!(windows) {
        let text = text.replace('/', "\\");
        if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else if let Some(local) = text.strip_prefix(r"\\?\") {
            local.to_owned()
        } else {
            text
        }
    } else {
        text.into_owned()
    };
    let trimmed = unified.trim_end_matches(['\\', '/']).to_owned();
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed
    }
}

/// Runs `cmd` to completion or kills it when the budget expires. Returns the
/// exit status with whatever the child wrote to stderr: the broker has no
/// console, so this is the only way the reason for a non-zero exit survives.
fn run_with_budget(
    mut cmd: Command,
    budget: Duration,
) -> std::io::Result<(std::process::ExitStatus, String)> {
    use std::io::Read;
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    // Drained on its own thread so a chatty child cannot fill the pipe and
    // block against a parent that only polls its exit.
    let stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = stderr {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    });
    let deadline = Instant::now() + budget;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no answer within {}s", budget.as_secs()),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ok((status, reader.join().unwrap_or_default()))
}

/// The refusal code for a service verb that exited with `exit_code`. A failed
/// relocation has its own, so the application can say what to check instead of
/// echoing the verb's English text.
fn failure_code(exit_code: i32) -> &'static str {
    if exit_code == i32::from(nrr_platform_api::service_control::RELOCATION_FAILED_EXIT_CODE) {
        SERVICE_RELOCATION_FAILED
    } else {
        SERVICE_CONTROL_FAILED
    }
}

/// The child's last non-empty stderr line, for an error message.
fn last_stderr_line(stderr: &str) -> Option<&str> {
    stderr
        .lines()
        .map(str::trim)
        .rev()
        .find(|line| !line.is_empty())
}

/// Run a privileged service-control action by executing the service binary
/// subcommand. The broker is already elevated, so the child inherits the
/// elevated token with no new UAC prompt.
fn run_service_control(hint: Option<&str>, action: &str) -> BrokerResponse {
    if !ALLOWED_SERVICE_ACTIONS.contains(&action) {
        return BrokerResponse::err(MALFORMED_REQUEST, format!("unknown action: {action}"));
    }
    let service_exe =
        match resolve_service_binary(hint.map(Path::new), current_exe_dir().as_deref()) {
            Ok(path) => path,
            Err(reason) => {
                broker_log(&format!(
                    "service-control: refused {}: {reason}",
                    hint.unwrap_or("<no path>")
                ));
                return BrokerResponse::err(MALFORMED_REQUEST, reason);
            }
        };
    broker_log(&format!(
        "service-control: {action} via {}",
        service_exe.display()
    ));
    if claim_post_elevation_settle(action, &SETTLE_SPENT) {
        broker_log("service-control: settling after the prompt before the first stop");
        nrr_platform_api::elevation::settle_after_elevation();
    }
    let mut cmd = Command::new(&service_exe);
    cmd.arg(action);
    // The elevated child derives its state root from `%PROGRAMDATA%`, and this
    // process inherited the environment of the user who triggered the UAC
    // prompt — who can rewrite it without any privilege. Hand the child the
    // machine's environment instead of the one we were given.
    crate::trusted_env::apply_machine_environment(&mut cmd);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    match run_with_budget(cmd, SERVICE_CONTROL_BUDGET) {
        Ok((status, _)) if status.success() => {
            broker_log(&format!("service-control: {action} OK"));
            BrokerResponse::ok(serde_json::json!({ "action": action, "ok": true }))
        }
        Ok((status, stderr)) => {
            let code = status.code().unwrap_or(-1);
            let reason = last_stderr_line(&stderr)
                .map(|line| format!(": {line}"))
                .unwrap_or_default();
            broker_log(&format!(
                "service-control: {action} FAILED exit={code}{reason}"
            ));
            BrokerResponse::err(
                failure_code(code),
                format!("'{action}' exited with code {code}{reason}"),
            )
        }
        Err(e) => {
            broker_log(&format!("service-control: {action} spawn error: {e}"));
            BrokerResponse::err(SERVICE_CONTROL_FAILED, format!("spawn failed: {e}"))
        }
    }
}

/// Entry point for broker mode. Never returns until the parent dies, a
/// shutdown control op arrives, or a fatal setup error occurs.
pub fn run_broker_server(args: BrokerServerArgs) -> ExitCode {
    run_broker_server_in_scope(args, BrokerScope::Desktop)
}

/// Entry point reserved for a future, narrowly scoped automation session.
pub fn run_ctl_broker_server(args: BrokerServerArgs) -> ExitCode {
    run_broker_server_in_scope(args, BrokerScope::Ctl)
}

#[derive(Clone, Copy)]
enum BrokerScope {
    Desktop,
    Ctl,
}

fn run_broker_server_in_scope(args: BrokerServerArgs, scope: BrokerScope) -> ExitCode {
    if let Some(path) = broker_log_path() {
        rotate_broker_log(&path);
    }
    let nonce = match read_and_delete_token_file(
        std::path::Path::new(&args.token_file),
        &args.client_sid,
    ) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[nrr-broker] fatal: cannot read token file: {e}");
            return ExitCode::FAILURE;
        }
    };

    let parent = match open_parent_process(args.parent_pid) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[nrr-broker] fatal: cannot open parent process: {e}");
            return ExitCode::FAILURE;
        }
    };

    // One privileged service client for the broker's whole lifetime.
    let service = NamedPipeIpcClient::start();
    wait_for_service(&service, SERVICE_CONNECT_WAIT);

    let started = Instant::now();
    broker_log(&format!(
        "ready: pipe={} parent_pid={}",
        args.pipe_name, args.parent_pid
    ));

    // ── Holding the name ─────────────────────────────────────────────────
    //
    // A named pipe exists only while at least one instance of it is open. The
    // first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a name
    // already taken is a loud failure here rather than a race; from then on the
    // name must never fall to zero instances, or another process of this user
    // could claim it in the gap, win the next accept, read the nonce out of the
    // first frame and answer `ok` to a policy write the service never saw.
    //
    // So the NEXT instance is created before the served one is released. The
    // DACL cannot help with this: the broker runs as the same user it is
    // guarding against, and a mask that let the broker add an instance would let
    // that user's other processes add one too.
    let mut pending = match create_owner_restricted_pipe(&args.pipe_name, &args.client_sid, true) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[nrr-broker] fatal: cannot create pipe instance: {e}");
            return ExitCode::FAILURE;
        }
    };
    loop {
        match accept_with_parent_watch(pending.raw(), parent.raw()) {
            AcceptResult::Connected => {
                // Claimed before the served instance is closed, so the name is
                // continuously held. A failure here is fatal: carrying on would
                // mean serving this connection and then releasing the last
                // instance of the name.
                let next =
                    match create_owner_restricted_pipe(&args.pipe_name, &args.client_sid, false) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("[nrr-broker] fatal: cannot create pipe instance: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let outcome =
                    serve_connection(pending.raw(), &args, &nonce, &service, started, scope);
                disconnect_and_close(pending.into_raw());
                pending = next;
                if let Served::Shutdown = outcome {
                    broker_log("shutdown requested — retiring");
                    return ExitCode::SUCCESS;
                }
            }
            AcceptResult::ParentExited => {
                broker_log("parent launcher exited — retiring");
                return ExitCode::SUCCESS;
            }
            AcceptResult::Failed(e) => {
                // Transient. The instance is replaced the same way round — new
                // one first — so the name is not released even for the moment
                // this takes. A tight failure loop is throttled so a persistent
                // error doesn't spin.
                eprintln!("[nrr-broker] accept failed: {e}");
                let next =
                    match create_owner_restricted_pipe(&args.pipe_name, &args.client_sid, false) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("[nrr-broker] fatal: cannot create pipe instance: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                drop(pending);
                pending = next;
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn wait_for_service(service: &NamedPipeIpcClient, budget: Duration) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if service.connection_status().is_connected() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Verify the owner triple, read one request, dispatch, and write one
/// response. The pipe handle stays owned by the caller (closed after).
fn serve_connection(
    pipe: windows::Win32::Foundation::HANDLE,
    args: &BrokerServerArgs,
    nonce: &str,
    service: &NamedPipeIpcClient,
    started: Instant,
    scope: BrokerScope,
) -> Served {
    // Owner check #1 — connecting PID must be the parent launcher.
    match client_process_id(pipe) {
        Ok(pid) if pid == args.parent_pid => {}
        Ok(pid) => {
            eprintln!(
                "[nrr-broker] reject: pid {pid} != parent {}",
                args.parent_pid
            );
            return Served::Continue;
        }
        Err(e) => {
            eprintln!("[nrr-broker] reject: client pid query failed: {e}");
            return Served::Continue;
        }
    }

    // Owner check #2 — connecting token user SID must match the expected
    // owner SID (defence in depth beyond the pipe DACL).
    match pipe_client_user_sid(pipe) {
        Ok(sid) if sid.eq_ignore_ascii_case(&args.client_sid) => {}
        Ok(sid) => {
            eprintln!(
                "[nrr-broker] reject: sid {sid} != expected {}",
                args.client_sid
            );
            return Served::Continue;
        }
        Err(e) => {
            eprintln!("[nrr-broker] reject: client sid query failed: {e}");
            return Served::Continue;
        }
    }

    let mut io = match PipeIo::new(pipe) {
        Ok(io) => io,
        Err(e) => {
            eprintln!("[nrr-broker] reject: PipeIo init failed: {e}");
            return Served::Continue;
        }
    };
    exchange(&mut io, nonce, CONNECTION_IO_BUDGET, |request| {
        dispatch(request, service, started, scope)
    })
}

/// One request, one answer, each I/O phase bounded by `budget`. The work in
/// between is not: `handle` carries its own bound.
fn exchange(
    io: &mut PipeIo,
    nonce: &str,
    budget: Duration,
    handle: impl FnOnce(&BrokerRequest) -> (BrokerResponse, Served),
) -> Served {
    io.set_deadline(Instant::now() + budget);
    let request: BrokerRequest = match read_frame(io) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[nrr-broker] reject: no request frame: {e}");
            return Served::Continue;
        }
    };

    // Owner check #3 — the session nonce. A mismatch is the signal that a
    // same-user process tried to drive the standing elevated channel
    // without the secret only the spawning launcher holds.
    let (response, outcome) = if request.nonce == nonce {
        handle(&request)
    } else {
        eprintln!("[nrr-broker] reject: nonce mismatch");
        (
            BrokerResponse::err(UNAUTHORIZED, "bad session token"),
            Served::Continue,
        )
    };

    io.set_deadline(Instant::now() + budget);
    deliver(io, &response);
    outcome
}

/// Writes the answer and waits for the client to hang up. Hanging up proves
/// the answer was read before the instance is disconnected (which discards
/// unread bytes), and unlike `FlushFileBuffers` the wait has a deadline.
fn deliver(io: &mut PipeIo, response: &BrokerResponse) {
    if let Err(e) = write_frame(&mut NoFlush(io), response) {
        eprintln!("[nrr-broker] response write failed: {e}");
        return;
    }
    let mut scratch = [0u8; 64];
    loop {
        match io.read(&mut scratch) {
            Ok(0) => return,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                eprintln!("[nrr-broker] client kept the connection open after its answer");
                return;
            }
            // Broken pipe: the client has closed its end.
            Err(_) => return,
        }
    }
}

fn ctl_operation_allowed(operation: &str) -> bool {
    matches!(operation, BROKER_PING | BROKER_SHUTDOWN)
        || matches!(
            IpcOperationName::from_slug(operation),
            Some(IpcOperationName::CtlSecuritySummary | IpcOperationName::CtlSecurityAlertsList)
        )
}

fn dispatch(
    request: &BrokerRequest,
    service: &NamedPipeIpcClient,
    started: Instant,
    scope: BrokerScope,
) -> (BrokerResponse, Served) {
    if matches!(scope, BrokerScope::Ctl) && !ctl_operation_allowed(&request.operation) {
        return (
            BrokerResponse::err(UNAUTHORIZED, "operation is outside this broker scope"),
            Served::Continue,
        );
    }
    match request.operation.as_str() {
        BROKER_PING => {
            let payload = serde_json::json!({
                "pid": std::process::id(),
                "uptime-ms": started.elapsed().as_millis() as u64,
            });
            (BrokerResponse::ok(payload), Served::Continue)
        }
        BROKER_SHUTDOWN => (
            BrokerResponse::ok(serde_json::json!({"ok": true})),
            Served::Shutdown,
        ),
        BROKER_SERVICE_CONTROL => {
            let action = request.payload.get("action").and_then(|v| v.as_str());
            let exe = request
                .payload
                .get("service-exe-path")
                .and_then(|v| v.as_str());
            let resp = match action {
                Some(a) => run_service_control(exe, a),
                None => BrokerResponse::err(MALFORMED_REQUEST, "service-control needs action"),
            };
            (resp, Served::Continue)
        }
        slug => {
            let op = match IpcOperationName::from_slug(slug) {
                Some(op) => op,
                None => {
                    return (
                        BrokerResponse::err(
                            UNKNOWN_OPERATION,
                            format!("unknown operation: {slug}"),
                        ),
                        Served::Continue,
                    )
                }
            };
            let timeout = relay_timeout(request.timeout_ms);
            let response = match service.call(op, request.payload.clone(), timeout) {
                Ok(value) => BrokerResponse::ok(value),
                Err(e) => {
                    let (code, message) = ipc_error_to_wire(&e);
                    BrokerResponse::err(code, message)
                }
            };
            (response, Served::Continue)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ctl_scope_allowlist_is_closed_and_desktop_service_control_still_dispatches() {
        use super::{
            ctl_operation_allowed, dispatch, BrokerRequest, BrokerScope, BROKER_PING,
            BROKER_SERVICE_CONTROL, BROKER_SHUTDOWN, MALFORMED_REQUEST,
        };
        use nrr_ipc_client::NamedPipeIpcClient;
        use std::time::Instant;

        assert!(ctl_operation_allowed(BROKER_PING));
        assert!(ctl_operation_allowed(BROKER_SHUTDOWN));
        assert!(ctl_operation_allowed("ctl.security.summary"));
        assert!(ctl_operation_allowed("ctl.security.alerts.list"));
        assert!(!ctl_operation_allowed("ctl.security.alerts.list.extra"));
        assert!(!ctl_operation_allowed(BROKER_SERVICE_CONTROL));
        assert!(!ctl_operation_allowed("security.alerts.list"));
        assert!(!ctl_operation_allowed("ctl.security.summary.extra"));
        let client = NamedPipeIpcClient::start();
        let request = BrokerRequest {
            nonce: String::new(),
            operation: BROKER_SERVICE_CONTROL.to_owned(),
            payload: serde_json::json!({}),
            timeout_ms: 10,
        };
        let (response, _) = dispatch(&request, &client, Instant::now(), BrokerScope::Desktop);
        assert_eq!(response.error_code.as_deref(), Some(MALFORMED_REQUEST));
    }

    #[test]
    fn ctl_scope_cannot_run_service_control_or_other_service_operations() {
        use super::{dispatch, BrokerRequest, BrokerScope, BROKER_SERVICE_CONTROL, UNAUTHORIZED};
        use nrr_ipc_client::NamedPipeIpcClient;
        use std::time::Instant;

        let client = NamedPipeIpcClient::start();
        for operation in [
            BROKER_SERVICE_CONTROL,
            "security.alerts.list",
            "future.operation",
        ] {
            let request = BrokerRequest {
                nonce: String::new(),
                operation: operation.to_owned(),
                payload: serde_json::json!({}),
                timeout_ms: 10,
            };
            let (response, _) = dispatch(&request, &client, Instant::now(), BrokerScope::Ctl);
            assert_eq!(
                response.error_code.as_deref(),
                Some(UNAUTHORIZED),
                "{operation}"
            );
        }
    }

    #[test]
    fn the_reason_is_the_last_non_empty_stderr_line() {
        assert_eq!(
            super::last_stderr_line(
                "warning: x
install failed: no PROGRAMDATA

"
            ),
            Some("install failed: no PROGRAMDATA")
        );
        assert_eq!(
            super::last_stderr_line(
                "  
"
            ),
            None
        );
    }

    use super::{
        check_service_binary, claim_post_elevation_settle, failure_code, log_dir_candidates,
        resolve_service_binary, rotate_broker_log, AtomicBool,
    };
    use nrr_shared::product_identity::BinaryRole;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn service_name() -> &'static str {
        BinaryRole::Service.host_file_name()
    }

    #[test]
    fn the_shipped_service_binary_next_to_the_broker_is_accepted() {
        let dir = PathBuf::from("C:/Program Files/NetRuleRouter");
        let candidate = dir.join(service_name());
        assert!(check_service_binary(&candidate, Some(&dir)).is_ok());
    }

    #[test]
    fn another_program_wearing_the_right_folder_is_refused() {
        // The whole point: the broker runs this WITH AN ELEVATED TOKEN, and the
        // caller asking for it is a non-elevated GUI.
        let dir = PathBuf::from("C:/Program Files/NetRuleRouter");
        let candidate = dir.join("payload.exe");
        let err = check_service_binary(&candidate, Some(&dir)).expect_err("must refuse");
        assert!(err.contains("must be named"), "{err}");
    }

    #[test]
    fn the_right_name_from_somewhere_else_is_refused() {
        // A rename is free; the directory is what ties the binary to this
        // installation.
        let dir = PathBuf::from("C:/Program Files/NetRuleRouter");
        let candidate = Path::new("C:/Users/Public/Downloads").join(service_name());
        let err = check_service_binary(&candidate, Some(&dir)).expect_err("must refuse");
        assert!(err.contains("must sit next to"), "{err}");
    }

    /// The caller is Qt, which spells every path with `/`; this process derives
    /// its own directory from Windows, which spells it with `\`. Comparing the
    /// two as strings refused every legitimate request — service control from
    /// the GUI did nothing at all, with the reason visible only in the broker
    /// log.
    #[test]
    fn the_same_directory_spelled_with_forward_slashes_is_accepted() {
        let broker_dir = PathBuf::from(r"C:\temp\NetRuleRouter\target\debug");
        let candidate = PathBuf::from("C:/temp/NetRuleRouter/target/debug").join(service_name());
        assert!(
            check_service_binary(&candidate, Some(&broker_dir)).is_ok(),
            "a path differing only in separators names the same directory"
        );
    }

    #[test]
    fn directory_case_and_a_trailing_separator_do_not_change_the_verdict() {
        let broker_dir = PathBuf::from(r"C:\Program Files\NetRuleRouter");
        let candidate = PathBuf::from(r"c:\program files\netrulerouter\").join(service_name());
        assert!(check_service_binary(&candidate, Some(&broker_dir)).is_ok());
    }

    /// The hint is compared as text, never resolved on disk: a spelling that
    /// only the file system would equate with ours (here `..`) is refused,
    /// which is what keeps a UNC or pipe hint from being opened elevated.
    #[test]
    fn the_hint_is_never_resolved_on_disk() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::create_dir(dir.path().join("sub")).expect("sub dir");
        let roundabout = dir.path().join("sub").join("..").join(service_name());
        let err = check_service_binary(&roundabout, Some(dir.path())).expect_err("must refuse");
        assert!(err.contains("must sit next to"), "{err}");
        let unc = Path::new(r"\\attacker.example\share").join(service_name());
        assert!(check_service_binary(&unc, Some(dir.path())).is_err());
    }

    /// Our own directory may be resolved: a caller spelling it canonically,
    /// verbatim prefix and all, still agrees.
    #[test]
    fn our_own_directory_spelled_canonically_is_accepted() {
        let dir = tempfile::tempdir().expect("temp dir");
        let canonical = fs::canonicalize(dir.path()).expect("canonical");
        assert!(check_service_binary(&canonical.join(service_name()), Some(dir.path())).is_ok());
    }

    #[test]
    fn an_unknown_install_directory_refuses_even_the_right_name() {
        let candidate = Path::new("C:/anywhere").join(service_name());
        assert!(check_service_binary(&candidate, None).is_err());
        assert!(check_service_binary(Path::new("C:/anywhere/other.exe"), None).is_err());
    }

    #[test]
    fn the_binary_run_is_our_sibling_not_the_path_on_the_wire() {
        let dir = PathBuf::from(r"C:\Program Files\NetRuleRouter");
        let expected = dir.join(service_name());
        // A different spelling of the same file resolves to OUR spelling.
        let hint = PathBuf::from("c:/program files/netrulerouter").join(service_name());
        assert_eq!(
            resolve_service_binary(Some(&hint), Some(&dir)),
            Ok(expected.clone())
        );
        assert_eq!(resolve_service_binary(None, Some(&dir)), Ok(expected));
    }

    #[test]
    fn a_hint_that_disagrees_with_our_sibling_is_refused() {
        let dir = PathBuf::from(r"C:\Program Files\NetRuleRouter");
        let elsewhere = Path::new(r"C:\Users\Public").join(service_name());
        assert!(resolve_service_binary(Some(&elsewhere), Some(&dir)).is_err());
        let renamed = dir.join("payload.exe");
        assert!(resolve_service_binary(Some(&renamed), Some(&dir)).is_err());
    }

    /// An install from a portable copy registers a protected copy elsewhere.
    /// The broker never learns that location and never runs it: every verb,
    /// uninstall and update included, runs the sibling, which reaches the
    /// registration by service name.
    #[test]
    fn the_registered_protected_copy_is_never_what_the_broker_runs() {
        let portable = PathBuf::from(r"D:\Portable\NetRuleRouter");
        let installed_copy =
            Path::new(r"C:\Program Files\NetRuleRouter Service").join(service_name());
        assert!(check_service_binary(&installed_copy, Some(&portable)).is_err());
        assert!(resolve_service_binary(Some(&installed_copy), Some(&portable)).is_err());
        assert_eq!(
            resolve_service_binary(None, Some(&portable)),
            Ok(portable.join(service_name()))
        );
    }

    #[test]
    fn a_failed_relocation_is_named_and_every_other_failure_stays_generic() {
        let relocation = i32::from(nrr_platform_api::service_control::RELOCATION_FAILED_EXIT_CODE);
        assert_eq!(failure_code(relocation), "service-relocation-failed");
        for other in [1, 2, 3, -1] {
            assert_eq!(failure_code(other), "service-control-failed", "{other}");
        }
    }

    #[test]
    fn without_our_own_directory_nothing_is_run() {
        assert!(resolve_service_binary(None, None).is_err());
    }

    #[test]
    fn the_settle_is_owed_once_and_only_by_a_stop() {
        let spent = AtomicBool::new(false);
        assert!(claim_post_elevation_settle("stop", &spent));
        assert!(
            !claim_post_elevation_settle("restart", &spent),
            "one prompt, one wait — later commands run straight away"
        );

        let fresh = AtomicBool::new(false);
        for action in ["start", "set-start-auto", "cleanup", "install"] {
            assert!(
                !claim_post_elevation_settle(action, &fresh),
                "{action} stops nothing"
            );
        }
        assert!(
            claim_post_elevation_settle("uninstall", &fresh),
            "the ones that stop nothing must not spend the wait"
        );
    }

    #[test]
    fn rotate_broker_log_moves_existing_file_to_prev() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(nrr_platform_api::paths::BROKER_LOG_FILE);
        fs::write(&path, b"session one\n").expect("write log");

        rotate_broker_log(&path);

        assert!(!path.exists(), "current log must be moved out of the way");
        let prev = dir
            .path()
            .join(nrr_platform_api::paths::BROKER_PREVIOUS_LOG_FILE);
        assert_eq!(
            fs::read_to_string(&prev).expect("read prev"),
            "session one\n"
        );
    }

    #[test]
    fn rotate_broker_log_replaces_an_older_prev() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(nrr_platform_api::paths::BROKER_LOG_FILE);
        let prev = dir
            .path()
            .join(nrr_platform_api::paths::BROKER_PREVIOUS_LOG_FILE);
        fs::write(&prev, b"stale, two sessions ago\n").expect("write stale prev");
        fs::write(&path, b"session two\n").expect("write log");

        rotate_broker_log(&path);

        assert_eq!(
            fs::read_to_string(&prev).expect("read prev"),
            "session two\n"
        );
    }

    #[test]
    fn rotate_broker_log_is_a_noop_when_no_file_exists() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(nrr_platform_api::paths::BROKER_LOG_FILE);

        rotate_broker_log(&path);

        assert!(!path.exists());
        assert!(!dir
            .path()
            .join(nrr_platform_api::paths::BROKER_PREVIOUS_LOG_FILE)
            .exists());
    }

    #[test]
    fn the_broker_log_never_lands_in_a_user_writable_temp_dir() {
        let temp = std::env::temp_dir();
        for (dir, owned_from) in log_dir_candidates() {
            assert!(
                !dir.starts_with(&temp),
                "an elevated process must not append to a fixed name under {}: {}",
                temp.display(),
                dir.display()
            );
            assert!(dir.starts_with(&owned_from));
        }
    }

    #[test]
    fn a_user_owned_log_directory_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        // An elevated admin (as on CI) would otherwise create it owned by Administrators.
        let sid = crate::windows_sys::current_process_user_sid().expect("own SID");
        let owned = std::process::Command::new(nrr_platform_windows::system_shell::system32_exe(
            "icacls.exe",
        ))
        .arg(dir.path())
        .args(["/setowner", &format!("*{sid}"), "/Q"])
        .output()
        .expect("run icacls");
        assert!(owned.status.success(), "icacls /setowner: {owned:?}");
        let logs = dir.path().join("logs");
        let refused = super::prepare_trusted_log_dir(&logs, dir.path());
        assert!(
            refused.is_err(),
            "a directory an ordinary account owns must not take elevated writes"
        );
    }

    /// A missing ancestor is never created: between a check and an elevated
    /// `create_dir_all` the user could have planted it as a junction.
    #[test]
    fn a_missing_parent_of_the_log_directory_is_not_created() {
        let dir = tempfile::tempdir().expect("temp dir");
        let product = dir.path().join("NetRuleRouter");
        let refused = super::prepare_trusted_log_dir(&product.join("logs"), &product);
        assert!(refused.is_err(), "nothing to log into without the parent");
        assert!(
            !product.exists(),
            "the elevated broker created a missing ancestor"
        );
    }

    mod connection_budget {
        use std::sync::mpsc;
        use std::thread;
        use std::time::{Duration, Instant};

        use nrr_ipc_client::wire::{read_frame, write_frame};

        use super::super::{exchange, Served};
        use crate::protocol::{BrokerRequest, BrokerResponse, BROKER_PING, BROKER_SHUTDOWN};
        use crate::windows_sys::{
            accept_with_parent_watch, connect_pipe, create_owner_restricted_pipe,
            current_process_user_sid, disconnect_and_close, open_parent_process, AcceptResult,
            NoFlush, OwnedHandle, PipeIo,
        };

        const NONCE: &str = "budget-nonce";

        /// Serves `connections` in turn the way the broker's accept loop does,
        /// reporting whether each retired the broker and how long it held the
        /// thread.
        fn serve(
            name: &str,
            budget: Duration,
            work: Duration,
            connections: usize,
        ) -> (thread::JoinHandle<()>, mpsc::Receiver<(bool, Duration)>) {
            let sid = current_process_user_sid().expect("own sid");
            let name = name.to_string();
            let (tx, rx) = mpsc::channel();
            let server = thread::spawn(move || {
                let parent = open_parent_process(std::process::id()).expect("parent self");
                let mut pending = create_owner_restricted_pipe(&name, &sid, true).expect("pipe");
                for _ in 0..connections {
                    assert!(matches!(
                        accept_with_parent_watch(pending.raw(), parent.raw()),
                        AcceptResult::Connected
                    ));
                    let next = create_owner_restricted_pipe(&name, &sid, false).expect("next");
                    let mut io = PipeIo::new(pending.raw()).expect("server io");
                    let started = Instant::now();
                    let outcome = exchange(&mut io, NONCE, budget, |request| {
                        thread::sleep(work);
                        let served = if request.operation == BROKER_SHUTDOWN {
                            Served::Shutdown
                        } else {
                            Served::Continue
                        };
                        (
                            BrokerResponse::ok(serde_json::json!(request.operation)),
                            served,
                        )
                    });
                    drop(io);
                    disconnect_and_close(pending.into_raw());
                    pending = next;
                    let _ = tx.send((matches!(outcome, Served::Shutdown), started.elapsed()));
                }
            });
            (server, rx)
        }

        fn pipe_name(tag: &str) -> String {
            format!(
                r"\\.\pipe\NetRuleRouter\broker-{tag}-{}",
                std::process::id()
            )
        }

        fn send(handle: &OwnedHandle, operation: &str) -> PipeIo {
            let mut io = PipeIo::new(handle.raw()).expect("client io");
            io.set_timeout(Duration::from_secs(10));
            let request = BrokerRequest {
                nonce: NONCE.to_string(),
                operation: operation.to_string(),
                payload: serde_json::json!({}),
                timeout_ms: 0,
            };
            write_frame(&mut NoFlush(&mut io), &request).expect("write request");
            io
        }

        #[test]
        fn a_silent_client_is_dropped_and_the_revoke_behind_it_is_served() {
            let name = pipe_name("silent");
            let budget = Duration::from_millis(500);
            let (server, outcomes) = serve(&name, budget, Duration::ZERO, 2);

            let silent = connect_pipe(&name, Duration::from_secs(5)).expect("silent connect");
            let revoke = connect_pipe(&name, Duration::from_secs(5)).expect("revoke connect");
            let asked = Instant::now();
            let mut io = send(&revoke, BROKER_SHUTDOWN);
            let answer: BrokerResponse = read_frame(&mut io).expect("revoke answered");
            assert!(answer.ok);
            assert!(
                asked.elapsed() < Duration::from_secs(5),
                "the revoke waited {:?} behind a client that said nothing",
                asked.elapsed()
            );
            drop(io);
            drop(revoke);

            let (retired, held) = outcomes.recv().expect("silent outcome");
            assert!(!retired);
            assert!(held < budget + Duration::from_secs(2), "held {held:?}");
            let (retired, _) = outcomes.recv().expect("revoke outcome");
            assert!(retired, "the revoke must retire the broker");
            drop(silent);
            server.join().expect("server thread");
        }

        /// A launcher that stopped waiting for the answer has still delivered
        /// its revoke.
        #[test]
        fn a_request_left_by_a_client_that_hung_up_is_still_honoured() {
            let name = pipe_name("hungup");
            let (server, outcomes) = serve(&name, Duration::from_secs(2), Duration::ZERO, 1);

            let handle = connect_pipe(&name, Duration::from_secs(5)).expect("connect");
            drop(send(&handle, BROKER_SHUTDOWN));
            drop(handle);

            let (retired, _) = outcomes.recv().expect("outcome");
            assert!(retired);
            server.join().expect("server thread");
        }

        #[test]
        fn a_late_request_and_work_longer_than_the_io_budget_are_answered() {
            let name = pipe_name("slow");
            let budget = Duration::from_millis(800);
            let work = Duration::from_millis(1200);
            let (server, outcomes) = serve(&name, budget, work, 1);

            let handle = connect_pipe(&name, Duration::from_secs(5)).expect("connect");
            thread::sleep(Duration::from_millis(300));
            let mut io = send(&handle, BROKER_PING);
            let answer: BrokerResponse = read_frame(&mut io).expect("answered");
            assert_eq!(answer.payload, Some(serde_json::json!(BROKER_PING)));
            drop(io);
            drop(handle);

            let (retired, held) = outcomes.recv().expect("outcome");
            assert!(!retired);
            assert!(
                held < budget + work,
                "a client that hung up was waited for: {held:?}"
            );
            server.join().expect("server thread");
        }

        #[test]
        fn a_client_that_keeps_the_line_after_its_answer_is_let_go() {
            let name = pipe_name("linger");
            let budget = Duration::from_millis(500);
            let (server, outcomes) = serve(&name, budget, Duration::ZERO, 1);

            let handle = connect_pipe(&name, Duration::from_secs(5)).expect("connect");
            let mut io = send(&handle, BROKER_PING);
            let answer: BrokerResponse = read_frame(&mut io).expect("answered");
            assert!(answer.ok);

            let (_, held) = outcomes.recv().expect("outcome");
            assert!(held < budget + Duration::from_secs(2), "held {held:?}");
            drop(io);
            drop(handle);
            server.join().expect("server thread");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_child_that_never_answers_is_killed_at_the_budget() {
        use std::time::Instant;

        // A child that runs far longer than the budget — the shape of a
        // wedged `nrr-service.exe stop`.
        let mut cmd = std::process::Command::new("ping");
        cmd.args(["-n", "30", "127.0.0.1"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        let started = Instant::now();
        let result = super::run_with_budget(cmd, std::time::Duration::from_millis(300));

        assert!(result.is_err(), "the broker must give up on a hung child");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the accept loop must not be held past the budget"
        );
    }
}
