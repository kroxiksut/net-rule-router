//! SCM dispatcher, control handler and status reporter — the parts that run
//! this process from the inside and therefore cannot live anywhere else.
//!
//! The *outside* half (register, remove, start, stop, query) lives in
//! `nrr_platform_windows::service_control` behind `ServiceControlPort`, so the
//! console drives the same path those verbs drive. What remains here are the
//! lifecycle flows the OS call itself doesn't know about, e.g. backing up the
//! state database before a binary update.
//!
//! Uses the `windows-service` crate:
//!
//! - `service_dispatcher::start` connects this binary to SCM.
//! - `define_windows_service!` generates the FFI shim that SCM calls.
//! - `service_control_handler::register` installs our handler; we map
//!   SCM control codes onto the `StopToken`.
//! - `ServiceStatusHandle::set_service_status` is the status reporter
//!   the runtime sees through the `ServiceController` trait.
//!
//! Mapping from `ServiceRuntimeState` to SCM's `ServiceState`:
//!
//! - `Starting` → `StartPending`
//! - `Running` / `Degraded` / `RecoveryRequired` / `Disabled` →
//!   `Running` (degraded states are visible via the GUI's
//!   `HealthReporter`, not via SCM)
//! - `Stopping` → `StopPending`
//! - `Stopped` → `Stopped`
//!
//! Supported control codes: `Stop`, `Shutdown`, `Interrogate`, `PowerEvent`,
//! `SessionChange`. `Pause` and `Continue` are not advertised — the policy state
//! machine has no coherent "paused" state.

use std::ffi::OsString;
use std::time::Duration;

mod startup_apps;

use nrr_platform_api::service_control::{ServiceControlError, ServiceControlPort};
use nrr_platform_windows::event_log::WindowsEventLog;
use nrr_platform_windows::service_control::WindowsServiceControl;
use nrr_service_runtime::lifecycle_journal::LifecycleJournal;
use nrr_service_runtime::lifecycle_matrix::{
    stop_plan, FilterTeardown, LifecycleInputs, StopPlan, StopReason,
};
use nrr_service_runtime::{
    run_bootstrap, run_supervised_runtime, BootstrapConfig, InstallConfig, InstallOutcome,
    ServiceController, ServiceRuntimeState, StopToken, UninstallConfig, UninstallOutcome,
    SERVICE_NAME,
};
use nrr_storage::StorageProfile;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

/// Errors returned by the SCM-mode entrypoint. `NotLaunchedBySCM` is
/// the canonical "I was started from a shell" signal that triggers
/// console-mode fallback.
#[derive(Debug)]
pub enum ScmError {
    /// `service_dispatcher::start` returned ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.
    NotLaunchedBySCM,
    /// SCM dispatcher returned a different error.
    Dispatch(String),
    /// Service control handler registration / status reporting failed.
    Handler(String),
    /// Install / uninstall went wrong.
    Manager(String),
    /// The protected copy the install registers could not be put in place.
    Relocation(String),
}

impl std::fmt::Display for ScmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLaunchedBySCM => write!(f, "not launched by SCM"),
            Self::Dispatch(s) => write!(f, "SCM dispatcher: {s}"),
            Self::Handler(s) => write!(f, "service control handler: {s}"),
            Self::Manager(s) => write!(f, "SCM manager: {s}"),
            Self::Relocation(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for ScmError {}

impl From<ServiceControlError> for ScmError {
    fn from(err: ServiceControlError) -> Self {
        match err {
            ServiceControlError::Relocation { .. } => Self::Relocation(err.to_string()),
            other => Self::Manager(other.to_string()),
        }
    }
}

impl ScmError {
    /// The verb's exit code for this failure. A relocation failure has its own,
    /// so the broker that ran the verb can name it without reading the text.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Relocation(_) => nrr_platform_api::service_control::RELOCATION_FAILED_EXIT_CODE,
            _ => 1,
        }
    }
}

/// The service manager, reached through the neutral port.
fn control() -> impl ServiceControlPort {
    WindowsServiceControl::new()
}

// ── Dispatcher entrypoint ────────────────────────────────────────────────────

define_windows_service!(ffi_service_main, scm_service_main);

// SCM invokes ServiceMain on a different thread with a fixed ABI.
static DISPATCH_PROTECTION: std::sync::Mutex<Option<startup_apps::DispatchProtection>> =
    std::sync::Mutex::new(None);

fn take_protection() -> Option<startup_apps::DispatchProtection> {
    DISPATCH_PROTECTION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// Connect to SCM and block here until SCM tells us to stop. Returns
/// `Err(NotLaunchedBySCM)` when invoked from a non-SCM parent so the
/// caller can fall back to console mode.
pub fn run_under_scm() -> Result<(), ScmError> {
    if nrr_platform_windows::process_lineage::system_service_launch() {
        // Leave headroom under SCM's dispatcher deadline. A failed or late
        // install must not acknowledge an unguarded start to the caller.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("nrr-startup-guard".into())
            .spawn(move || {
                let _ = tx.send(startup_apps::DispatchProtection::prepare());
            })
            .map_err(|e| ScmError::Dispatch(e.to_string()))?;
        let protection = rx
            .recv_timeout(Duration::from_secs(20))
            .map_err(|e| ScmError::Dispatch(format!("startup protection: {e}")))?
            .map_err(ScmError::Dispatch)?;
        *DISPATCH_PROTECTION
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(protection);
    }
    let result = service_dispatcher::start(SERVICE_NAME, ffi_service_main);
    drop(take_protection());
    match result {
        Ok(()) => Ok(()),
        Err(windows_service::Error::Winapi(io_err)) => {
            // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063
            if io_err.raw_os_error() == Some(1063) {
                Err(ScmError::NotLaunchedBySCM)
            } else {
                Err(ScmError::Dispatch(io_err.to_string()))
            }
        }
        Err(e) => Err(ScmError::Dispatch(e.to_string())),
    }
}

/// Real entrypoint invoked by SCM through `define_windows_service!`.
/// Sets up the control handler, runs the runtime, reports the final
/// `Stopped` status. Errors are intentionally swallowed at this layer
/// because SCM has already disconnected stdin/stdout — there is no
/// useful place to surface them.
fn scm_service_main(_args: Vec<OsString>) {
    // Before stderr is pointed into the log directory: that file is the first
    // thing written into the data tree.
    let early = take_protection();
    let (refused, lockdown) = if let Some(guard) = &early {
        (None, guard.lockdown)
    } else {
        let started = std::time::Instant::now();
        (crate::lock_down_data_tree().err(), started.elapsed())
    };
    // Without the capture, a panic during startup leaves no trace anywhere.
    if refused.is_none() {
        capture_stderr();
    }
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_scm_inner(refused, lockdown, early)
    }));
    if ran.is_err() {
        report_stopped_after_panic();
    }
}

/// A panic out of the service body is reported as a failed stop, so SCM's
/// recovery starts the service again and the next start sweeps what this one
/// left. Unreported, the dispatcher would keep the process alive as "running"
/// with nothing behind it; if even the report fails, aborting is what SCM
/// reads as a crash.
fn report_stopped_after_panic() {
    let reported = service_control_handler::register(SERVICE_NAME, |_| {
        ServiceControlHandlerResult::NotImplemented
    })
    .and_then(|handle| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: stopped_exit_code(false, true),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        })
    });
    if reported.is_err() {
        std::process::abort();
    }
}

/// Send stderr to a file in the log directory. Resolves the directory
/// directly rather than waiting for bootstrap, because the failures worth
/// catching happen before bootstrap returns.
#[cfg(windows)]
fn capture_stderr() {
    let Ok(topology) =
        nrr_storage::resolve_storage_topology(&nrr_storage::StorageProfile::ProductionService)
    else {
        return;
    };
    if let Some(path) = crate::stderr_capture::redirect_stderr_to_logs(&topology.logs_dir) {
        eprintln!("nrr-service: stderr capture started at {}", path.display());
    }
}

/// The service-specific exit code of a stop none of our own verbs asked for.
/// Non-zero, so SCM's recovery actions start the service again.
const STOPPED_UNASKED: u32 = 2;

/// The service-specific exit code of a stop that outran its hard limit:
/// non-zero for the same reason, so the next start clears what it left.
const STOP_OVERRAN: u32 = 3;

/// Controls advertised while Running. Each entry is load-bearing, and an
/// omission is silent: SCM simply never delivers that control. `SESSION_CHANGE`
/// carries the sign-in the DNS resolver arms on; `PRESHUTDOWN` buys teardown
/// more than the five seconds a shutdown handler gets.
fn running_controls() -> ServiceControlAccept {
    ServiceControlAccept::STOP
        | ServiceControlAccept::PRESHUTDOWN
        | ServiceControlAccept::SHUTDOWN
        | ServiceControlAccept::POWER_EVENT
        | ServiceControlAccept::SESSION_CHANGE
}

/// Why a stop control stops the service. Only a stop our own verb marked may
/// be an upgrade, which leaves protection to the new instance; the upgrade
/// marker is consumed only then.
fn stop_reason(deliberate: bool, take_upgrade_marker: impl FnOnce() -> bool) -> StopReason {
    if deliberate && take_upgrade_marker() {
        StopReason::Upgrade
    } else {
        StopReason::ServiceStop
    }
}

/// The exit code a stopped service reports. Any non-zero one makes SCM's
/// recovery start it again, which is what a stop nobody asked for, or one that
/// outran its limit, must get.
fn stopped_exit_code(stop_overran: bool, unasked: bool) -> ServiceExitCode {
    if stop_overran {
        ServiceExitCode::ServiceSpecific(STOP_OVERRAN)
    } else if unasked {
        ServiceExitCode::ServiceSpecific(STOPPED_UNASKED)
    } else {
        ServiceExitCode::Win32(0)
    }
}

/// The SCM state for a runtime state. A service that cannot enforce still
/// reports running: SCM restarts a stopped one, and a restart does not cure
/// what `RecoveryRequired` needs a person for.
fn scm_state_for(state: ServiceRuntimeState) -> ServiceState {
    match state {
        ServiceRuntimeState::Starting => ServiceState::StartPending,
        ServiceRuntimeState::Running
        | ServiceRuntimeState::Degraded
        | ServiceRuntimeState::RecoveryRequired
        | ServiceRuntimeState::Disabled => ServiceState::Running,
        ServiceRuntimeState::Stopping => ServiceState::StopPending,
        ServiceRuntimeState::Stopped => ServiceState::Stopped,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StartPath {
    /// The data tree could not be locked down: report stopped, exit code 0.
    DataTreeRefused,
    /// A restart scheduled before `nrr-cli stop`: sweep and stay stopped.
    StayStopped,
    Run,
}

fn start_path(data_tree_refused: bool, stay_stopped: bool) -> StartPath {
    if data_tree_refused {
        StartPath::DataTreeRefused
    } else if stay_stopped {
        StartPath::StayStopped
    } else {
        StartPath::Run
    }
}

/// How long a skipped restart may spend sweeping before SCM reads it as hung:
/// the filter sweep's own budget, with room for the DNS and route passes.
const SKIPPED_RESTART_SWEEP_HINT: Duration = Duration::from_secs(90);

/// What a restart skipped at `stop`'s request takes down: the stop verb's own
/// plan, not the after-crash one. The user stopped the service, so its blocks
/// come off whatever the leak-guard setting — a block with no service to lift
/// it is a lockout — and the dead instance's routes go with them.
fn skipped_restart_plan(leak_guard_armed: bool) -> StopPlan {
    stop_plan(
        StopReason::ServiceStop,
        LifecycleInputs {
            leak_guard_armed,
            keep_rule_routes_on_stop: false,
        },
    )
}

/// Carry out [`skipped_restart_plan`] on a machine with no service running.
/// `true` when everything reachable went.
fn sweep_after_skipped_restart(
    lease: std::sync::Arc<crate::runtime_deps::IndependentCleanupLease>,
) -> bool {
    // Unknown counts as armed; the plan removes all either way, so the read
    // only documents the input.
    let plan = skipped_restart_plan(true);
    if plan.filters == FilterTeardown::RemoveAll {
        return matches!(
            crate::runtime_deps::sweep_orphaned_machine_state_with_lease(Some(lease)),
            crate::runtime_deps::SweepOutcome::Done
        );
    }
    nrr_platform_windows::dns_redirect::sweep_orphan_dns_state(
        &nrr_platform_windows::dns_redirect::TransactedNrptStore,
        &nrr_platform_windows::dns_redirect::WindowsSearchList,
    )
    .is_clean()
}

fn sweep_skipped_restart_with_state(
    conn: Result<rusqlite::Connection, String>,
    sweep: impl FnOnce(std::sync::Arc<crate::runtime_deps::IndependentCleanupLease>) -> bool,
) -> Result<bool, String> {
    let lease = crate::runtime_deps::IndependentCleanupLease::acquire(conn?)?;
    Ok(sweep(std::sync::Arc::new(lease)))
}

fn open_skipped_restart_cleanup_db() -> Result<rusqlite::Connection, String> {
    use nrr_platform_windows::trusted_location;
    use rusqlite::OpenFlags;
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let topology = nrr_storage::resolve_storage_topology(&StorageProfile::ProductionService)
        .map_err(|error| error.to_string())?;
    let path = &topology.state_db_path;
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut entry = path.as_os_str().to_os_string();
        entry.push(suffix);
        let entry = std::path::PathBuf::from(entry);
        let metadata = match std::fs::symlink_metadata(&entry) {
            Ok(metadata) => metadata,
            Err(error) if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => {
                continue
            }
            Err(error) => {
                return Err(format!(
                    "cannot inspect the cleanup state database: {error}"
                ))
            }
        };
        if !metadata.is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            || !trusted_location::owner_is_trusted(&entry)?
            || trusted_location::untrusted_writer(&entry)?.is_some()
        {
            return Err("the cleanup state database or its sidecars are not trusted".into());
        }
    }

    // Reserve the existing database without creating or migrating it here.
    let conn = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| format!("cannot open the existing cleanup state database: {error}"))?;
    conn.busy_timeout(Duration::from_secs(2))
        .map_err(|error| error.to_string())?;
    Ok(conn)
}

fn run_scm_inner(
    refused: Option<String>,
    lockdown: Duration,
    early: Option<startup_apps::DispatchProtection>,
) -> Result<(), ScmError> {
    // Left by a stop that never arrived; they must not speak for a later one.
    let _ = nrr_platform_windows::service_control::take_deliberate_stop_marker();
    let _ = nrr_platform_windows::service_control::take_upgrade_stop_marker();
    // Read before the recovery actions come back: a restart skipped here
    // leaves them off, as the stop did, for the next real start to restore.
    let stay_stopped = nrr_platform_windows::service_control::take_stay_stopped_marker();
    // A deliberate stop takes the recovery actions off; a start puts them back.
    let recovery_restored = (!stay_stopped)
        .then(std::env::current_exe)
        .and_then(Result::ok)
        .map(|binary| nrr_platform_windows::service_control::restore_recovery_if_missing(&binary));
    let stop = StopToken::new();
    let stop_for_handler = stop.clone();
    // Only our own verbs mark a stop as wanted. Any other one — `net stop bfe /y`
    // takes us down first while the engine keeps running — ends with an error
    // code, so SCM's recovery starts us again instead of leaving the machine
    // unprotected until a reboot.
    let unasked_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let unasked_stop_for_handler = std::sync::Arc::clone(&unasked_stop);

    let handle_control = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            // Logged on arrival: without this line a stop that never completes
            // is indistinguishable from a process that died on its own.
            ServiceControl::Stop => {
                tracing::info!(target: "nrr::lifecycle", msg_key = "svc-scm-control-received", control = "stop", "SCM control received");
                let deliberate =
                    nrr_platform_windows::service_control::take_deliberate_stop_marker();
                if !deliberate {
                    unasked_stop_for_handler.store(true, std::sync::atomic::Ordering::SeqCst);
                    let engine_down =
                        nrr_platform_windows::service_control::filtering_engine_running()
                            == Some(false);
                    nrr_platform_windows::service_control::note_unasked_stop(if engine_down {
                        nrr_platform_windows::service_control::UnaskedStop::EngineDown
                    } else {
                        nrr_platform_windows::service_control::UnaskedStop::Other
                    });
                    if engine_down {
                        tracing::warn!(
                            target: "nrr::lifecycle",
                            msg_key = "svc-scm-stop-with-filtering-engine",
                            "stopping because the Windows Base Filtering Engine is going down; the service reports a failure so it is started again once the engine is back",
                        );
                    } else {
                        tracing::warn!(
                            target: "nrr::lifecycle",
                            msg_key = "svc-scm-stop-unasked",
                            "stopped by something other than NetRuleRouter's own commands; the service reports a failure so it is started again — `nrr-cli stop` keeps it stopped",
                        );
                    }
                }
                stop_for_handler.request_stop_for(stop_reason(
                    deliberate,
                    nrr_platform_windows::service_control::take_upgrade_stop_marker,
                ));
                ServiceControlHandlerResult::NoError
            }
            // The machine is going down: the teardown hands DNS back and keeps
            // every filter and route (`lifecycle_matrix::stop_plan`).
            ServiceControl::Shutdown => {
                tracing::info!(target: "nrr::lifecycle", msg_key = "svc-scm-control-received", control = "shutdown", "SCM control received");
                stop_for_handler.request_stop_for(StopReason::MachineShutdown);
                ServiceControlHandlerResult::NoError
            }
            // Arrives before `Shutdown` and is waited on for minutes, against the
            // five seconds `WaitToKillServiceTimeout` allows a shutdown handler.
            // Teardown restores system DNS; cut off halfway it leaves the OS
            // resolving through a listener that is gone.
            ServiceControl::Preshutdown => {
                tracing::info!(target: "nrr::lifecycle", msg_key = "svc-scm-control-received", control = "preshutdown", "SCM control received");
                stop_for_handler.request_stop_for(StopReason::MachineShutdown);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            // A wake leaves every binding resolved against a network that is
            // gone; this is the only notification that survives the sleep.
            ServiceControl::PowerEvent(param) => {
                crate::power_scm::dispatch(param);
                ServiceControlHandlerResult::NoError
            }
            // Policy is per-principal: a sign-in is what makes one exist. This
            // is the only prompt notification of it a service gets.
            ServiceControl::SessionChange(param) => {
                crate::logon_scm::dispatch(param);
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    // Called through `extern "system"`, where a panic aborts the process. A
    // control that panicked is refused, so the sender is not told it was taken.
    let event_handler = move |control_event| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle_control(control_event)
        }))
        .unwrap_or(ServiceControlHandlerResult::NotImplemented)
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .map_err(|e| ScmError::Handler(e.to_string()))?;

    let path = start_path(refused.is_some(), stay_stopped);
    // Reported stopped rather than vanished, and with no error code: recovery
    // runs on one, and a start refused for the data tree would only be refused
    // again. The reason is in the log.
    if let (StartPath::DataTreeRefused, Some(reason)) = (&path, refused) {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        });
        return Err(ScmError::Handler(reason));
    }
    // Ends cleanly: an error code would schedule the next restart. First the
    // dead instance's leftovers go, as the stop would have taken them: nothing
    // else is coming to lift its blocks or hand the system DNS back.
    if path == StartPath::StayStopped {
        eprintln!(
            "nrr-service: a restart scheduled before `nrr-cli stop` was skipped; the service stays stopped as asked"
        );
        // The sweep is RPC into the filtering engine under its own budget; a
        // pending state with that much wait hint keeps SCM from calling it a hang.
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: SKIPPED_RESTART_SWEEP_HINT,
            process_id: None,
        });
        match sweep_skipped_restart_with_state(open_skipped_restart_cleanup_db(), sweep_after_skipped_restart) {
            Ok(true) => eprintln!("nrr-service: what the stopped instance left on the machine was removed"),
            Ok(false) => eprintln!(
                "nrr-service: what the stopped instance left could not all be removed; run `nrr-cli reset-network --confirm` or reboot"
            ),
            Err(reason) => eprintln!("nrr-service: skipped restart did not run network cleanup: {reason}"),
        }
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        });
        return Ok(());
    }

    // Build a controller that reports state to SCM. The runtime body
    // calls `report` synchronously; SCM accepts repeated `Running`
    // pings without complaint, so no batching needed.
    struct ScmController {
        handle: windows_service::service_control_handler::ServiceStatusHandle,
        stop: StopToken,
        /// Bumped on every pending report. SCM reads a rising checkpoint as
        /// "still making progress"; a fixed one lets it decide we are wedged.
        checkpoint: std::sync::atomic::AtomicU32,
        /// Mirrors the outcomes into the Application event log, so an operator
        /// who has never opened this product still sees that it started, stopped
        /// or came up unable to enforce. SCM state alone cannot say the last one:
        /// `RecoveryRequired` reports as `Running`.
        journal: LifecycleJournal,
        /// Set when the stop came without our own verb's marker.
        unasked_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl ServiceController for ScmController {
        fn startup_failed(&self) {
            self.unasked_stop
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn report(&self, state: ServiceRuntimeState) {
            self.journal.observe(state);
            let scm_state = scm_state_for(state);
            // Publish before STOPPED: an immediate start must see the same
            // signed app rules that the stopping service last accepted.
            if scm_state == ServiceState::Stopped
                && self.stop.stop_reason() == Some(StopReason::ServiceStop)
                && !self.unasked_stop.load(std::sync::atomic::Ordering::SeqCst)
            {
                if let Err(error) = startup_apps::save_for_next_start() {
                    eprintln!("nrr-service: could not prepare next startup blocks: {error}");
                }
            }
            let controls_accepted = match scm_state {
                ServiceState::Running => running_controls(),
                _ => ServiceControlAccept::empty(),
            };
            let pending = matches!(
                scm_state,
                ServiceState::StartPending | ServiceState::StopPending
            );
            let checkpoint = if pending {
                self.checkpoint
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1
            } else {
                self.checkpoint
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                0
            };
            let _ = self.handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: scm_state,
                controls_accepted,
                exit_code: if scm_state != ServiceState::Stopped {
                    ServiceExitCode::Win32(0)
                } else {
                    stopped_exit_code(
                        nrr_service_runtime::supervised_runtime::stop_overran(),
                        self.unasked_stop.load(std::sync::atomic::Ordering::SeqCst),
                    )
                },
                checkpoint,
                // A pending state with no hint tells SCM to expect an immediate
                // answer, which is how a slow boot reads as a hung one.
                wait_hint: if pending {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(0)
                },
                process_id: None,
            });
        }
    }

    let controller = ScmController {
        handle: status_handle,
        stop: stop.clone(),
        checkpoint: std::sync::atomic::AtomicU32::new(0),
        journal: LifecycleJournal::new(std::sync::Arc::new(WindowsEventLog::new())),
        unasked_stop,
    };
    // A deliberate stop removed even the filters that a crash would leave
    // for adoption. Cover the signed-in user's pinned apps before bootstrap.
    controller.report(ServiceRuntimeState::Starting);
    if let Err(reason) = startup_apps::arm(early) {
        eprintln!("nrr-service: early application protection failed: {reason}");
        controller.startup_failed();
        controller.report(ServiceRuntimeState::Stopped);
        return Err(ScmError::Handler(reason));
    }
    // Production bootstrap profile (`%ProgramData%`-rooted service-owned
    // topology). The topology resolver itself is profile-agnostic.
    let cfg = BootstrapConfig::new(StorageProfile::ProductionService);

    // Bootstrap first, then install the global NDJSON tracing subscriber
    // so the operational `LogWriter` is wired to all `tracing::*` events
    // from this point onward. Run the supervised runtime body so the
    // bootstrap artefacts (and the `Arc<LogWriter>` shared with the
    // global subscriber) live for the full runtime duration.
    let bootstrap_started = std::time::Instant::now();
    let artifacts = run_bootstrap(&cfg);
    let bootstrap = bootstrap_started.elapsed();
    // Carries the live tracing-reload handle out of this block so it can
    // be threaded into `build_supervised_runtime_deps` below, letting a
    // mid-session verbose-logging Save apply without a service restart.
    // `None` when there's no log writer (degraded boot) —
    // `ProductionServiceStability` already tolerates a missing seam.
    let mut verbosity_handle: Option<nrr_service_runtime::TracingVerbosityHandle> = None;
    if let Some(writer) = artifacts.log_writer.as_ref() {
        // See main.rs::read_verbose_logging_flag for rationale. Same
        // probe; same fall-back to false on any error.
        let verbose = crate::read_verbose_logging_flag(&artifacts.topology.state_db_path);
        let (_outcome, handle) = nrr_service_runtime::install_ndjson_tracing_with_verbose(
            std::sync::Arc::clone(writer),
            verbose,
        );
        verbosity_handle = Some(handle);
        tracing::info!(
            target: "nrr::stability",
            msg_key = "svc-boot-ndjson-verbosity",
            verbose,
            "operational NDJSON verbosity",
        );
        // Everything above ran before there was a log to write to; without
        // this line a slow start shows only as a gap before the first one.
        let since_process_start_ms =
            nrr_platform_windows::service_control::own_process_start_time()
                .and_then(|created| created.elapsed().ok())
                .map_or(0, |age| age.as_millis() as u64);
        tracing::info!(
            target: "nrr::boot",
            msg_key = "svc-boot-before-logging",
            since_process_start_ms,
            lockdown_ms = lockdown.as_millis() as u64,
            bootstrap_ms = bootstrap.as_millis() as u64,
            "time spent before the log opened",
        );
    }

    match &recovery_restored {
        Some(Ok(true)) => tracing::info!(
            target: "nrr::boot",
            "the SCM recovery actions a deliberate stop had removed were restored"
        ),
        Some(Err(e)) => tracing::warn!(
            target: "nrr::boot",
            error = %e,
            "the SCM recovery actions could not be checked"
        ),
        _ => {}
    }

    // Crash recovery hook (mirrors console mode).
    let recovery_outcome = nrr_service_runtime::run_crash_recovery_on_startup(
        &artifacts.topology.data_dir,
        artifacts.audit_writer.clone(),
        std::sync::Arc::new(nrr_service_runtime::ProductionIdGenerator::new()),
    );
    tracing::info!(
        target: "nrr::recovery",
        msg_key = "svc-boot-crash-recovery-complete",
        outcome = ?recovery_outcome,
        "crash recovery probe complete",
    );
    let mut artifacts = artifacts;
    // A blocking outcome walks the runtime straight to `RecoveryRequired`;
    // a stale marker only adds a warning to the health card.
    recovery_outcome.record_in(&mut artifacts.report);
    // A restart after a stop nobody asked for says so on the health card: the
    // machine was unprotected between the stop and now.
    if let Some(cause) = nrr_platform_windows::service_control::take_unasked_stop_note() {
        use nrr_platform_windows::service_control::UnaskedStop;
        let why = match cause {
            UnaskedStop::EngineDown => "the Windows filtering engine (BFE) restarted",
            UnaskedStop::Other => "the service was stopped by something other than this program",
        };
        tracing::warn!(
            target: "nrr::boot",
            msg_key = "svc-boot-restarted-after-unasked-stop",
            cause = ?cause,
            "the service started again after a stop nobody asked for; protection was off in between",
        );
        artifacts.report.warn(
            nrr_service_runtime::bootstrap::phases::PROTECTION_INTERRUPTION,
            format!("started again after {why}; protection was off in between"),
        );
    }

    // A dead instance's blocks are settled inside the deps build, never here:
    // held for the first pass while anyone has leak protection on
    // (`lifecycle_matrix::orphaned_blocks_at_start`).
    //
    // Everything this product enforces goes through the filtering engine, so
    // a stopped one explains an otherwise baffling boot before it happens.
    match nrr_platform_windows::service_control::filtering_engine_running() {
        Some(true) => {}
        Some(false) => tracing::error!(
            target: "nrr::boot",
            msg_key = "svc-scm-bfe-not-running",
            "the Windows Base Filtering Engine (BFE) service is not running — nothing can be enforced \
             until it is started; every filter operation from here on will fail or hang",
        ),
        None => tracing::warn!(
            target: "nrr::boot",
            msg_key = "svc-scm-bfe-status-unknown",
            "could not read the state of the Windows Base Filtering Engine (BFE) service",
        ),
    }

    tracing::info!(target: "nrr::boot", msg_key = "svc-boot-stage-entered", stage = "build-deps", "boot stage entered");
    let deps = match crate::runtime_deps::build_supervised_runtime_deps(
        &artifacts,
        verbosity_handle,
    ) {
        Ok(deps) => deps,
        Err(reason) => {
            tracing::error!(target: "nrr::boot", reason = %reason, "startup refused before enforcement setup");
            eprintln!("[nrr] startup refused: {reason}");
            controller.report(ServiceRuntimeState::Stopped);
            return Err(ScmError::Handler(reason));
        }
    };
    tracing::info!(target: "nrr::boot", msg_key = "svc-boot-stage-entered", stage = "run-runtime", "boot stage entered");
    run_supervised_runtime(&controller, &stop, artifacts, deps);

    // Net-event collection is a MACHINE-WIDE Base Filtering Engine setting, not
    // a property of our handle: left on, BFE goes on recording every classify
    // for every process on the host with nobody consuming the events. Put it
    // back here rather than trusting the observer's `Drop` — a source the
    // consumer threads still reference is never dropped.
    #[cfg(target_os = "windows")]
    nrr_platform_windows::conn_observe::wfp_events::restore_engine_options();

    Ok(())
}

// ── Install / uninstall ──────────────────────────────────────────────────────

/// Register the service with SCM using the given `config`. Requires admin.
pub fn install_service_with_config(config: &InstallConfig) -> Result<InstallOutcome, ScmError> {
    Ok(control().install(config)?)
}

/// Register the service using defaults derived from the current executable.
pub fn install_service() -> Result<(), ScmError> {
    let binary_path =
        std::env::current_exe().map_err(|e| ScmError::Manager(format!("current_exe: {e}")))?;
    install_service_with_config(&InstallConfig::production_defaults(binary_path))?;
    Ok(())
}

/// Unregister the service and optionally remove service-owned data.
///
/// Removing the service alone leaves the data in place, so nothing has to be
/// rescued ahead of the removal: a diagnostics archive can still be built from
/// the files afterwards. Purging is the application-removal path, and there the
/// operator asked for the data to go.
pub fn uninstall_service_with_config(
    config: &UninstallConfig,
) -> Result<UninstallOutcome, ScmError> {
    let report = control().uninstall(&config.port_spec())?;

    Ok(UninstallOutcome {
        data_removed: report.data_removed,
        rule_files_preserved: config.preserve_user_rule_files,
        machine_state_cleared: report.machine_state_cleared,
    })
}

/// Start the registered service and wait briefly for it to reach `Running`.
pub fn start_service(timeout_secs: u64) -> Result<(), ScmError> {
    Ok(control().start(Duration::from_secs(timeout_secs))?)
}

/// Stop the registered service and wait for `Stopped`.
pub fn stop_service(timeout_secs: u64) -> Result<(), ScmError> {
    Ok(control().stop(Duration::from_secs(timeout_secs))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relocation_failure_keeps_its_own_exit_code() {
        let relocation = ScmError::from(ServiceControlError::Relocation {
            detail: "disk full".to_string(),
        });
        assert_eq!(
            relocation.exit_code(),
            nrr_platform_api::service_control::RELOCATION_FAILED_EXIT_CODE
        );
        assert!(relocation.to_string().contains("disk full"));
        let other = ScmError::from(ServiceControlError::AccessDenied);
        assert_eq!(other.exit_code(), 1);
        assert_ne!(
            other.exit_code(),
            nrr_platform_api::service_control::RELOCATION_FAILED_EXIT_CODE
        );
    }

    /// A restart skipped for `stop` leaves nothing of the dead instance behind:
    /// its blocks and routes go whatever the leak-guard setting, unlike the
    /// after-crash sweep, which keeps a block someone asked for.
    #[test]
    fn a_skipped_restart_sweeps_everything_the_dead_instance_left() {
        use nrr_service_runtime::lifecycle_matrix::RouteTeardown;
        for armed in [false, true] {
            let plan = skipped_restart_plan(armed);
            assert_eq!(plan.filters, FilterTeardown::RemoveAll, "armed={armed}");
            assert_eq!(plan.routes, RouteTeardown::RemoveAll, "armed={armed}");
        }
        assert_ne!(
            skipped_restart_plan(true),
            nrr_service_runtime::lifecycle_matrix::after_crash_plan(LifecycleInputs {
                leak_guard_armed: true,
                keep_rule_routes_on_stop: false,
            })
        );
    }

    /// An upgrade hands protection to the new instance, so only our own verb's
    /// stop may be one: a stray upgrade marker must not turn `net stop` into a
    /// stop that leaves the machine's blocks to nobody.
    #[test]
    fn only_a_deliberate_stop_can_be_an_upgrade() {
        assert_eq!(stop_reason(true, || true), StopReason::Upgrade);
        assert_eq!(stop_reason(true, || false), StopReason::ServiceStop);
        let mut consulted = false;
        assert_eq!(
            stop_reason(false, || {
                consulted = true;
                true
            }),
            StopReason::ServiceStop
        );
        assert!(!consulted, "an unasked stop must leave the upgrade marker");
    }

    /// SCM restarts a service only on a non-zero exit code.
    #[test]
    fn an_unasked_or_overrun_stop_is_restarted_and_an_asked_one_is_not() {
        let restarts = |code: ServiceExitCode| code != ServiceExitCode::Win32(0);
        assert!(restarts(stopped_exit_code(false, true)));
        assert!(restarts(stopped_exit_code(true, false)));
        assert!(restarts(stopped_exit_code(true, true)));
        assert!(!restarts(stopped_exit_code(false, false)));
        assert_ne!(
            stopped_exit_code(true, true),
            stopped_exit_code(false, true),
            "the log tells an overrun from an unasked stop"
        );
    }

    /// A service that cannot enforce must stay up for the user to see why;
    /// reported stopped, SCM would restart it into the same state forever.
    #[test]
    fn a_service_needing_recovery_reports_running() {
        for state in [
            ServiceRuntimeState::Running,
            ServiceRuntimeState::Degraded,
            ServiceRuntimeState::RecoveryRequired,
            ServiceRuntimeState::Disabled,
        ] {
            assert_eq!(scm_state_for(state), ServiceState::Running, "{state:?}");
        }
        assert_eq!(
            scm_state_for(ServiceRuntimeState::Stopped),
            ServiceState::Stopped
        );
    }

    #[test]
    fn a_refused_data_tree_or_a_pending_stay_stopped_never_runs_the_service() {
        assert_eq!(start_path(true, false), StartPath::DataTreeRefused);
        assert_eq!(start_path(true, true), StartPath::DataTreeRefused);
        assert_eq!(start_path(false, true), StartPath::StayStopped);
        assert_eq!(start_path(false, false), StartPath::Run);
    }

    #[test]
    fn managed_skipped_restart_never_sweeps_without_a_known_disabled_policy() {
        use nrr_domain::{
            managed_policy::ManagedPolicyConfiguration, user_principal::UserPrincipal,
        };
        use nrr_storage::{
            managed_policy::ManagedPolicyRepository,
            managed_policy_transition::{
                BeginManagedPolicyTransition, ManagedPolicyTransitionRepository,
                ManagedTransitionManifest, ManagedTransitionSubject,
            },
            migration::SqliteMigrationRunner,
            repository::MigrationRunner,
        };

        let directory = tempfile::tempdir().expect("test directory");
        let path = directory.path().join("state.sqlite");
        let runner =
            SqliteMigrationRunner::for_state_db(rusqlite::Connection::open(&path).expect("db"));
        runner.run_pending_migrations().expect("migrate");
        let conn = runner.into_connection();
        let open = || rusqlite::Connection::open(&path).map_err(|error| error.to_string());
        assert_eq!(sweep_skipped_restart_with_state(open(), |_| true), Ok(true));
        assert!(sweep_skipped_restart_with_state(
            Err("missing state database".into()),
            |_| panic!("swept without state database")
        )
        .is_err());

        let mut late_worker_lease = None;
        assert_eq!(
            sweep_skipped_restart_with_state(open(), |lease| {
                late_worker_lease = Some(lease);
                false
            }),
            Ok(false)
        );
        conn.busy_timeout(Duration::ZERO).expect("no retry");
        assert!(
            conn.execute_batch("BEGIN IMMEDIATE").is_err(),
            "late WFP worker must still exclude a managed writer"
        );
        drop(late_worker_lease);
        conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK")
            .expect("released after worker exit");

        let owner = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("owner");
        let enabled = ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("enabled");
        let initial = ManagedPolicyRepository::new(&conn).get().expect("policy");
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let manifest = ManagedTransitionManifest::new(
            "test-v1".into(),
            vec![ManagedTransitionSubject {
                principal: owner.clone(),
                previous_plan: vec![1],
                proposed_plan: vec![2],
            }],
        )
        .expect("manifest");
        assert!(matches!(
            journal
                .prepare_bound(&owner, &initial, &enabled, &manifest, [7; 32], 1)
                .expect("prepare"),
            BeginManagedPolicyTransition::Prepared(_)
        ));
        let pending = journal.recovery_state().expect("pending");
        assert!(sweep_skipped_restart_with_state(open(), |_| panic!(
            "swept during a pending managed transition"
        ))
        .is_err());
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&conn)
                .recovery_state()
                .expect("state"),
            pending
        );
    }

    /// Every control the handler branches on has to be advertised too — an
    /// unadvertised one is never delivered, so the branch is dead code that
    /// looks alive.
    #[test]
    fn running_advertises_every_control_the_handler_acts_on() {
        let accepted = running_controls();
        for (control, name) in [
            (ServiceControlAccept::STOP, "stop"),
            (ServiceControlAccept::PRESHUTDOWN, "preshutdown"),
            (ServiceControlAccept::SHUTDOWN, "shutdown"),
            (ServiceControlAccept::POWER_EVENT, "power event"),
            (ServiceControlAccept::SESSION_CHANGE, "session change"),
        ] {
            assert!(
                accepted.contains(control),
                "the handler acts on {name} but SCM is never told to send it",
            );
        }
    }
}
