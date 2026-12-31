//! Windows service entrypoint binary.
//!
//! Modes (selected by argv\[1\]):
//!
//! - default (no arg, or invoked by SCM)  — connect to the Service
//!   Control Manager via `service_dispatcher::start`. If that returns
//!   `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` we fall back to console
//!   mode automatically (the canonical sign that the binary was launched
//!   from a shell rather than by SCM).
//! - `console` / `--console`  — run the runtime in the foreground with
//!   a Ctrl+C → `request_stop()` handler. For local dev / smoke tests.
//! - `install` / `--install`  — register the service with SCM
//!   (display name, description, autostart-delayed). Requires admin.
//! - `uninstall` / `--uninstall`  — unregister. Requires admin.
//! - `status` / `--status`  — print a one-shot orchestration banner
//!   and exit. Used by the smoke checklist.
//!
//! This binary delegates bootstrap, policy load, IPC server, and apply
//! control to the runtime body in
//! `nrr-service-runtime::run_supervised_runtime`.

use std::env;

use nrr_service_runtime::service_runtime_orchestration_snapshot;

// A panic on foreign bytes is contained by unwinding; under abort one bad
// packet would stop the service and lift its protection.
#[cfg(panic = "abort")]
compile_error!("the service must be built with panic = \"unwind\"");

#[cfg(windows)]
mod console_ctrl;
#[cfg(windows)]
mod logon_scm;
#[cfg(windows)]
pub mod managed_batch_authority;
#[cfg(windows)]
mod power_scm;
#[cfg(windows)]
mod scm;
#[cfg(windows)]
mod service_config;

// Named-pipe IPC server modules. Cross-platform pieces (the in-memory
// transport) compile everywhere so unit tests run on CI without Windows;
// the actual pipe server is windows-only. The wire codec lives in
// `nrr-ipc-client` (single source of truth shared by client and server).
#[cfg(windows)]
mod named_pipe_acl;
#[cfg(windows)]
mod named_pipe_identity;
mod named_pipe_inmem;
#[cfg(windows)]
mod named_pipe_server;

// Production `SupervisedRuntimeDeps` builder. Called by both SCM mode
// (`scm.rs::run_scm_inner`) and console mode (`run_console`).
#[cfg(windows)]
mod runtime_deps;
// Redirecting the process stderr handle is a Win32 mechanism; the Linux
// daemon gets the same evidence from journald.
#[cfg(windows)]
mod stderr_capture;

/// Lock the service data tree down, BEFORE anything in it is opened — every
/// start, in both the SCM and the console path.
///
/// Install applies it too, but `acl_applied: Some(false)` is a non-fatal install
/// outcome, and under `%ProgramData%` any account may create the tree first and
/// stay its owner. A reset that fails, or entries another account planted and
/// that were moved aside, are worth a record; a link in the tree is an `Err`,
/// and the caller does not start — the databases and logs would be opened
/// through it. The operator's log hears of each: nothing else is open yet.
#[cfg(windows)]
pub(crate) fn lock_down_data_tree() -> Result<(), String> {
    use nrr_platform_api::service_control::ServiceControlError;
    use nrr_platform_api::system_event_log::SystemEventLogPort;
    use nrr_service_runtime::lifecycle_journal::{data_tree_record, DataTreeOutcome};

    let Some(root) = nrr_platform_api::paths::production_data_root() else {
        return Ok(());
    };
    let _ = std::fs::create_dir_all(&root);
    let report = |outcome| {
        nrr_platform_windows::event_log::WindowsEventLog::new().write(&data_tree_record(outcome));
    };
    match nrr_platform_windows::service_control::secure_data_dir(&root) {
        Ok(moved) => {
            if !moved.is_empty() {
                eprintln!("[nrr] data directory: set aside {}", moved.join(", "));
                report(DataTreeOutcome::SetAside(&moved));
            }
            Ok(())
        }
        Err(refused @ ServiceControlError::InvalidState { .. }) => {
            let reason = refused.to_string();
            report(DataTreeOutcome::Refused(&reason));
            Err(reason)
        }
        Err(e) => {
            eprintln!("[nrr] data-directory lockdown could not be applied: {e}");
            report(DataTreeOutcome::NotSecured(&e.to_string()));
            Ok(())
        }
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    if let Err(err) = nrr_platform_windows::dll_search::restrict_dll_search() {
        eprintln!("{err}");
    }
    #[cfg(windows)]
    nrr_diagnostics::local_offset::install_system_time_zone(
        &nrr_platform_windows::local_time::WindowsTimeZone,
    );
    // Publish this binary's semver to the ContractNegotiate handler so
    // the GUI's compatibility banner can render "Service X.Y.Z" in its
    // diagnostic line. Called BEFORE any handler runs so the first
    // handshake already sees the right value.
    nrr_service_runtime::set_service_binary_version(env!("CARGO_PKG_VERSION"));
    // Stamp the start moment here, at the first instruction that runs, so the
    // boot-timing card measures when the SERVICE started — not when the piece
    // of it that reports the measurement was built.
    let _ = nrr_service_runtime::process_started_at_ms();
    nrr_service_runtime::install_throttled_panic_reports();

    let args: Vec<String> = env::args().collect();
    let mode = args
        .get(1)
        .map(|s| s.trim_start_matches('-').to_lowercase())
        .unwrap_or_default();

    match mode.as_str() {
        #[cfg(windows)]
        "install" => match scm::install_service() {
            Ok(()) => {
                // The GUI's own start button is unprivileged, so a fresh
                // installation must carry the grant from the first boot —
                // otherwise the only way to start a stopped service is an
                // elevated console.
                refresh_interactive_grant();
                println!("Installed service '{}'.", nrr_service_runtime::SERVICE_NAME);
                print_registered_binary();
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("install failed: {e}");
                std::process::ExitCode::from(e.exit_code())
            }
        },
        // Re-point the registration at THIS binary and bring it back up. A
        // SINGLE-TOKEN verb on purpose: the broker runs one whitelisted argv
        // token and cannot pass `<path>`, and the path we want is the one this
        // process was started from — which is exactly what an updated copy
        // launching from its own folder needs. Data is kept (`keep_data`), so
        // rules, per-SID state and the audit trail survive the swap.
        #[cfg(windows)]
        "reinstall" => reinstall_from_this_binary(),
        // Elevated start-mode switch. Two SINGLE-TOKEN verbs, because the
        // session broker runs exactly one whitelisted argv token (never a
        // `<mode>` argument). Both refresh the `INTERACTIVE` SERVICE_START
        // grant first, then register SERVICE_AUTO_START / SERVICE_DEMAND_START.
        // See `apply_start_mode`.
        #[cfg(windows)]
        "set-start-auto" => apply_start_mode(nrr_service_runtime::ServiceStartMode::WithWindows),
        #[cfg(windows)]
        "set-start-demand" => apply_start_mode(nrr_service_runtime::ServiceStartMode::OnAppLaunch),
        // Read the current start mode (unelevated; SERVICE_QUERY_CONFIG is
        // open to authenticated users). Prints the slug
        // on stdout for the GUI to parse.
        #[cfg(windows)]
        "query-start-mode" => match service_config::query_start_mode() {
            Ok(mode) => {
                println!("{}", mode.slug());
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("query-start-mode failed: {e}");
                std::process::ExitCode::from(1)
            }
        },
        #[cfg(windows)]
        "uninstall" => {
            // Optional `--purge` flag switches from `keep_data()` (the default:
            // removing the service leaves %ProgramData%\NetRuleRouter\ alone)
            // to `purge_data()`, which is the application-removal path the
            // installer drives. Same spelling as the console's `--purge`.
            let has = |name: &str| {
                args.iter()
                    .skip(2)
                    .any(|a| a.trim_start_matches('-').eq_ignore_ascii_case(name))
            };
            // The audit trail goes only when named, as with the console.
            let (purge, purge_audit) = (has("purge"), has("purge-audit"));
            use nrr_service_runtime::UninstallConfig;
            let config = match (purge, purge_audit) {
                (true, true) => UninstallConfig::purge_data_and_audit(),
                (true, false) => UninstallConfig::purge_data(),
                (false, _) => UninstallConfig::keep_data(),
            };
            match scm::uninstall_service_with_config(&config) {
                Ok(outcome) => {
                    println!(
                        "Uninstalled service '{}'.",
                        nrr_service_runtime::SERVICE_NAME
                    );
                    println!("  data_removed: {}", outcome.data_removed);
                    println!("  rule_files_preserved: {}", outcome.rule_files_preserved);
                    if outcome.machine_state_cleared == Some(false) {
                        eprintln!(
                            "  warning: filters or the DNS redirect could not be swept. \
                             Run `nrr-service cleanup` elevated, or reboot."
                        );
                    }
                    std::process::ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("uninstall failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        #[cfg(windows)]
        "start" => match refresh_interactive_grant_then(|| scm::start_service(15)) {
            Ok(()) => {
                println!(
                    "Service '{}' start requested.",
                    nrr_service_runtime::SERVICE_NAME
                );
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("start failed: {e}");
                std::process::ExitCode::from(1)
            }
        },
        #[cfg(windows)]
        "stop" => match scm::stop_service(15) {
            Ok(()) => {
                println!("Service '{}' stopped.", nrr_service_runtime::SERVICE_NAME);
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("stop failed: {e}");
                std::process::ExitCode::from(1)
            }
        },
        // Restart in a SINGLE elevated process: stop (best-effort — OK if
        // already stopped), then start. The GUI dispatches this one command
        // so the user sees a single UAC prompt instead of two (one for stop
        // and one for start).
        #[cfg(windows)]
        "restart" => match refresh_interactive_grant_then(|| {
            scm::stop_service(15).and_then(|()| scm::start_service(15))
        }) {
            Ok(()) => {
                println!("Service '{}' restarted.", nrr_service_runtime::SERVICE_NAME);
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("restart failed: {e}");
                std::process::ExitCode::from(1)
            }
        },
        "status" => {
            print_status_banner();
            std::process::ExitCode::SUCCESS
        }
        // Install-time files: checked with no side effect, or checked and
        // staged for the next start. The installers run these before the
        // service starts; the exit codes are `provisioning::exit`.
        "provision-check" => provision_exit(nrr_service_runtime::provisioning::cli::run_check(
            args.get(2..).unwrap_or(&[]),
        )),
        #[cfg(windows)]
        "provision-stage" => provision_stage(args.get(2..).unwrap_or(&[])),
        // Disaster-recovery offline reset without the service running; see
        // `runtime_deps::offline_reset` for why each piece it strips can
        // otherwise lock the machine off the network. Requires elevation.
        // Backs the `scripts/reset-network.ps1` wrapper.
        #[cfg(windows)]
        "cleanup" => runtime_deps::run_offline_reset(),
        // The same reset for a service that still runs: a clean stop, the
        // process ended if it hangs, then the sweep.
        #[cfg(windows)]
        nrr_platform_api::service_control::STOP_AND_CLEANUP_VERB => {
            runtime_deps::run_stop_and_cleanup()
        }
        // SCM runs this once the crash restarts are spent.
        #[cfg(windows)]
        "after-crash" => runtime_deps::run_after_crash(),
        // Explicit foreground runtime. ONLY a deliberate `console` verb runs
        // the runtime in the foreground (dev / smoke tests). It must stay
        // an explicit opt-in: a silent fallback here would turn a stale or
        // mis-routed invocation (e.g. an old binary that didn't recognise
        // `restart`) into a rogue second service process running until
        // killed.
        #[cfg(windows)]
        "console" => run_console(),
        #[cfg(not(windows))]
        "console" | "" => run_console(),
        // No argument: the canonical SCM-launched path. Connect to SCM and
        // block until SCM stops us. If there is NO SCM context (launched from
        // a shell or by another process), do NOT silently start the
        // foreground runtime — that is the footgun above. Error out; the
        // installed service is controlled via `start`/`stop`/`restart` (which
        // drive the SCM-managed process), and `console` runs a dev foreground.
        #[cfg(windows)]
        "" => match scm::run_under_scm() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(scm::ScmError::NotLaunchedBySCM) => {
                eprintln!(
                    "No SCM context and no `console` argument; refusing to run the \
                     foreground service runtime (this binary is managed by the Windows \
                     Service Control Manager). Use `start`/`stop`/`restart` to control \
                     the installed service, or pass `console` explicitly for a dev run."
                );
                std::process::ExitCode::from(2)
            }
            Err(e) => {
                eprintln!("SCM dispatch failed: {e}");
                std::process::ExitCode::from(2)
            }
        },
        // Any other (unknown) verb is a hard error — never a foreground run.
        _ => {
            eprintln!(
                "unknown subcommand `{mode}`; expected one of: \
                 install, reinstall, uninstall, start, stop, restart, status, console, \
                 cleanup, after-crash, set-start-auto, set-start-demand, \
                 query-start-mode, provision-check, provision-stage"
            );
            std::process::ExitCode::from(2)
        }
    }
}

fn provision_exit((code, message): (u8, String)) -> std::process::ExitCode {
    if code == nrr_service_runtime::provisioning::exit::OK {
        println!("{message}");
    } else {
        eprintln!("{message}");
    }
    std::process::ExitCode::from(code)
}

/// The data tree is locked down first: under `%ProgramData%` any account may
/// create it before the service ever ran, and the staged files must not be
/// writable by anyone but administrators.
#[cfg(windows)]
fn provision_stage(args: &[String]) -> std::process::ExitCode {
    use nrr_service_runtime::provisioning::{cli, exit};
    if let Err(e) = lock_down_data_tree() {
        eprintln!("the service data folder could not be secured: {e}");
        return std::process::ExitCode::from(exit::STAGE_FAILED);
    }
    let Some(dir) = nrr_platform_api::paths::production_provision_dir() else {
        eprintln!("PROGRAMDATA is not set; nowhere to stage the files");
        return std::process::ExitCode::from(exit::STAGE_FAILED);
    };
    provision_exit(cli::run_stage(args, &dir))
}

/// Best-effort service access grants; a refusal is reported, never fatal.
#[cfg(windows)]
fn refresh_interactive_grant() {
    if let Err(e) = service_config::grant_service_access() {
        eprintln!("warning: could not refresh the service access grants: {e}");
    }
}

/// Runs `action` after refreshing the grant. An elevated hand on the service
/// is the moment to heal a DACL an earlier version cut down to `SERVICE_START`
/// alone, which left the unprivileged GUI unable to read the service status.
/// An unelevated caller lacks `WRITE_DAC`: the refusal is one warning line and
/// `action` still runs on whatever rights the caller holds.
#[cfg(windows)]
fn refresh_interactive_grant_then<T>(
    action: impl FnOnce() -> Result<T, scm::ScmError>,
) -> Result<T, scm::ScmError> {
    refresh_interactive_grant();
    action()
}

/// Re-register the service against the binary this process runs from, then
/// start it.
///
/// The case it exists for: the user unpacks a newer build somewhere else and
/// runs it, while the registration still points at the previous folder. Nothing
/// else can fix that — an install on an existing name fails, and the old binary
/// keeps starting with Windows.
///
/// Uninstall keeps the data (`keep_data`), and the start mode is restored to
/// whatever was registered before, so the swap is invisible apart from the
/// restart. A failure after the uninstall leaves the service unregistered, so
/// the error text says so plainly rather than pretending nothing happened.
#[cfg(windows)]
fn reinstall_from_this_binary() -> std::process::ExitCode {
    use nrr_platform_api::service_control::ServiceControlPort;
    use nrr_service_runtime::{InstallConfig, UninstallConfig};

    let binary_path = match env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("reinstall failed: cannot resolve this binary's path: {e}");
            return std::process::ExitCode::from(1);
        }
    };

    let control = nrr_platform_windows::service_control::WindowsServiceControl::new();
    let previous = control.query().ok().flatten();
    // Deliberately NOT short-circuited when the registered path already matches:
    // a binary replaced in place keeps the same path while the process keeps
    // running the previous code, and that is one of the two cases this verb is
    // asked for. Re-registering an identical path is harmless; refusing it would
    // leave the caller with no way to say "run what is on disk now".
    if previous.is_some() {
        if let Err(e) = scm::uninstall_service_with_config(&UninstallConfig::keep_data()) {
            eprintln!("reinstall failed while removing the old registration: {e}");
            return std::process::ExitCode::from(1);
        }
    }

    let mut config = InstallConfig::production_defaults(binary_path.clone());
    if let Some(mode) = previous.as_ref().and_then(|report| report.start_mode) {
        config.start_mode = mode;
    }
    if let Err(e) = scm::install_service_with_config(&config) {
        eprintln!(
            "reinstall failed while registering '{}': {e}\n\
             The service is now NOT registered — run `install` from the folder you want to run.",
            binary_path.display()
        );
        return std::process::ExitCode::from(e.exit_code());
    }
    // A fresh registration carries SCM's default DACL; the GUI's own start
    // button needs the same grant `install` makes.
    refresh_interactive_grant();

    // What the service manager now starts: a protected copy when this binary
    // sits where ordinary accounts can change it.
    let registered = registered_binary().unwrap_or(binary_path);
    if let Err(e) = scm::start_service(30) {
        eprintln!(
            "service '{}' was re-registered at '{}' but did not start: {e}",
            nrr_service_runtime::SERVICE_NAME,
            registered.display()
        );
        return std::process::ExitCode::from(1);
    }
    println!(
        "Service '{}' now runs '{}'.",
        nrr_service_runtime::SERVICE_NAME,
        registered.display()
    );
    std::process::ExitCode::SUCCESS
}

/// The binary the service manager has registered, when it says.
#[cfg(windows)]
fn registered_binary() -> Option<std::path::PathBuf> {
    use nrr_platform_api::service_control::ServiceControlPort;
    nrr_platform_windows::service_control::WindowsServiceControl::new()
        .query()
        .ok()
        .flatten()
        .and_then(|report| report.binary_path)
}

/// Names the registered binary when it is not this one: the install placed a
/// protected copy, and that copy is what runs from now on.
#[cfg(windows)]
fn print_registered_binary() {
    let (Some(registered), Ok(this)) = (registered_binary(), env::current_exe()) else {
        return;
    };
    if registered != this {
        println!("Registered binary: {}", registered.display());
    }
}

/// Apply a service start mode (shared by the `set-start-auto` /
/// `set-start-demand` verbs). The targeted `SERVICE_START` grant to
/// `INTERACTIVE` is added BEFORE the start-type flip in both modes, so the
/// service is never left unstartable by the unprivileged launcher.
#[cfg(windows)]
fn apply_start_mode(target: nrr_service_runtime::ServiceStartMode) -> std::process::ExitCode {
    let result = service_config::grant_service_access()
        .and_then(|()| service_config::reconfigure_start_mode(target));
    match result {
        Ok(()) => {
            println!(
                "Service '{}' start mode set to '{}'.",
                nrr_service_runtime::SERVICE_NAME,
                target.slug()
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("set-start-mode failed: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

/// Whether a stored verbose-logging window is still open. Called before
/// `install_ndjson_tracing_*` so the first event already meets the right
/// filter; a window that ended while the service was down reads as normal.
pub(crate) fn read_verbose_logging_flag(state_db_path: &std::path::Path) -> bool {
    nrr_service_runtime::verbose_logging::verbose_at_boot(state_db_path)
}

fn print_status_banner() {
    println!("{}", nrr_shared::runtime_boot_banner("service"));
    println!("{}", nrr_shared::runtime_boot_role_message("service"));
    let s = service_runtime_orchestration_snapshot();
    println!(
        "Service orchestration: lifecycle={} bootstrap={} policy={} ipc={} health={} \
         recovery={} privileged={} install_update={}",
        s.scm_lifecycle,
        s.bootstrap,
        s.policy_load,
        s.ipc_server,
        s.health_readiness,
        s.recovery,
        s.privileged_operations,
        s.install_update_hooks
    );
}

/// Foreground runtime for local dev. Installs a Ctrl+C handler that
/// flips the cooperative `StopToken`, then runs the supervised runtime
/// body the SCM mode also uses. Returns `ExitCode::SUCCESS` on graceful
/// shutdown.
fn run_console() -> std::process::ExitCode {
    use nrr_service_runtime::{
        install_ndjson_tracing_with_console_and_verbose, run_bootstrap, BootstrapConfig,
        ServiceController, ServiceRuntimeState, StopToken,
    };
    // Only the Windows branch below runs the supervised runtime.
    #[cfg(windows)]
    use nrr_service_runtime::run_supervised_runtime;
    use nrr_storage::StorageProfile;
    use std::sync::Arc;

    print_status_banner();
    println!("Console mode — press Ctrl+C to stop.");
    eprintln!("[dbg] step=1 after-banner");

    #[derive(Default)]
    struct ConsoleController(std::sync::atomic::AtomicBool);
    impl ServiceController for ConsoleController {
        fn startup_failed(&self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn report(&self, state: ServiceRuntimeState) {
            eprintln!("[service] state -> {state:?}");
        }
    }

    let stop = StopToken::new();
    eprintln!("[dbg] step=2 stop-token-created");

    // Real Win32 console-control handler installed via
    // `SetConsoleCtrlHandler`. The handler is a process-global
    // `extern "system" fn` that resolves the stop token through a
    // `OnceLock`; see `console_ctrl.rs`.
    #[cfg(windows)]
    {
        eprintln!("[dbg] step=3 before-console-ctrl-install");
        match console_ctrl::install(stop.clone()) {
            console_ctrl::InstallOutcome::Installed => {}
            console_ctrl::InstallOutcome::AlreadyInstalled => {
                eprintln!("warning: console-ctrl handler already installed; reusing prior wiring");
            }
            console_ctrl::InstallOutcome::RegistrationFailed => {
                eprintln!(
                    "warning: SetConsoleCtrlHandler registration failed; \
                     runtime will run until killed (use SCM stop or kill the process)"
                );
            }
        }
        eprintln!("[dbg] step=3b after-console-ctrl-install");
    }

    // Bootstrap first, then install the global NDJSON tracing subscriber
    // so operational `tracing::*` events are persisted from
    // here onward. Console mode uses the production storage profile so
    // dev smoke runs exercise the same topology and ACL paths real
    // installations use.
    eprintln!("[dbg] step=4 before-bootstrap-config");
    let cfg = BootstrapConfig::new(StorageProfile::ProductionService);
    #[cfg(windows)]
    if let Err(refused) = lock_down_data_tree() {
        eprintln!("[nrr] not starting: {refused}");
        return std::process::ExitCode::from(1);
    }
    eprintln!("[dbg] step=5 before-run-bootstrap");
    let artifacts = run_bootstrap(&cfg);
    eprintln!(
        "[dbg] step=6 after-run-bootstrap log_writer_some={}",
        artifacts.log_writer.is_some()
    );
    // Carries the live tracing-reload handle out of this block so it can
    // be threaded into `build_supervised_runtime_deps` below, letting a
    // mid-session verbose-logging Save apply without a service restart.
    // `None` when there's no log writer (degraded boot).
    let mut verbosity_handle: Option<nrr_service_runtime::TracingVerbosityHandle> = None;
    if let Some(writer) = artifacts.log_writer.as_ref() {
        // Probe the persisted verbose-logging flag BEFORE installing the
        // global tracing subscriber so the
        // EnvFilter directive is set correctly on the very first
        // event. Failure (DB missing, row missing, etc.) degrades to
        // false → canonical info-only.
        let verbose = read_verbose_logging_flag(&artifacts.topology.state_db_path);
        eprintln!("[dbg] step=7 before-install-ndjson-tracing verbose={verbose}");
        let (_outcome, handle) =
            install_ndjson_tracing_with_console_and_verbose(Arc::clone(writer), verbose);
        verbosity_handle = Some(handle);
        eprintln!("[dbg] step=8 after-install-ndjson-tracing");
        tracing::info!(
            target: "nrr::stability",
            msg_key = "svc-boot-ndjson-verbosity",
            verbose,
            "operational NDJSON verbosity",
        );
    } else {
        eprintln!(
            "warning: operational log writer unavailable; \
             tracing events will not be persisted to NDJSON this session"
        );
    }

    // Crash recovery hook. Runs BEFORE supervised runtime so a leftover
    // apply marker is acted on; outcomes that require manual action propagate
    // to `artifacts.report.blocking` so the supervisor stays in
    // `RecoveryRequired` instead of starting tasks.
    let recovery_outcome = nrr_service_runtime::run_crash_recovery_on_startup(
        &artifacts.topology.data_dir,
        artifacts.audit_writer.clone(),
        Arc::new(nrr_service_runtime::ProductionIdGenerator::new()),
    );
    eprintln!("[dbg] step=11 after-crash-recovery");
    eprintln!("[service] crash-recovery outcome: {recovery_outcome:?}");
    // Same key as SCM mode: one "service started OK" anchor for both entries.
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

    // Supervised runtime: builds a HealthAggregator, ServiceSupervisor,
    // and spawns the canonical task set (adapter
    // monitor, health aggregator tick, IPC accept loop + watcher,
    // operation-results GC, diagnostics cleanup) before waiting on the
    // stop token.
    #[cfg(windows)]
    {
        let deps = match runtime_deps::build_supervised_runtime_deps(&artifacts, verbosity_handle) {
            Ok(deps) => deps,
            Err(reason) => {
                eprintln!("[nrr] startup refused: {reason}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let controller = ConsoleController::default();
        run_supervised_runtime(&controller, &stop, artifacts, deps);
        if controller.0.load(std::sync::atomic::Ordering::SeqCst) {
            std::process::ExitCode::FAILURE
        } else {
            std::process::ExitCode::SUCCESS
        }
    }
    // Console mode drives the same supervised runtime the SCM path does, and
    // its dependency bundle is built from Win32 handles. Off Windows there is
    // nothing to construct — say so and return, rather than reaching an
    // `unreachable!` that makes every statement after it dead code.
    #[cfg(not(windows))]
    {
        let _ = (
            verbosity_handle,
            artifacts,
            stop,
            ConsoleController::default(),
        );
        eprintln!("nrr-service: console mode needs Windows; on this host use nrr-serviced");
        std::process::ExitCode::FAILURE
    }
}
