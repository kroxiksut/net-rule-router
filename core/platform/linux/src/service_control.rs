//! The systemd implementation of
//! [`nrr_platform_api::service_control::ServiceControlPort`] — the Linux
//! counterpart of `nrr_platform_windows::service_control::WindowsServiceControl`.
//!
//! The decision of what to write and what to run is the pure plan in
//! [`crate::systemd`]; this module is what performs it and what translates
//! systemd's answers back into the port's neutral vocabulary. Both halves of
//! that translation are pure functions ([`parse_show_output`],
//! [`classify_command_failure`]), so the interesting cases — a unit that does
//! not exist, a caller without root, a unit installed but not enabled — are
//! unit-tested against captured `systemctl` output rather than against a live
//! systemd.
//!
//! Side effects go through the [`SystemdOps`] seam, so install, uninstall,
//! start, stop and query are all exercised end to end with a recording double.
//! [`FsOps`] — a filesystem write, an unlink, a symlink and a spawn — is the
//! only part that needs a real host.

#![cfg(target_os = "linux")]

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nrr_platform_api::service_control::{
    ServiceControlError, ServiceControlPort, ServiceInstallReport, ServiceInstallSpec,
    ServiceRunState, ServiceStartMode, ServiceStatusReport, ServiceUninstallReport,
    ServiceUninstallSpec,
};

use crate::systemd::{
    installed_daemon_path, log_dir, package_unit_paths, plan_install, plan_uninstall, state_dir,
    SystemdInstallPlan, SystemdServiceConfig, SystemdUninstallPlan, UnitActivation,
    PACKAGE_UNIT_DIRS, SYSTEMD_UNIT_NAME,
};

/// The privileged watchdog contract: the daemon must ping `WATCHDOG=1` at least
/// this often, or systemd restarts it. The daemon derives its ping interval
/// from `$WATCHDOG_USEC`, which systemd sets from this value.
const WATCHDOG_SEC: u32 = 30;

/// How often the state after `start` / `stop` is re-checked while waiting.
const POLL_INTERVAL: Duration = Duration::from_millis(200);
/// How long a killed main process takes to be reaped.
const KILL_SETTLE: Duration = Duration::from_secs(10);
/// How long the unit's stop hook (`ExecStopPost`, the DNS restore) is waited
/// out after a kill. It gets the unit's own stop budget; a hook still running
/// past it does not make a dead daemon "running".
const STOP_POST_SETTLE: Duration = Duration::from_secs(crate::systemd::STOP_TIMEOUT_SEC as u64);
/// How long a `systemctl` verb may wait for the session's polkit agent: a
/// person typing a password, not a busy bus.
const PROMPT_BUDGET: Duration = Duration::from_secs(120);

/// Whether a `systemctl` verb may have polkit ask the session for a password.
///
/// A caller with a person at a desktop (the terminal UI) wants the session's
/// agent to pop up, as plain `systemctl start` does. One without — the daemon
/// itself, a script, the console that elevates the whole verb once through
/// `pkexec` — needs the refusal back at once as "access denied": `systemctl`
/// would otherwise ask once per command, and the command budget would cut
/// the second question off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordPrompt {
    /// `--no-ask-password` on every verb.
    Never,
    /// Verbs that need authorization may wait for the session's agent.
    SessionAgent,
}

/// The waits a kill allows: first for the main process to be reaped, then for
/// the stop hook. Fields, not constants, so a test does not sit through them.
#[derive(Clone, Copy, Debug)]
struct KillSettle {
    main_process: Duration,
    stop_post: Duration,
}

impl KillSettle {
    const PRODUCTION: Self = Self {
        main_process: KILL_SETTLE,
        stop_post: STOP_POST_SETTLE,
    };
}

// ── The side-effect seam ─────────────────────────────────────────────────────

/// What a command did. A non-zero exit is data, not an error: `is-active`
/// answers "no" with exit code 3, and reading that as a failure would turn
/// every stopped service into a broken one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutcome {
    /// Process exit code, or `-1` when the process was killed by a signal.
    pub exit_code: i32,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error — the text failures are classified from.
    pub stderr: String,
}

impl CommandOutcome {
    fn succeeded(&self) -> bool {
        self.exit_code == 0
    }
}

/// The host operations install / uninstall / start / stop / query need.
///
/// Everything here is a side effect; nothing here decides anything. That split
/// is what lets the port's whole behaviour be tested without systemd.
pub trait SystemdOps {
    /// Write `contents` to `path` (creating parent directories) with `mode`.
    fn write_file(&self, path: &Path, contents: &str, mode: u32) -> io::Result<()>;
    /// Remove `path`. Absence is success, so uninstall is idempotent.
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    /// Remove a directory tree. Absence is success.
    fn remove_dir_all(&self, path: &Path) -> io::Result<()>;
    /// What `path` holds, each entry with whether it is a directory. Absence
    /// is an empty list.
    fn list_dir(&self, path: &Path) -> io::Result<Vec<(PathBuf, bool)>>;
    /// Point `link` at `target`, replacing a link already there so a repeat
    /// install is not an error.
    fn symlink(&self, target: &Path, link: &Path) -> io::Result<()>;
    /// Run `argv` (no shell) and capture what it said.
    fn run(&self, argv: &[String]) -> io::Result<CommandOutcome>;
    /// Whether anything, a dangling link included, is at `path`.
    fn exists(&self, path: &Path) -> bool;
    /// Remove the packet policy, routes and routing rules a daemon left;
    /// whether the machine is clean. Behind the port so a test never sweeps
    /// the kernel it runs on.
    fn sweep_machine_state(&self) -> bool;
}

/// The real implementation: filesystem writes and `systemctl` spawns.
pub struct FsOps {
    prompt: PasswordPrompt,
}

impl FsOps {
    pub fn new(prompt: PasswordPrompt) -> Self {
        Self { prompt }
    }
}

impl SystemdOps for FsOps {
    fn write_file(&self, path: &Path, contents: &str, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, contents)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            // Also covers the alias symlink: this unlinks the link itself,
            // never what it points at.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<(PathBuf, bool)>> {
        let entries = match std::fs::read_dir(path) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            // Not following links: a link to a directory is removed as a file.
            out.push((entry.path(), entry.file_type()?.is_dir()));
        }
        Ok(out)
    }

    fn symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
        // `symlink(2)` refuses an existing path and a re-install must not fail,
        // so the old link is unlinked first.
        match std::fs::remove_file(link) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if let Some(parent) = link.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(target, link)
    }

    fn exists(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    fn sweep_machine_state(&self) -> bool {
        // Both run whatever the first one says.
        let filters_swept = sweep_nft_policy();
        let routing_swept = sweep_routing();
        filters_swept && routing_swept
    }

    fn run(&self, argv: &[String]) -> io::Result<CommandOutcome> {
        let Some((exe, rest)) = argv.split_first() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
        };
        // Budgeted, and in the C locale: `systemctl` can block on a busy
        // system bus, and the failure classification below matches ENGLISH
        // text in stderr — on a localised system a translated refusal read as
        // an unclassified mechanism error instead of "access denied".
        let (borrowed, budget) = if exe == "systemctl" {
            systemctl_invocation(rest, self.prompt)
        } else {
            (
                rest.iter().map(String::as_str).collect(),
                crate::command::DEFAULT_COMMAND_TIMEOUT,
            )
        };
        let out = crate::command::output_with_timeout(exe, &borrowed, budget)?;
        Ok(CommandOutcome {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

const NO_ASK_PASSWORD: &str = "--no-ask-password";

/// The arguments and budget one `systemctl` call gets. Stdin is closed by the
/// runner, so `systemctl` never starts a text agent of its own: a prompt, when
/// allowed, is the session agent's, and without one the refusal comes back as
/// "interactive authentication required".
fn systemctl_invocation(args: &[String], prompt: PasswordPrompt) -> (Vec<&str>, Duration) {
    let verb = args.first().map_or("", String::as_str);
    let asks = prompt == PasswordPrompt::SessionAgent && verb_may_ask(verb);
    let mut argv: Vec<&str> = Vec::with_capacity(args.len() + 1);
    if !asks {
        argv.push(NO_ASK_PASSWORD);
    }
    argv.extend(args.iter().map(String::as_str));
    let budget = if asks {
        PROMPT_BUDGET
    } else {
        crate::command::DEFAULT_COMMAND_TIMEOUT
    };
    (argv, budget)
}

/// Reads never go through polkit; everything else may.
fn verb_may_ask(verb: &str) -> bool {
    !matches!(verb, "show" | "is-active" | "is-enabled" | "status")
}

/// `MainPID` from `systemctl show --property=MainPID`. `None` when the answer
/// does not carry it, which never reads as "gone".
fn parse_main_pid(output: &str) -> Option<u32> {
    output
        .lines()
        .find_map(|line| line.strip_prefix("MainPID="))
        .and_then(|value| value.trim().parse().ok())
}

// ── Translating systemd's answers ────────────────────────────────────────────

/// The subset of `systemctl show` properties this port reads.
const SHOW_PROPERTIES: &str = "LoadState,ActiveState,UnitFileState,ExecStart";

/// What `systemctl show` said, in the port's vocabulary. `None` means the unit
/// is not known to systemd.
pub type ShowFacts = Option<ServiceStatusReport>;

/// Parse `systemctl show --property=…` output.
///
/// The format is one `Key=value` per line, and systemd answers for an unknown
/// unit too — with `LoadState=not-found`. That distinction is the whole reason
/// this is parsed rather than inferred from an exit code.
pub fn parse_show_output(output: &str) -> ShowFacts {
    let mut load_state = "";
    let mut active_state = "";
    let mut unit_file_state = "";
    let mut exec_start = "";
    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "LoadState" => load_state = value.trim(),
            "ActiveState" => active_state = value.trim(),
            "UnitFileState" => unit_file_state = value.trim(),
            // `ExecStart` may repeat; the first line is the one that runs.
            "ExecStart" if exec_start.is_empty() => exec_start = value.trim(),
            _ => {}
        }
    }

    if load_state.is_empty() || load_state == "not-found" {
        return None;
    }

    Some(ServiceStatusReport {
        run_state: run_state_from_active_state(active_state),
        start_mode: start_mode_from_unit_file_state(unit_file_state),
        binary_path: exec_start_binary(exec_start),
        // TODO: read the process start time. systemd carries it as
        // `ExecMainStartTimestamp`, but its default rendering is a localised
        // human string whose parsing differs across systemd versions; the
        // `--timestamp=unix` form that would make this trivial is not old
        // enough to rely on yet.
        running_since: None,
    })
}

/// Map systemd's `ActiveState` onto the neutral run state.
fn run_state_from_active_state(active_state: &str) -> ServiceRunState {
    match active_state {
        "active" => ServiceRunState::Running,
        "activating" => ServiceRunState::StartPending,
        "deactivating" => ServiceRunState::StopPending,
        // `failed` is a stopped service that stopped badly. The port models run
        // state, not why it is not running; the reason belongs to diagnostics.
        "inactive" | "failed" => ServiceRunState::Stopped,
        _ => ServiceRunState::Other,
    }
}

/// Map systemd's `UnitFileState` onto the neutral start mode.
///
/// Only persistent `enabled` establishes boot activation. Other states do not
/// establish that the application starts the service or that it starts at boot.
fn start_mode_from_unit_file_state(unit_file_state: &str) -> Option<ServiceStartMode> {
    match unit_file_state {
        "enabled" => Some(ServiceStartMode::WithWindows),
        _ => None,
    }
}

/// Extract the binary from an `ExecStart` property value.
///
/// systemd renders it as a structured record —
/// `{ path=/usr/libexec/netrulerouter/nrr-serviced ; argv[]=… ; ignore_errors=no … }` —
/// so the executable is the `path=` field, not the whole string.
fn exec_start_binary(exec_start: &str) -> Option<PathBuf> {
    let after = exec_start.split("path=").nth(1)?;
    let path = after.split(';').next()?.trim();
    if path.is_empty() {
        return None;
    }
    Some(PathBuf::from(path))
}

/// Turn a failed command into the port's error taxonomy.
///
/// systemd reports privilege failures as text (polkit's "Interactive
/// authentication required" when there is no agent, a plain permission error
/// when writing to `/etc`), so the classification is a text match — kept in one
/// pure function with its samples in the tests below rather than scattered
/// across call sites.
///
/// Matching ENGLISH text only works because every shell-out in this crate goes
/// through [`crate::command::output_with_timeout`], which forces `LC_ALL=C`. On
/// a localised system without that, a translated refusal matched nothing and an
/// access denial degraded into an unclassified mechanism error.
pub fn classify_command_failure(outcome: &CommandOutcome, argv: &[String]) -> ServiceControlError {
    let text = format!("{} {}", outcome.stdout, outcome.stderr).to_ascii_lowercase();
    if text.contains("interactive authentication required")
        || text.contains("access denied")
        || text.contains("permission denied")
        || text.contains("must be root")
    {
        return ServiceControlError::AccessDenied;
    }
    // Checked before "not installed": with no systemd the bus error reads
    // "No such file or directory", and every verb would say "install it first".
    if text.contains("failed to connect to bus")
        || text.contains("has not been booted with systemd")
        || text.contains("systemd is not running")
    {
        return ServiceControlError::ManagerUnavailable {
            detail: first_line(&outcome.stderr)
                .unwrap_or("systemd is not running on this host")
                .to_owned(),
        };
    }
    if text.contains("not found") || text.contains("no such file or directory") {
        return ServiceControlError::NotInstalled;
    }
    ServiceControlError::Mechanism {
        detail: format!(
            "`{}` exited with {}: {}",
            argv.join(" "),
            outcome.exit_code,
            first_line(&outcome.stderr).unwrap_or("no output")
        ),
    }
}

fn first_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| !l.is_empty())
}

/// A `systemctl` that cannot even be started means there is no systemd here.
fn classify_spawn_failure(err: &io::Error, argv: &[String]) -> ServiceControlError {
    if err.kind() == io::ErrorKind::NotFound {
        return ServiceControlError::ManagerUnavailable {
            detail: format!(
                "`{}` is not installed",
                argv.first().map_or("", String::as_str)
            ),
        };
    }
    classify_io_failure(err, &format!("running `{}`", argv.join(" ")))
}

/// Turn a filesystem failure into the port's error taxonomy. Writing under
/// `/etc` without root is the overwhelmingly common case and has its own code
/// so the console can say "open a root shell" instead of printing errno.
fn classify_io_failure(err: &io::Error, what: &str) -> ServiceControlError {
    match err.kind() {
        io::ErrorKind::PermissionDenied => ServiceControlError::AccessDenied,
        _ => ServiceControlError::Mechanism {
            detail: format!("{what}: {err}"),
        },
    }
}

// ── The port ─────────────────────────────────────────────────────────────────

/// systemd-backed [`ServiceControlPort`].
pub struct LinuxServiceControl {
    ops: Box<dyn SystemdOps>,
    settle: KillSettle,
}

impl LinuxServiceControl {
    /// The production instance: real filesystem, real `systemctl`, asking for
    /// a password as `prompt` allows.
    pub fn new(prompt: PasswordPrompt) -> Self {
        Self::with_ops(Box::new(FsOps::new(prompt)))
    }

    /// Build against a substitute for the host — used by this module's tests.
    pub fn with_ops(ops: Box<dyn SystemdOps>) -> Self {
        Self {
            ops,
            settle: KillSettle::PRODUCTION,
        }
    }

    #[cfg(test)]
    fn with_settle(mut self, settle: KillSettle) -> Self {
        self.settle = settle;
        self
    }

    /// Run one command, mapping both "could not spawn" and "exited non-zero"
    /// onto the port's errors.
    fn run_checked(&self, argv: &[String]) -> Result<CommandOutcome, ServiceControlError> {
        let outcome = self
            .ops
            .run(argv)
            .map_err(|e| classify_spawn_failure(&e, argv))?;
        if outcome.succeeded() {
            Ok(outcome)
        } else {
            Err(classify_command_failure(&outcome, argv))
        }
    }

    fn execute_install_plan(&self, plan: &SystemdInstallPlan) -> Result<(), ServiceControlError> {
        // The whole install footprint goes on disk before systemd is told about
        // it: unit, drop-in, alias, then daemon-reload / enable.
        self.ops
            .write_file(&plan.unit_path, &plan.unit_contents, 0o644)
            .map_err(|e| classify_io_failure(&e, "writing the unit file"))?;
        for file in &plan.additional_files {
            self.ops
                .write_file(&file.path, &file.contents, file.mode)
                .map_err(|e| classify_io_failure(&e, "writing an install file"))?;
        }
        for link in &plan.symlinks {
            self.ops
                .symlink(&link.target, &link.link_path)
                .map_err(|e| classify_io_failure(&e, "creating the alias symlink"))?;
        }
        for cmd in &plan.post_write_commands {
            if *cmd == crate::systemd::reset_start_limit() {
                self.clear_start_limit()?;
            } else {
                self.run_checked(cmd)?;
            }
        }
        Ok(())
    }

    /// Clear the start-limit counter before an operator's start. The counter
    /// lives in the loaded unit; one systemd has not loaded — a fresh install,
    /// or a unit collected since it last ran — has none, and `reset-failed`
    /// refuses it as "not loaded". That refusal is the success it means.
    fn clear_start_limit(&self) -> Result<(), ServiceControlError> {
        let argv = crate::systemd::reset_start_limit();
        let outcome = self
            .ops
            .run(&argv)
            .map_err(|e| classify_spawn_failure(&e, &argv))?;
        if outcome.succeeded() || outcome.stderr.contains("not loaded") {
            Ok(())
        } else {
            Err(classify_command_failure(&outcome, &argv))
        }
    }

    fn execute_uninstall_plan(
        &self,
        plan: &SystemdUninstallPlan,
    ) -> Result<(), ServiceControlError> {
        for cmd in &plan.pre_remove_commands {
            self.run_checked(cmd)?;
        }
        self.ops
            .remove_file(&plan.unit_path)
            .map_err(|e| classify_io_failure(&e, "removing the unit file"))?;
        for path in &plan.additional_files_to_remove {
            self.ops
                .remove_file(path)
                .map_err(|e| classify_io_failure(&e, "removing an install file"))?;
        }
        for cmd in &plan.post_remove_commands {
            self.run_checked(cmd)?;
        }
        Ok(())
    }

    /// A unit a distribution package installed is the package manager's to
    /// add and remove; writing ours beside it would shadow it from `/etc`.
    fn refuse_if_package_managed(&self) -> Result<(), ServiceControlError> {
        match package_unit_paths().find(|unit| self.ops.exists(unit)) {
            None => Ok(()),
            Some(unit) => Err(ServiceControlError::Mechanism {
                detail: format!(
                    "{product} is installed from a system package ({unit}). Install, \
                     upgrade and remove it with the package manager; start and stop it \
                     with `systemctl`.",
                    product = nrr_shared::product_identity::PRODUCT_NAME,
                    unit = unit.display()
                ),
            }),
        }
    }

    /// Is the unit active right now, and has it settled? `is-active` exits 0
    /// only for `active` and prints the state word either way.
    fn unit_state(&self) -> Result<UnitState, ServiceControlError> {
        let argv = systemctl(&["is-active", SYSTEMD_UNIT_NAME]);
        let outcome = self
            .ops
            .run(&argv)
            .map_err(|e| classify_io_failure(&e, "querying the unit state"))?;
        if outcome.succeeded() {
            return Ok(UnitState::Active);
        }
        // `deactivating` is not `active`, but the daemon is still taking its
        // packet policy down: reporting "stopped" then is premature.
        Ok(match outcome.stdout.trim() {
            "activating" | "deactivating" | "reloading" | "refreshing" => UnitState::Changing,
            _ => UnitState::Stopped,
        })
    }

    /// Poll until the unit reaches `want_active`, or the budget runs out.
    fn await_state(
        &self,
        want_active: bool,
        timeout: Duration,
        operation: &'static str,
    ) -> Result<(), ServiceControlError> {
        let deadline = Instant::now() + timeout;
        loop {
            let reached = match self.unit_state()? {
                UnitState::Active => want_active,
                UnitState::Stopped => !want_active,
                UnitState::Changing => false,
            };
            if reached {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ServiceControlError::Timeout {
                    operation,
                    seconds: timeout.as_secs(),
                });
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    /// Whether the unit's main process has been reaped. A unit in `stop-post`
    /// is still `deactivating`, but its daemon is already gone.
    fn main_process_gone(&self) -> Result<bool, ServiceControlError> {
        let argv = systemctl(&["show", SYSTEMD_UNIT_NAME, "--property=MainPID"]);
        let outcome = self
            .ops
            .run(&argv)
            .map_err(|e| classify_spawn_failure(&e, &argv))?;
        if !outcome.succeeded() {
            return Err(classify_command_failure(&outcome, &argv));
        }
        Ok(parse_main_pid(&outcome.stdout) == Some(0))
    }

    /// Poll until the unit is inactive or its main process is gone.
    fn await_main_process_gone(&self, timeout: Duration) -> Result<(), ServiceControlError> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.unit_state()? == UnitState::Stopped || self.main_process_gone()? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ServiceControlError::Timeout {
                    operation: "kill",
                    seconds: timeout.as_secs(),
                });
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

impl Default for LinuxServiceControl {
    fn default() -> Self {
        Self::new(PasswordPrompt::Never)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnitState {
    Active,
    Changing,
    Stopped,
}

/// Build a `systemctl` argv. One place, so no call site can misspell it.
fn systemctl(args: &[&str]) -> Vec<String> {
    std::iter::once("systemctl".to_string())
        .chain(args.iter().map(|a| a.to_string()))
        .collect()
}

/// Translate an install spec into the unit configuration systemd renders from.
fn unit_config(spec: &ServiceInstallSpec) -> SystemdServiceConfig {
    let mut cfg = SystemdServiceConfig::for_binary(spec.binary_path.clone());
    cfg.watchdog_sec = Some(WATCHDOG_SEC);
    // systemd expresses the restart delay in whole seconds; a sub-second policy
    // rounds up rather than down to zero, which would be a restart storm.
    cfg.restart_sec = spec.recovery.first_restart_delay_ms.div_ceil(1_000).max(1);
    // The policy's failure budget does not carry over: systemd counts every
    // start, so the unit keeps the bound `for_binary` sets.
    cfg
}

/// The unit runs its binary as root, so the binary and every directory above it
/// must be out of reach of other accounts: whoever can replace the file runs as
/// root at the next start. A development build registers its build output, as
/// on Windows, and says so.
fn binary_location_refusal(
    binary: &std::path::Path,
    untrusted_writer: impl FnOnce(&std::path::Path) -> Result<Option<String>, String>,
    development_build: bool,
) -> Result<(), ServiceControlError> {
    let problem = match untrusted_writer(binary) {
        Ok(None) => return Ok(()),
        Ok(Some(why)) => why,
        Err(e) => format!("cannot tell who can change {}: {e}", binary.display()),
    };
    if development_build {
        tracing::warn!(
            target: "nrr::service-control",
            problem = %problem,
            "registering a service binary other accounts can change: development build only",
        );
        return Ok(());
    }
    Err(ServiceControlError::Mechanism {
        detail: format!(
            "the service would run as root from {}, but {problem}. Copy the binary to {}/ and install it from there; scripts/install-service.sh does this.",
            binary.display(),
            crate::systemd::installed_daemon_path()
                .parent()
                .unwrap_or(std::path::Path::new("/usr/libexec"))
                .display(),
        ),
    })
}

/// The neutral start mode, in systemd's terms.
fn activation_for(start_mode: ServiceStartMode) -> UnitActivation {
    match start_mode {
        ServiceStartMode::WithWindows => UnitActivation::EnableNow,
        ServiceStartMode::OnAppLaunch => UnitActivation::LeaveDisabled,
    }
}

impl ServiceControlPort for LinuxServiceControl {
    fn install(
        &self,
        spec: &ServiceInstallSpec,
    ) -> Result<ServiceInstallReport, ServiceControlError> {
        if spec.account_name.is_some() {
            // The unit deliberately runs as root: the enforcement backend needs
            // raw nftables and rtnetlink. Silently ignoring a requested account
            // would install a service with privileges the caller did not ask
            // for, so this refuses instead.
            return Err(ServiceControlError::Unsupported {
                operation: "installing the service under a specific account",
            });
        }
        self.refuse_if_package_managed()?;
        // Refused before anything is written: a root daemon run from a tree
        // its user can write runs whatever that user puts there.
        if let Err(refusal) = crate::systemd::unit_can_execute(&spec.binary_path) {
            let why = match refusal {
                crate::systemd::UnitExecRefusal::UserOwnedTree => {
                    "it lies in a user's home, which that user can replace"
                }
                crate::systemd::UnitExecRefusal::Unrepresentable => {
                    "a unit file cannot name that path (non-UTF-8, a control character or `$`)"
                }
            };
            return Err(ServiceControlError::Mechanism {
                detail: format!(
                    "the service cannot run from {}: {why}. Copy the binary to {}/ and install it from there — scripts/install-service.sh does this.",
                    spec.binary_path.display(),
                    crate::systemd::installed_daemon_path()
                        .parent()
                        .unwrap_or(std::path::Path::new("/usr/libexec"))
                        .display(),
                ),
            });
        }
        binary_location_refusal(
            &spec.binary_path,
            crate::trusted_location::untrusted_writer,
            cfg!(debug_assertions),
        )?;
        let plan = plan_install(&unit_config(spec), activation_for(spec.start_mode));
        self.execute_install_plan(&plan)?;
        Ok(ServiceInstallReport {
            // systemd provisions StateDirectory / LogsDirectory itself, at the
            // mode the unit declares, when the service first starts — so this
            // install creates no directories and tightens no permissions of its
            // own. Reporting `None` says exactly that, rather than claiming
            // credit for what the unit file will do later.
            data_dirs_created: Vec::new(),
            recovery_configured: true,
            acl_applied: None,
            // The journal takes the daemon's own output as it is; there is no
            // source to register.
            event_source_registered: None,
        })
    }

    fn uninstall(
        &self,
        spec: &ServiceUninstallSpec,
    ) -> Result<ServiceUninstallReport, ServiceControlError> {
        self.refuse_if_package_managed()?;
        // The registered ExecStart is the only reliable source of the daemon
        // path, and the alias symlink can only be swept up if it is known.
        let Some(registration) = self.query()? else {
            return Err(ServiceControlError::NotInstalled);
        };
        let binary_path = registration.binary_path;
        let plan = plan_uninstall(binary_path.as_deref());
        self.execute_uninstall_plan(&plan)?;

        // The unit is gone, but the packet policy the daemon installed is not:
        // an instance that was killed rather than stopped leaves its nft table
        // behind, and nothing is left that would clear it. Same reason the
        // Windows port sweeps WFP, NRPT and routes here.
        let machine_state_cleared = Some(self.ops.sweep_machine_state());
        self.sweep_autostart_entries(&AutostartSweepEnv::from_process());

        if !spec.remove_service_owned_data {
            return Ok(ServiceUninstallReport {
                data_removed: false,
                machine_state_cleared,
            });
        }
        // Only the two directories the unit itself provisions. User rule files
        // live outside them and are never touched; the audit trail inside the
        // state directory stays unless it was asked for by name, and so does
        // the signing key its chain restarts are sealed under: without it a
        // reinstall reads every restart as forged and the old break again.
        let failed = |e: io::Error| classify_io_failure(&e, "removing the service data directory");
        if spec.remove_audit_trail {
            self.ops.remove_dir_all(&state_dir()).map_err(failed)?;
        } else {
            for (path, is_dir) in self.ops.list_dir(&state_dir()).map_err(failed)? {
                if path.file_name().is_some_and(|name| {
                    name == nrr_platform_api::service_control::AUDIT_SUBDIR
                        || name == crate::key_store::KEY_FILE_NAME
                }) {
                    continue;
                }
                if is_dir {
                    self.ops.remove_dir_all(&path).map_err(failed)?;
                } else {
                    self.ops.remove_file(&path).map_err(failed)?;
                }
            }
        }
        self.ops.remove_dir_all(&log_dir()).map_err(failed)?;
        Ok(ServiceUninstallReport {
            data_removed: true,
            machine_state_cleared,
        })
    }

    fn start(&self, timeout: Duration) -> Result<(), ServiceControlError> {
        if self.query()?.is_none() {
            return Err(ServiceControlError::NotInstalled);
        }
        self.clear_start_limit()?;
        // `--no-block` returns as soon as the job is queued, so the wait below
        // is ours to bound rather than systemd's.
        self.run_checked(&systemctl(&["start", "--no-block", SYSTEMD_UNIT_NAME]))?;
        self.await_state(true, timeout, "start")
    }

    fn stop(&self, timeout: Duration) -> Result<(), ServiceControlError> {
        if self.query()?.is_none() {
            return Err(ServiceControlError::NotInstalled);
        }
        self.run_checked(&systemctl(&["stop", "--no-block", SYSTEMD_UNIT_NAME]))?;
        self.await_state(false, timeout, "stop")
    }

    fn kill(&self) -> Result<(), ServiceControlError> {
        if self.query()?.is_none() {
            return Err(ServiceControlError::NotInstalled);
        }
        self.run_checked(&systemctl(&["kill", "--signal=SIGKILL", SYSTEMD_UNIT_NAME]))?;
        // Killed means the main process is gone. What may still run is the
        // unit's stop hook: waited out so the caller's own undo does not race
        // it, but a hook that overstays never turns the kill into a failure.
        self.await_main_process_gone(self.settle.main_process)?;
        match self.await_state(false, self.settle.stop_post, "kill") {
            Ok(()) | Err(ServiceControlError::Timeout { .. }) => Ok(()),
            Err(other) => Err(other),
        }
    }

    fn query(&self) -> Result<Option<ServiceStatusReport>, ServiceControlError> {
        let argv = systemctl(&[
            "show",
            SYSTEMD_UNIT_NAME,
            &format!("--property={SHOW_PROPERTIES}"),
        ]);
        let outcome = self
            .ops
            .run(&argv)
            .map_err(|e| classify_spawn_failure(&e, &argv))?;
        if !outcome.succeeded() {
            return Err(classify_command_failure(&outcome, &argv));
        }
        Ok(parse_show_output(&outcome.stdout))
    }
}

/// The footprint a distribution package ships: what `install` would write for
/// the daemon at its installed path, with the unit in the package directory.
/// No commands: enabling the unit is the package scripts' job.
pub fn package_install_plan() -> SystemdInstallPlan {
    let spec = ServiceInstallSpec::production_defaults(installed_daemon_path());
    let mut plan = plan_install(&unit_config(&spec), UnitActivation::LeaveDisabled);
    plan.unit_path = Path::new(PACKAGE_UNIT_DIRS[0]).join(SYSTEMD_UNIT_NAME);
    // The failure and early units ship beside the main one.
    for unit in [
        crate::systemd::after_crash_unit_name(),
        crate::systemd::early_unit_name(),
    ] {
        for file in &mut plan.additional_files {
            if file.path.ends_with(&unit) {
                file.path = Path::new(PACKAGE_UNIT_DIRS[0]).join(&unit);
            }
        }
    }
    plan.post_write_commands.clear();
    plan
}

/// Write [`package_install_plan`] under `root` instead of `/`, returning the
/// paths written. Links keep their absolute targets, which resolve once the
/// package is unpacked.
pub fn stage_package_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let plan = package_install_plan();
    let reroot = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
    let ops = FsOps::new(PasswordPrompt::Never);
    let mut written = Vec::new();
    let files = std::iter::once((&plan.unit_path, &plan.unit_contents, 0o644)).chain(
        plan.additional_files
            .iter()
            .map(|file| (&file.path, &file.contents, file.mode)),
    );
    for (path, contents, mode) in files {
        let staged = reroot(path.as_path());
        ops.write_file(&staged, contents, mode)?;
        written.push(staged);
    }
    for link in &plan.symlinks {
        let staged = reroot(link.link_path.as_path());
        ops.symlink(&link.target, &staged)?;
        written.push(staged);
    }
    Ok(written)
}

/// Delete the daemon's own nftables table, and nothing else.
///
/// Returns whether the machine can be considered clean. `nft` unavailable is a
/// real failure — something may be installed and we cannot see it. A rejection
/// is read as "there was no table of ours to delete": this product writes
/// exactly one table, removal runs as root, so with a working `nft` the only
/// ordinary reason the delete is refused is that the table is not there.
fn sweep_nft_policy() -> bool {
    let cli = crate::nft_apply::NftCliEnforcement::new();
    if cli.probe().is_err() {
        return false;
    }
    if let Err(e) = cli.teardown(crate::lower_linux::NRR_TABLE) {
        tracing::debug!(
            target: "nrr::nft",
            error = %e,
            "no nftables policy of ours to remove at uninstall",
        );
    }
    true
}

/// Our routing rules and routes, by the signature the `cleanup` verb sweeps
/// with: a stop that kept the rule routes, or a killed daemon, leaves them.
/// Rules first: without one pointing at it a table is inert.
fn sweep_routing() -> bool {
    let rules = crate::policy_routing::sweep_selectors()
        .map_err(|e| e.to_string())
        .map(|_| ());
    let routes = crate::policy_routing::sweep_routes()
        .map_err(|e| e.to_string())
        .map(|_| ());
    for error in [&rules, &routes]
        .into_iter()
        .filter_map(|r| r.as_ref().err())
    {
        tracing::warn!(
            target: "nrr::routes",
            error = %error,
            "could not remove every route or routing rule of ours at uninstall; a reboot clears them",
        );
    }
    rules.is_ok() && routes.is_ok()
}

/// Whose tray autostart entry a removal sweeps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AutostartSweepEnv {
    /// `$XDG_CONFIG_HOME`, else `$HOME/.config`, of this process.
    own_config_home: Option<PathBuf>,
    /// `$SUDO_USER` or `$PKEXEC_UID`: the account that elevated, whose `$HOME`
    /// this process no longer has.
    invoker: Option<String>,
}

impl AutostartSweepEnv {
    fn from_process() -> Self {
        let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
        Self {
            own_config_home: var("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".config"))),
            invoker: var("SUDO_USER").or_else(|| var("PKEXEC_UID")),
        }
    }
}

impl LinuxServiceControl {
    /// Remove the tray autostart entry of whoever asked for the removal.
    ///
    /// Under sudo or pkexec `$HOME` is root's, so the invoking account's entry
    /// is found through its passwd home; left behind, every login would launch
    /// a binary that is gone. Other accounts keep their entries.
    fn sweep_autostart_entries(&self, env: &AutostartSweepEnv) {
        let mut config_homes: Vec<PathBuf> = env.own_config_home.iter().cloned().collect();
        if let Some(home) = env.invoker.as_deref().and_then(|who| self.home_of(who)) {
            config_homes.push(home.join(".config"));
        }
        config_homes.dedup();
        for config_home in config_homes {
            let entry = config_home
                .join("autostart")
                .join(crate::autostart::AUTOSTART_DESKTOP_FILE);
            if let Err(e) = self.ops.remove_file(&entry) {
                tracing::debug!(
                    target: "nrr::autostart",
                    error = %e,
                    "could not remove a tray autostart entry at uninstall",
                );
            }
        }
    }

    /// The home directory the account database gives a user name or uid.
    fn home_of(&self, who: &str) -> Option<PathBuf> {
        let argv = ["getent", "passwd", who].map(String::from);
        let outcome = self.ops.run(&argv).ok().filter(CommandOutcome::succeeded)?;
        passwd_home(&outcome.stdout)
    }
}

/// Field six of a `getent passwd` line. A relative or root-directory home is
/// not one a desktop session keeps its autostart entries under.
fn passwd_home(output: &str) -> Option<PathBuf> {
    let home = output.lines().next()?.split(':').nth(5)?;
    (home.starts_with('/') && home != "/").then(|| PathBuf::from(home))
}

#[cfg(test)]
mod tests {
    // Test assertions panic on infallible fixtures by design.
    #![allow(clippy::expect_used)]
    use super::*;

    /// A binary another account could replace is refused in a release build,
    /// with the way out named; a closed location passes; a development build
    /// registers its build output anyway.
    #[test]
    fn a_binary_others_could_replace_is_not_registered_to_run_as_root() {
        let binary = std::path::Path::new("/tmp/nrr-serviced");
        let open = |_: &std::path::Path| Ok(Some("/tmp is writable by group or others".to_owned()));
        let refused = binary_location_refusal(binary, open, false);
        match refused {
            Err(ServiceControlError::Mechanism { detail }) => {
                assert!(detail.contains("/tmp/nrr-serviced"), "{detail}");
                assert!(detail.contains("/usr/libexec"), "{detail}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        let unreadable = |_: &std::path::Path| Err("permission denied".to_owned());
        assert!(binary_location_refusal(binary, unreadable, false).is_err());
        assert!(binary_location_refusal(binary, open, true).is_ok());
        let closed = |_: &std::path::Path| Ok(None);
        assert!(binary_location_refusal(binary, closed, false).is_ok());
    }
    use nrr_platform_api::service_control::RecoveryPolicy;
    use std::cell::RefCell;

    const DAEMON: &str = "/usr/libexec/netrulerouter/nrr-serviced";

    /// The recorded side effects, shared between the port (which owns its ops)
    /// and the test (which reads them).
    type Journal = std::rc::Rc<RefCell<Vec<String>>>;

    /// A stand-in host: records every side effect in order and answers commands
    /// from a scripted table.
    struct Fake {
        ops: Journal,
        /// Answer for any command whose joined argv contains the key. First
        /// match wins, so a specific entry can precede a general one.
        answers: Vec<(&'static str, CommandOutcome)>,
        default_answer: CommandOutcome,
        /// Paths [`SystemdOps::exists`] reports present.
        present: Vec<PathBuf>,
    }

    fn ok(stdout: &str) -> CommandOutcome {
        CommandOutcome {
            exit_code: 0,
            stdout: stdout.to_string(),
            stderr: String::new(),
        }
    }

    fn failed(code: i32, stderr: &str) -> CommandOutcome {
        CommandOutcome {
            exit_code: code,
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    /// What `systemctl show` prints for an installed, enabled, running unit.
    fn show_running() -> String {
        format!(
            "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\
             ExecStart={{ path={DAEMON} ; argv[]={DAEMON} run ; ignore_errors=no }}\n"
        )
    }

    fn show_absent() -> String {
        "LoadState=not-found\nActiveState=inactive\nUnitFileState=\nExecStart=\n".to_string()
    }

    /// Build a port over a recording host. Returns the port and the journal the
    /// assertions read.
    fn port_over(answers: Vec<(&'static str, CommandOutcome)>) -> (LinuxServiceControl, Journal) {
        let journal: Journal = std::rc::Rc::new(RefCell::new(Vec::new()));
        let fake = Fake {
            ops: journal.clone(),
            answers,
            default_answer: ok(""),
            present: Vec::new(),
        };
        (LinuxServiceControl::with_ops(Box::new(fake)), journal)
    }

    /// Everything the host was asked to do, in order.
    fn recorded(journal: &Journal) -> Vec<String> {
        journal.borrow().clone()
    }

    impl SystemdOps for Fake {
        fn write_file(&self, path: &Path, _contents: &str, mode: u32) -> io::Result<()> {
            self.ops
                .borrow_mut()
                .push(format!("write {} {:o}", path.display(), mode));
            Ok(())
        }
        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.ops
                .borrow_mut()
                .push(format!("remove {}", path.display()));
            Ok(())
        }
        fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
            self.ops
                .borrow_mut()
                .push(format!("remove-tree {}", path.display()));
            Ok(())
        }
        fn list_dir(&self, path: &Path) -> io::Result<Vec<(PathBuf, bool)>> {
            // A state directory as the service leaves it.
            Ok(vec![
                (path.join("audit"), true),
                (path.join("backup"), true),
                (path.join("nrr_service_state.db"), false),
                (path.join("db-mac-key.bin"), false),
                (path.join("db-mac-resign-pending.bin"), false),
            ])
        }
        fn symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
            self.ops
                .borrow_mut()
                .push(format!("link {} -> {}", link.display(), target.display()));
            Ok(())
        }
        fn run(&self, argv: &[String]) -> io::Result<CommandOutcome> {
            let joined = argv.join(" ");
            self.ops.borrow_mut().push(format!("run {joined}"));
            for (needle, outcome) in &self.answers {
                if joined.contains(needle) {
                    return Ok(outcome.clone());
                }
            }
            Ok(self.default_answer.clone())
        }
        fn exists(&self, path: &Path) -> bool {
            self.present.iter().any(|p| p == path)
        }
        fn sweep_machine_state(&self) -> bool {
            true
        }
    }

    fn install_spec(start_mode: ServiceStartMode) -> ServiceInstallSpec {
        ServiceInstallSpec {
            binary_path: PathBuf::from(DAEMON),
            recovery: RecoveryPolicy::production(),
            start_mode,
            account_name: None,
            create_data_dirs: true,
        }
    }

    // ── parsing systemd's answers ────────────────────────────────────────────

    #[test]
    fn an_unknown_unit_is_not_installed_rather_than_an_error() {
        // systemd answers for units it does not have; the answer is LoadState.
        assert_eq!(parse_show_output(&show_absent()), None);
    }

    #[test]
    fn a_running_enabled_unit_reports_state_mode_and_binary() {
        let report = parse_show_output(&show_running()).expect("installed");
        assert_eq!(report.run_state, ServiceRunState::Running);
        assert_eq!(report.start_mode, Some(ServiceStartMode::WithWindows));
        assert_eq!(report.binary_path, Some(PathBuf::from(DAEMON)));
    }

    #[test]
    fn non_boot_systemd_states_do_not_claim_application_start() {
        for state in [
            "disabled",
            "static",
            "masked",
            "masked-runtime",
            "linked",
            "linked-runtime",
            "alias",
            "indirect",
            "enabled-runtime",
        ] {
            let text = format!("LoadState=loaded\nActiveState=inactive\nUnitFileState={state}\n");
            assert_eq!(
                parse_show_output(&text).expect("installed").start_mode,
                None,
                "UnitFileState={state}"
            );
        }
    }

    #[test]
    fn a_disabled_unit_does_not_claim_application_start() {
        let text = "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n";
        let report = parse_show_output(text).expect("installed");
        assert_eq!(report.run_state, ServiceRunState::Stopped);
        assert_eq!(report.start_mode, None);
        assert_eq!(report.binary_path, None);
    }

    #[test]
    fn transitional_states_are_not_reported_as_stopped() {
        for (active_state, expected) in [
            ("activating", ServiceRunState::StartPending),
            ("deactivating", ServiceRunState::StopPending),
            ("failed", ServiceRunState::Stopped),
            ("reloading", ServiceRunState::Other),
        ] {
            let text = format!("LoadState=loaded\nActiveState={active_state}\n");
            assert_eq!(
                parse_show_output(&text).expect("installed").run_state,
                expected,
                "ActiveState={active_state}"
            );
        }
    }

    #[test]
    fn the_binary_comes_from_the_exec_start_record_not_the_whole_line() {
        // systemd renders ExecStart as a structured record; taking the whole
        // value would hand the caller a path with `; argv[]=…` glued to it.
        let path = exec_start_binary(&format!(
            "{{ path={DAEMON} ; argv[]={DAEMON} run ; ignore_errors=no }}"
        ));
        assert_eq!(path, Some(PathBuf::from(DAEMON)));
        assert_eq!(exec_start_binary(""), None);
    }

    #[test]
    fn a_privilege_failure_is_told_apart_from_a_broken_one() {
        let argv = systemctl(&["enable", "--now", SYSTEMD_UNIT_NAME]);
        // polkit with no agent attached — the usual way this fails over SSH.
        assert_eq!(
            classify_command_failure(&failed(1, "Interactive authentication required."), &argv),
            ServiceControlError::AccessDenied
        );
        assert_eq!(
            classify_command_failure(&failed(1, "Permission denied"), &argv),
            ServiceControlError::AccessDenied
        );
        assert_eq!(
            classify_command_failure(&failed(5, "Unit netrulerouter.service not found."), &argv),
            ServiceControlError::NotInstalled
        );
        // Anything else keeps the manager's own words, plus the command that
        // produced them.
        let other = classify_command_failure(&failed(1, "Job failed. See journalctl"), &argv);
        match other {
            ServiceControlError::Mechanism { detail } => {
                assert!(detail.contains("systemctl enable"), "{detail}");
                assert!(detail.contains("Job failed"), "{detail}");
            }
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    // ── the port, end to end against a recorded host ─────────────────────────

    #[test]
    fn install_puts_every_file_in_place_before_telling_systemd() {
        let (port, journal) = port_over(vec![]);
        let report = port
            .install(&install_spec(ServiceStartMode::WithWindows))
            .expect("install");

        assert!(report.recovery_configured);
        // systemd provisions the state dirs itself, so this install claims none
        // and tightened no permissions of its own.
        assert!(report.data_dirs_created.is_empty());
        assert_eq!(report.acl_applied, None);

        assert_eq!(
            recorded(&journal),
            vec![
                "write /etc/systemd/system/netrulerouter.service 644".to_string(),
                "write /etc/logrotate.d/netrulerouter 644".to_string(),
                "write /usr/share/polkit-1/actions/netrulerouter.policy 644".to_string(),
                "write /etc/systemd/system/netrulerouter-after-crash.service 644".to_string(),
                "write /etc/systemd/system/netrulerouter-early.service 644".to_string(),
                "link /usr/libexec/netrulerouter/nrr-service -> /usr/libexec/netrulerouter/nrr-serviced"
                    .to_string(),
                "run systemctl daemon-reload".to_string(),
                "run systemctl reset-failed netrulerouter.service".to_string(),
                "run systemctl enable --now netrulerouter.service".to_string(),
            ]
        );
    }

    /// systemd 253 refuses `reset-failed` for a unit it has not loaded, as on
    /// any first install. There is no counter to clear, so the install goes on;
    /// any other refusal still stops it.
    #[test]
    fn a_first_install_goes_on_past_a_unit_systemd_has_not_loaded() {
        let not_loaded = failed(
            1,
            "Failed to reset failed state of unit netrulerouter.service:              Unit netrulerouter.service not loaded.",
        );
        let (port, journal) = port_over(vec![("reset-failed", not_loaded)]);
        port.install(&install_spec(ServiceStartMode::WithWindows))
            .expect("a unit with no counter is nothing to clear");
        assert!(recorded(&journal)
            .iter()
            .any(|o| o == "run systemctl enable --now netrulerouter.service"));

        let (port, _) = port_over(vec![("reset-failed", failed(1, "Access denied"))]);
        assert!(port
            .install(&install_spec(ServiceStartMode::WithWindows))
            .is_err());
    }

    #[test]
    fn a_start_goes_on_past_a_unit_systemd_has_not_loaded() {
        let (port, journal) = port_over(vec![
            ("show", ok(&show_running())),
            ("is-active", ok("")),
            (
                "reset-failed",
                failed(1, "Unit netrulerouter.service not loaded."),
            ),
        ]);
        port.start(Duration::from_secs(5)).expect("start");
        assert!(recorded(&journal)
            .iter()
            .any(|o| o == "run systemctl start --no-block netrulerouter.service"));
    }

    #[test]
    fn an_on_demand_install_does_not_enable_the_unit() {
        let (port, journal) = port_over(vec![]);
        port.install(&install_spec(ServiceStartMode::OnAppLaunch))
            .expect("install");
        let ops = recorded(&journal);
        assert!(ops.iter().any(|o| o.contains("daemon-reload")), "{ops:?}");
        assert!(
            !ops.iter().any(|o| o.contains("enable")),
            "on-demand must not wire the unit into the boot target: {ops:?}"
        );
    }

    #[test]
    fn installing_under_an_account_is_refused_rather_than_silently_ignored() {
        let (port, journal) = port_over(vec![]);
        let mut spec = install_spec(ServiceStartMode::WithWindows);
        spec.account_name = Some("nrr".to_string());
        assert!(matches!(
            port.install(&spec),
            Err(ServiceControlError::Unsupported { .. })
        ));
        // A refused install leaves no debris.
        assert!(recorded(&journal).is_empty());
    }

    #[test]
    fn a_package_installed_unit_is_left_to_the_package_manager() {
        for unit in package_unit_paths() {
            let journal: Journal = std::rc::Rc::new(RefCell::new(Vec::new()));
            let port = LinuxServiceControl::with_ops(Box::new(Fake {
                ops: journal.clone(),
                answers: vec![("show", ok(&show_running()))],
                default_answer: ok(""),
                present: vec![unit.clone()],
            }));
            let install = port.install(&install_spec(ServiceStartMode::WithWindows));
            assert!(
                matches!(&install, Err(ServiceControlError::Mechanism { detail }) if detail.contains("package")),
                "{install:?}"
            );
            assert!(port.uninstall(&ServiceUninstallSpec::keep_data()).is_err());
            assert!(recorded(&journal).is_empty(), "{:?}", recorded(&journal));
        }
    }

    #[test]
    fn the_package_ships_the_install_footprint_without_running_anything() {
        let plan = package_install_plan();
        assert_eq!(
            plan.unit_path,
            PathBuf::from("/usr/lib/systemd/system/netrulerouter.service")
        );
        assert!(plan.post_write_commands.is_empty());
        assert!(
            plan.unit_contents
                .contains(r#"ExecStart="/usr/libexec/netrulerouter/nrr-serviced" run"#),
            "{}",
            plan.unit_contents
        );
        assert_eq!(
            plan.additional_files
                .iter()
                .map(|f| f.path.clone())
                .collect::<Vec<_>>(),
            vec![
                PathBuf::from("/etc/logrotate.d/netrulerouter"),
                PathBuf::from("/usr/share/polkit-1/actions/netrulerouter.policy"),
                PathBuf::from("/usr/lib/systemd/system/netrulerouter-after-crash.service"),
                PathBuf::from("/usr/lib/systemd/system/netrulerouter-early.service"),
            ]
        );
        assert_eq!(
            plan.symlinks
                .iter()
                .map(|l| l.link_path.clone())
                .collect::<Vec<_>>(),
            vec![PathBuf::from("/usr/libexec/netrulerouter/nrr-service")]
        );
    }

    #[test]
    fn the_package_files_are_staged_under_the_given_root() {
        let root = std::env::temp_dir().join(format!("nrr-pkg-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let written = stage_package_files(&root).expect("stage");
        assert!(written.iter().all(|p| p.starts_with(&root)), "{written:?}");
        let unit = root.join("usr/lib/systemd/system/netrulerouter.service");
        assert!(unit.is_file());
        assert_eq!(
            std::fs::read_link(root.join("usr/libexec/netrulerouter/nrr-service"))
                .expect("alias link"),
            PathBuf::from(DAEMON)
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_recovery_policy_reaches_the_unit_file() {
        let cfg = unit_config(&install_spec(ServiceStartMode::WithWindows));
        let policy = RecoveryPolicy::production();
        assert_eq!(cfg.restart_sec, policy.first_restart_delay_ms / 1_000);
    }

    /// An install plus one restart must not use up the budget a crash restart
    /// needs: systemd counts manual starts too.
    #[test]
    fn manual_starts_leave_room_for_a_crash_restart() {
        let unit = crate::systemd::render_service_unit(&unit_config(&install_spec(
            ServiceStartMode::WithWindows,
        )));
        assert!(unit.contains("StartLimitIntervalSec=600"), "{unit}");
        assert!(unit.contains("StartLimitBurst=5"), "{unit}");
        assert!(unit.contains("Restart=on-failure"), "{unit}");
    }

    #[test]
    fn a_sub_second_restart_delay_never_rounds_down_to_zero() {
        // RestartSec=0 is a restart storm, which is the opposite of a recovery
        // policy.
        let mut spec = install_spec(ServiceStartMode::WithWindows);
        spec.recovery.first_restart_delay_ms = 200;
        assert_eq!(unit_config(&spec).restart_sec, 1);
    }

    #[test]
    fn uninstall_removes_the_footprint_and_keeps_data_by_default() {
        let (port, journal) = port_over(vec![("show", ok(&show_running()))]);
        let report = port
            .uninstall(&ServiceUninstallSpec::keep_data())
            .expect("uninstall");
        assert!(!report.data_removed);
        let ops = recorded(&journal);
        assert!(
            !ops.iter().any(|o| o.starts_with("remove-tree")),
            "keeping data must not delete a directory: {ops:?}"
        );
        // Disable while the unit file still exists, then remove the footprint,
        // then reload — systemd must never hold a reference to a unit whose
        // file has vanished. The alias is swept up too, which is only possible
        // because the registered ExecStart told us where the daemon lives.
        assert_eq!(
            ops.into_iter()
                .filter(|o| !o.contains("show")
                    && !o.contains("autostart")
                    && !o.contains("getent"))
                .collect::<Vec<_>>(),
            vec![
                "run systemctl disable --now netrulerouter.service".to_string(),
                "remove /etc/systemd/system/netrulerouter.service".to_string(),
                "remove /etc/logrotate.d/netrulerouter".to_string(),
                "remove /usr/share/polkit-1/actions/netrulerouter.policy".to_string(),
                "remove /etc/systemd/system/netrulerouter-after-crash.service".to_string(),
                "remove /etc/systemd/system/netrulerouter-early.service".to_string(),
                "remove /usr/libexec/netrulerouter/nrr-service".to_string(),
                "run systemctl daemon-reload".to_string(),
            ]
        );
    }

    #[test]
    fn an_elevated_removal_sweeps_the_invoking_users_autostart_entry() {
        let (port, journal) = port_over(vec![(
            "getent passwd alice",
            ok("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"),
        )]);
        port.sweep_autostart_entries(&AutostartSweepEnv {
            own_config_home: Some(PathBuf::from("/root/.config")),
            invoker: Some("alice".into()),
        });
        assert_eq!(
            recorded(&journal),
            [
                "run getent passwd alice",
                "remove /root/.config/autostart/netrulerouter-tray.desktop",
                "remove /home/alice/.config/autostart/netrulerouter-tray.desktop",
            ]
        );
    }

    #[test]
    fn an_unknown_invoker_leaves_only_the_own_entry_swept() {
        let (port, journal) = port_over(vec![("getent", failed(2, ""))]);
        port.sweep_autostart_entries(&AutostartSweepEnv {
            own_config_home: Some(PathBuf::from("/root/.config")),
            invoker: Some("1234".into()),
        });
        assert_eq!(
            recorded(&journal),
            [
                "run getent passwd 1234",
                "remove /root/.config/autostart/netrulerouter-tray.desktop",
            ]
        );
    }

    #[test]
    fn a_passwd_home_must_be_an_absolute_non_root_directory() {
        assert_eq!(
            passwd_home("u:x:1:1::/home/u:/bin/sh\n"),
            Some(PathBuf::from("/home/u"))
        );
        assert_eq!(passwd_home("u:x:1:1::/:/bin/sh"), None);
        assert_eq!(passwd_home("u:x:1:1::home/u:/bin/sh"), None);
        assert_eq!(passwd_home(""), None);
    }

    #[test]
    fn a_failing_command_stops_the_walk_instead_of_carrying_on() {
        // `enable` must not run after `daemon-reload` failed: systemd would be
        // enabling a unit it has not re-read.
        let (port, journal) = port_over(vec![("daemon-reload", failed(1, "Failed to reload"))]);
        assert!(port
            .install(&install_spec(ServiceStartMode::WithWindows))
            .is_err());
        let ops = recorded(&journal);
        assert!(
            !ops.iter().any(|o| o.contains("enable")),
            "the walk continued past a failure: {ops:?}"
        );
    }

    #[test]
    fn a_repeat_install_replaces_the_alias_instead_of_failing() {
        // `symlink(2)` refuses an existing path, so the real executor unlinks
        // first. Exercised against the real filesystem because that ordering is
        // the whole substance of the operation.
        let dir = std::env::temp_dir().join(format!("nrr-alias-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let target = dir.join("nrr-serviced");
        std::fs::write(&target, b"#!/bin/true\n").expect("write target");
        let link = dir.join("nrr-service");

        let fs = FsOps::new(PasswordPrompt::Never);
        fs.symlink(&target, &link).expect("first link");
        fs.symlink(&target, &link)
            .expect("second link must not fail");

        assert_eq!(
            std::fs::read_link(&link).expect("link resolves"),
            target,
            "the alias must point at the daemon that was just installed"
        );
        // Removing the link must not touch what it points at.
        fs.remove_file(&link).expect("unlink");
        assert!(!link.exists());
        assert!(target.exists(), "the daemon binary must survive unlinking");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_purging_uninstall_deletes_only_the_directories_the_unit_provisions() {
        let (port, journal) = port_over(vec![("show", ok(&show_running()))]);
        let report = port
            .uninstall(&ServiceUninstallSpec::purge_data_and_audit())
            .expect("uninstall");
        assert!(report.data_removed);
        let trees: Vec<String> = recorded(&journal)
            .into_iter()
            .filter(|o| o.starts_with("remove-tree"))
            .collect();
        assert_eq!(
            trees,
            vec![
                "remove-tree /var/lib/netrulerouter".to_string(),
                "remove-tree /var/log/netrulerouter".to_string(),
            ]
        );
    }

    /// The audit trail is the record of what was done here: a purge removes
    /// everything around it and leaves it, unless it was asked for by name.
    #[test]
    fn a_purge_keeps_the_audit_trail_unless_asked() {
        let (port, journal) = port_over(vec![("show", ok(&show_running()))]);
        port.uninstall(&ServiceUninstallSpec::purge_data())
            .expect("uninstall");
        let removed: Vec<String> = recorded(&journal)
            .into_iter()
            .filter(|o| o.starts_with("remove"))
            .filter(|o| o.contains("/var/lib/netrulerouter") || o.contains("/var/log/"))
            .collect();
        assert!(removed.iter().all(|o| !o.contains("/audit")), "{removed:?}");
        // The key the trail's restarts are sealed under stays with the trail.
        assert!(
            removed.iter().all(|o| !o.ends_with("/db-mac-key.bin")),
            "{removed:?}"
        );
        let marker = "remove /var/lib/netrulerouter/db-mac-resign-pending.bin";
        assert!(removed.iter().any(|o| o == marker), "{removed:?}");
        assert!(removed.contains(&"remove-tree /var/lib/netrulerouter/backup".to_string()));
        assert!(removed.contains(&"remove /var/lib/netrulerouter/nrr_service_state.db".to_string()));
        assert!(removed.contains(&"remove-tree /var/log/netrulerouter".to_string()));
    }

    /// A container or WSL without systemd: the bus error contains "No such file
    /// or directory", which used to read as "not installed" for every verb.
    #[test]
    fn a_host_without_systemd_is_not_told_the_service_is_missing() {
        let no_bus = failed(
            1,
            "System has not been booted with systemd as init system (PID 1). Can't operate.\n\
             Failed to connect to bus: No such file or directory",
        );
        let (port, _) = port_over(vec![("show", no_bus.clone())]);
        assert!(matches!(
            port.start(Duration::from_secs(1)),
            Err(ServiceControlError::ManagerUnavailable { .. })
        ));

        // `install` writes the unit, then fails at daemon-reload the same way.
        let (port, _) = port_over(vec![("daemon-reload", no_bus)]);
        assert!(matches!(
            port.install(&install_spec(ServiceStartMode::WithWindows)),
            Err(ServiceControlError::ManagerUnavailable { .. })
        ));

        // Positive control: systemd answering "no such unit" is still that.
        let argv = systemctl(&["show", SYSTEMD_UNIT_NAME]);
        assert_eq!(
            classify_command_failure(&failed(5, "Unit netrulerouter.service not found."), &argv),
            ServiceControlError::NotInstalled
        );
    }

    #[test]
    fn a_missing_systemctl_binary_means_no_service_manager() {
        let argv = systemctl(&["show", SYSTEMD_UNIT_NAME]);
        let missing = io::Error::from(io::ErrorKind::NotFound);
        assert!(matches!(
            classify_spawn_failure(&missing, &argv),
            ServiceControlError::ManagerUnavailable { .. }
        ));
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            classify_spawn_failure(&denied, &argv),
            ServiceControlError::AccessDenied
        );
    }

    #[test]
    fn start_refuses_before_touching_systemd_when_nothing_is_installed() {
        let (port, journal) = port_over(vec![("show", ok(&show_absent()))]);
        assert_eq!(
            port.start(Duration::from_secs(1)),
            Err(ServiceControlError::NotInstalled)
        );
        assert!(
            !recorded(&journal).iter().any(|o| o.contains("start")),
            "no start job should be queued for a unit that does not exist"
        );
    }

    #[test]
    fn start_waits_for_the_unit_to_become_active() {
        let (port, journal) = port_over(vec![("show", ok(&show_running())), ("is-active", ok(""))]);
        port.start(Duration::from_secs(5)).expect("start");
        let ops = recorded(&journal);
        let reset = ops
            .iter()
            .position(|o| o == "run systemctl reset-failed netrulerouter.service");
        let start = ops
            .iter()
            .position(|o| o == "run systemctl start --no-block netrulerouter.service");
        assert!(
            matches!((reset, start), (Some(r), Some(s)) if r < s),
            "the start-limit counter must be cleared before the start: {ops:?}"
        );
        assert!(ops.iter().any(|o| o.contains("is-active")));
    }

    #[test]
    fn stop_is_satisfied_by_a_unit_that_is_already_inactive() {
        // `is-active` exits non-zero for an inactive unit — that is the answer,
        // not a failure, and stopping something already stopped must succeed.
        let (port, _journal) = port_over(vec![
            ("show", ok(&show_running())),
            ("is-active", failed(3, "inactive")),
        ]);
        port.stop(Duration::from_secs(5)).expect("stop");
    }

    #[test]
    fn a_stop_is_not_done_while_the_unit_is_still_deactivating() {
        let deactivating = CommandOutcome {
            exit_code: 3,
            stdout: "deactivating\n".to_string(),
            stderr: String::new(),
        };
        let (port, _journal) = port_over(vec![
            ("show", ok(&show_running())),
            ("is-active", deactivating),
        ]);
        assert_eq!(
            port.stop(Duration::from_millis(0)),
            Err(ServiceControlError::Timeout {
                operation: "stop",
                seconds: 0
            })
        );
    }

    #[test]
    fn a_start_that_never_becomes_active_times_out_with_its_own_error() {
        let (port, _journal) = port_over(vec![
            ("show", ok(&show_running())),
            ("is-active", failed(3, "inactive")),
        ]);
        assert_eq!(
            port.start(Duration::from_millis(0)),
            Err(ServiceControlError::Timeout {
                operation: "start",
                seconds: 0
            })
        );
    }

    #[test]
    fn query_reports_the_registration_without_starting_anything() {
        let (port, journal) = port_over(vec![("show", ok(&show_running()))]);
        let report = port.query().expect("query").expect("installed");
        assert_eq!(report.run_state, ServiceRunState::Running);
        assert_eq!(recorded(&journal).len(), 1, "query must be one command");
    }

    #[test]
    fn query_without_privilege_reports_access_denied() {
        let (port, _journal) = port_over(vec![(
            "show",
            failed(1, "Interactive authentication required."),
        )]);
        assert_eq!(port.query(), Err(ServiceControlError::AccessDenied));
    }

    // ── asking for a password ────────────────────────────────────────────────

    /// A caller with a desktop session lets polkit's agent ask; the verb then
    /// waits for the person, not for the command budget.
    #[test]
    fn a_session_caller_lets_the_agent_ask_for_a_start() {
        let args: Vec<String> = ["start", "--no-block", SYSTEMD_UNIT_NAME]
            .map(String::from)
            .to_vec();
        let (argv, budget) = systemctl_invocation(&args, PasswordPrompt::SessionAgent);
        assert_eq!(argv, vec!["start", "--no-block", SYSTEMD_UNIT_NAME]);
        assert_eq!(budget, PROMPT_BUDGET);
    }

    /// Without a person to ask, every verb refuses at once instead of waiting
    /// on a prompt nobody will answer.
    #[test]
    fn a_silent_caller_never_has_systemctl_ask() {
        for verb in ["start", "stop", "enable", "daemon-reload", "show"] {
            let args: Vec<String> = [verb, SYSTEMD_UNIT_NAME].map(String::from).to_vec();
            let (argv, budget) = systemctl_invocation(&args, PasswordPrompt::Never);
            assert_eq!(argv.first(), Some(&NO_ASK_PASSWORD), "{verb}");
            assert_eq!(budget, crate::command::DEFAULT_COMMAND_TIMEOUT, "{verb}");
        }
    }

    /// Reads need no authorization, so a session caller's status polls keep
    /// the short budget: a busy bus must not hang the UI for two minutes.
    #[test]
    fn reads_keep_the_short_budget_even_for_a_session_caller() {
        for verb in ["show", "is-active"] {
            let args: Vec<String> = [verb, SYSTEMD_UNIT_NAME].map(String::from).to_vec();
            let (argv, budget) = systemctl_invocation(&args, PasswordPrompt::SessionAgent);
            assert_eq!(argv.first(), Some(&NO_ASK_PASSWORD), "{verb}");
            assert_eq!(budget, crate::command::DEFAULT_COMMAND_TIMEOUT, "{verb}");
        }
    }

    // ── kill ─────────────────────────────────────────────────────────────────

    fn deactivating() -> CommandOutcome {
        CommandOutcome {
            exit_code: 3,
            stdout: "deactivating\n".to_string(),
            stderr: String::new(),
        }
    }

    fn no_settle() -> KillSettle {
        KillSettle {
            main_process: Duration::ZERO,
            stop_post: Duration::ZERO,
        }
    }

    /// After SIGKILL the unit sits in `deactivating` while `ExecStopPost`
    /// restores DNS. The daemon is gone, and a kill that reports otherwise makes
    /// an emergency reset answer "nothing was reset".
    #[test]
    fn a_kill_is_done_once_the_main_process_is_gone_even_while_the_stop_hook_runs() {
        let (port, journal) = port_over(vec![
            ("MainPID", ok("MainPID=0\n")),
            ("show", ok(&show_running())),
            ("is-active", deactivating()),
        ]);
        let port = port.with_settle(no_settle());
        port.kill()
            .expect("the daemon is dead: a kill has done its job");
        assert!(recorded(&journal)
            .iter()
            .any(|o| o == "run systemctl kill --signal=SIGKILL netrulerouter.service"));
    }

    /// The same, reached the way the reset reaches it: a stop that times out.
    #[test]
    fn stop_or_kill_goes_on_to_the_reset_when_the_stop_hook_outlives_the_stop() {
        let (port, journal) = port_over(vec![
            ("MainPID", ok("MainPID=0\n")),
            ("show", ok(&show_running())),
            ("is-active", deactivating()),
        ]);
        let port = port.with_settle(no_settle());
        port.stop_or_kill(Duration::ZERO)
            .expect("stopped by the kill");
        let ops = recorded(&journal);
        assert!(ops.iter().any(|o| o.contains("systemctl stop")), "{ops:?}");
        assert!(
            ops.iter().any(|o| o.contains("--signal=SIGKILL")),
            "{ops:?}"
        );
    }

    /// A main process that survives the signal is a kill that did not work.
    #[test]
    fn a_kill_that_leaves_the_main_process_alive_times_out() {
        let (port, _journal) = port_over(vec![
            ("MainPID", ok("MainPID=4242\n")),
            ("show", ok(&show_running())),
            ("is-active", deactivating()),
        ]);
        let port = port.with_settle(no_settle());
        assert_eq!(
            port.kill(),
            Err(ServiceControlError::Timeout {
                operation: "kill",
                seconds: 0
            })
        );
    }

    #[test]
    fn a_main_pid_is_read_only_when_the_answer_carries_it() {
        assert_eq!(parse_main_pid("MainPID=0\n"), Some(0));
        assert_eq!(parse_main_pid("MainPID=4242\n"), Some(4242));
        assert_eq!(parse_main_pid("ActiveState=deactivating\n"), None);
        assert_eq!(parse_main_pid("MainPID=\n"), None);
    }
}
