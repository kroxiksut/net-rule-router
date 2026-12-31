//! Supervised runtime entry-point.
//!
//! `run_supervised_runtime` is the production entry point used by both
//! the SCM service mode and the foreground console mode. It does the
//! end-to-end wiring:
//!
//! 1. Build a `HealthAggregator` and record the bootstrap report into
//!    it so the GUI's health snapshot reflects what happened on the way up.
//! 2. Build a `ServiceSupervisor` whose `TaskFailureSink` maps task
//!    retirement events back into health-component severities (so a
//!    Critical IPC failure surfaces as `HealthComponent::Ipc = Blocking`,
//!    visible to the GUI and the audit trail).
//! 3. Spawn the five canonical tasks from `service_tasks.rs` in order:
//!    * adapter-monitor (foundation for health checks)
//!    * health-aggregator-tick (depends on adapter monitor)
//!    * ipc-accept-loop + ipc-shutdown-watcher (LAST critical task)
//!    * report `Running` to SCM
//!    * operation-results-gc (Optional)
//!    * diagnostics-cleanup (Optional)
//! 4. Wait on `StopToken`. SCM Stop / Ctrl+C / shutdown event flips it.
//! 5. Report `Stopping` → `supervisor.shutdown()` (drains tasks in
//!    reverse start order with `STOP_TIMEOUT` budget) → `Stopped`.
//!
//! ## Bootstrap-blocked path
//!
//! If `artifacts.is_ready_to_run()` returns `false` (a bootstrap phase
//! reported `Blocking`), the runtime reports `RecoveryRequired` and
//! waits on the stop token without spawning **any** tasks. The IPC
//! listener stays down on purpose — the GUI must see "service is in
//! recovery, no IPC available" rather than a half-functional service
//! that can answer `service.health.get` but cannot apply policy.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nrr_diagnostics::{AuditRetentionPolicy, LogRetentionPolicy, ManualCleanupScope};
use nrr_platform_api::AdapterMonitor;

use crate::bootstrap::BootstrapArtifacts;
use crate::health::{HealthAggregator, HealthComponent};
use crate::ipc_handlers::operation_status_store::OperationStatusStore;
use crate::lifecycle::{ServiceController, StopToken};
use crate::managers::IpcServer;
use crate::runtime_loop::{ServiceSupervisor, TaskClass, TaskFailureSink, TaskId};
use crate::service_stability::ServiceStabilityConfig;
use crate::service_tasks::{
    build_adapter_monitor_task, build_diagnostics_audit_cleanup_task,
    build_diagnostics_cleanup_task, build_health_aggregator_task, build_ipc_accept_task_bundle,
    build_operation_results_gc_task, build_revisions_retention_task,
    build_route_reconcile_safety_task, build_secondary_liveness_task, ServiceTaskKind, TaskHealth,
};
use crate::state::{ServiceHealthSeverity, ServiceRuntimeState};

// ── Teardown pacing ──────────────────────────────────────────────────────────

/// How often the teardown re-reports `Stopping` to the controller. Well under
/// SCM's 30 s wait hint, so a long strip never reads as "not responding".
const STOP_PROGRESS_TICK: Duration = Duration::from_secs(2);

/// Heartbeat wake-up granularity — also how long a fast teardown waits for the
/// reporter thread to notice it is done.
const STOP_PROGRESS_POLL: Duration = Duration::from_millis(100);

/// How long a stop may run before it explains itself. Past every other step's
/// budget combined, so reaching it means the unbounded one is still going.
const STOP_SLOW_EXPLAIN: Duration = Duration::from_secs(20);

/// Budget for stopping the DNS resolver, and for closing the fake-IP TUN.
///
/// What it has to cover: the serve loop polls the stop flag at 500 ms, then
/// joins the re-arm guard and restores the NRPT redirect — a single registry
/// delete — and flushes the resolver cache through the OS API. None of that
/// blocks for long any more; the budget stays generous because the guard join
/// waits on a worker that may be mid-callback, and overrunning here would
/// abandon the restore rather than delay it.
const RESOLVER_STOP_BUDGET: Duration = Duration::from_secs(5);

/// Budget for stopping the connection observers.
///
/// Its own step, ahead of the supervisor drain and outside that drain's shared
/// budget: an ETW `ControlTraceW(STOP)` joins a pump thread, and unsubscribing
/// from the filtering engine waits for an in-flight callback. Under the shared
/// budget this was the task that got detached, which is exactly the one that
/// must not be.
const CONN_OBSERVER_STOP_BUDGET: Duration = Duration::from_secs(10);

/// Budget for dropping a re-arm guard. Its worker can be mid-recompute; the
/// teardown latch already stops it from applying anything.
const REARM_STOP_BUDGET: Duration = Duration::from_secs(3);

/// Budget for writing the connection history folded since the last tick. A
/// write that hangs must not hold the stop; losing that minute is what a crash
/// costs anyway.
const CONN_HISTORY_STOP_BUDGET: Duration = Duration::from_secs(3);

/// The whole stop's hard limit: the filter strip's own deadline and a little
/// room for the steps around it. Past it the stop stops reporting progress and
/// ends with an error, so the service manager restarts the service and the
/// next start clears what is left; a stop pending forever has no way out but a
/// kill, which leaves everything in place.
pub const STOP_HARD_LIMIT: Duration =
    Duration::from_secs(crate::lifecycle_matrix::FILTER_TEARDOWN_DEADLINE.as_secs() + 15);

/// What the route and filter teardown gets even when the steps before it used
/// up the limit: removing our routes is what the stop is for.
const ROUTE_TEARDOWN_FLOOR: Duration = Duration::from_secs(1);

/// Set when the last stop outran [`STOP_HARD_LIMIT`].
static STOP_OVERRAN: AtomicBool = AtomicBool::new(false);

/// Did the last stop outrun [`STOP_HARD_LIMIT`]? The controller then reports
/// the stop as a failure, which is what makes the service manager restart it.
pub fn stop_overran() -> bool {
    STOP_OVERRAN.load(Ordering::SeqCst)
}

/// Write the last minute of connection history, within its budget. Run once
/// the observers and the tasks have stopped, so nothing is folded after it.
fn flush_conn_history_at_stop(history: Option<&Arc<crate::conn_history::ConnHistory>>) {
    if let Some(history) = history.cloned() {
        teardown_step("conn-history-flush", CONN_HISTORY_STOP_BUDGET, move || {
            history.flush_pending();
        });
    }
}

/// Run one teardown step off-thread and wait at most `budget` for it.
///
/// Every OS-facing step here can park indefinitely (an NRPT restore, a cancel
/// that waits on an in-flight callback, a WFP transaction). Reaching the route
/// and filter strip matters more than finishing any one of them, so a step that
/// overruns is left to finish on its own and the teardown moves on.
fn teardown_step<F>(name: &'static str, budget: Duration, work: F) -> StepEnd
where
    F: FnOnce() + Send + 'static,
{
    tracing::info!(
        target: "nrr::lifecycle",
        msg_key = "supervised-teardown-step-entered",
        step = name,
        "teardown step entered",
    );
    let began = Instant::now();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name(format!("nrr-stop-{name}"))
        .spawn(move || {
            work();
            let _ = done_tx.send(());
        });
    if let Err(e) = spawned {
        tracing::error!(
            target: "nrr::lifecycle",
            msg_key = "supervised-teardown-step-spawn-failed",
            step = name,
            error = %e,
            "teardown step could not be spawned — skipped",
        );
        return StepEnd::NotSpawned;
    }
    match done_rx.recv_timeout(budget) {
        Ok(()) => {
            tracing::info!(
                target: "nrr::lifecycle",
                msg_key = "supervised-teardown-step-finished",
                step = name,
                elapsed_ms = began.elapsed().as_millis() as u64,
                "teardown step finished",
            );
            StepEnd::Finished
        }
        Err(_) => {
            tracing::warn!(
                target: "nrr::lifecycle",
                msg_key = "supervised-teardown-step-overran-budget",
                step = name,
                budget_ms = budget.as_millis() as u64,
                "teardown step outran its budget — detached, continuing",
            );
            StepEnd::Overran
        }
    }
}

/// How a [`teardown_step`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepEnd {
    Finished,
    Overran,
    NotSpawned,
}

/// Run the route and filter teardown within `budget`; `false` when it outran
/// it. With no thread to spare it runs here, unbounded, as it always did:
/// skipping it would leave every route and filter behind.
fn run_route_teardown(hook: &RouteRecomputeHook, budget: Duration) -> bool {
    let detached = Arc::clone(hook);
    match teardown_step("route-and-filter-teardown", budget, move || detached()) {
        StepEnd::Finished => true,
        StepEnd::Overran => false,
        StepEnd::NotSpawned => {
            hook();
            true
        }
    }
}

/// Re-report `Stopping` every `tick` until `done`, for at most `hard_limit`.
/// Returns `true` when the limit ran out first: from then on the progress a
/// service manager reads as "still going" is no longer claimed.
fn report_stop_progress(
    controller: &dyn ServiceController,
    done: &AtomicBool,
    tick: Duration,
    poll: Duration,
    hard_limit: Duration,
) -> bool {
    let began = Instant::now();
    let mut since_report = Duration::ZERO;
    let mut explained = false;
    while !done.load(Ordering::Relaxed) {
        if began.elapsed() >= hard_limit {
            tracing::error!(
                target: "nrr::lifecycle",
                msg_key = "supervised-stop-hard-limit",
                limit_secs = hard_limit.as_secs(),
                "the stop outran its hard limit; it ends with an error so the service is started again and the next start clears what is left",
            );
            return true;
        }
        std::thread::sleep(poll);
        since_report += poll;
        if since_report >= tick && !done.load(Ordering::Relaxed) {
            since_report = Duration::ZERO;
            controller.report(ServiceRuntimeState::Stopping);
        }
        // Every step before the route/filter teardown is time-boxed, so past
        // this point the wait is that one, and what can take long in it is a
        // filtering engine that has stopped answering. Said once: a silent
        // hang invites the kill that leaves the filters in place.
        if !explained && began.elapsed() >= STOP_SLOW_EXPLAIN && !done.load(Ordering::Relaxed) {
            explained = true;
            tracing::warn!(
                target: "nrr::lifecycle",
                msg_key = "supervised-stop-taking-long",
                elapsed_secs = began.elapsed().as_secs(),
                deadline_secs = crate::lifecycle_matrix::FILTER_TEARDOWN_DEADLINE.as_secs(),
                "stop is taking unusually long — waiting on the packet-filter teardown. The stop goes on without it at the deadline; filters left behind are cleared by the next start or a reboot",
            );
        }
    }
    false
}

// ── SupervisedRuntimeDeps ────────────────────────────────────────────────────

/// Dependencies the supervised runtime needs that the bootstrap pipeline
/// does not produce. Constructed by the windows-service entry-point
/// (`scm.rs::run_scm_inner` and `main.rs::run_console`) and threaded
/// through unchanged.
pub struct SupervisedRuntimeDeps {
    /// Shared `HealthAggregator` — the SAME instance that the IPC
    /// `ServiceHealthGet` handler reads via `Arc<dyn HealthReporter>`.
    /// Owned here so the supervisor can call `record_bootstrap`,
    /// `clear_lifecycle_override`, and per-task `record` against the
    /// instance the GUI sees. A second aggregator constructed in this
    /// module would desync from the IPC reader's `Arc`, so IPC would
    /// report `state=starting, components=[]` forever.
    pub health: Arc<HealthAggregator>,
    /// Where every long-lived task reports its liveness. The runtime deps
    /// builder makes it so the threads it spawns before the supervisor exists
    /// can hold a lease; `None` lets the runtime make one of its own.
    pub liveness: Option<Arc<crate::task_liveness::TaskLiveness>>,
    /// Production IPC server. The supervised runtime calls `bind()`
    /// once eagerly inside the IPC-task bundle build so a bad SDDL or
    /// CreateEvent failure surfaces as a health record before the
    /// supervisor starts ticking.
    pub ipc_server: Arc<dyn IpcServer>,
    /// Adapter availability monitor, ticked at 1 s by `adapter-monitor-tick`;
    /// a monitor built `reading_on_change` reads only when the change feed says so.
    pub adapter_monitor: Arc<AdapterMonitor>,
    /// Operation-status records — GC'd at 5 min.
    pub operation_results: Arc<OperationStatusStore>,
    /// Confirmation tokens issued by dry-runs, GC'd on the same tick.
    ///
    /// A dry-run is classified read-only (it MINTS the token the confirm phase
    /// must carry), so it needs no elevation, skips the mutation queue and is
    /// not rate-limited - and it parks a payload of up to the IPC message cap
    /// in this map. Nothing collected them, so a client looping dry-runs
    /// without ever confirming grew the service's memory without bound.
    /// `None` in profiles that wire no token store.
    pub mutation_tokens: Option<Arc<crate::ipc_handlers::mutation_token_store::MutationTokenStore>>,
    /// IPC accept-failure policy and friends.
    pub stability: ServiceStabilityConfig,
    /// Operational-log directory the cleanup task scans. Audit files in
    /// `logs_dir` are never touched (cleanup-job invariant).
    pub logs_dir: PathBuf,
    /// Retention policy applied by `diagnostics-cleanup`.
    pub log_retention: LogRetentionPolicy,
    /// Manual cleanup scope (subset selector). Production wiring sets
    /// `operational_logs = true` and the rest to `false`; user-triggered
    /// scopes go through the IPC handler.
    pub cleanup_scope: ManualCleanupScope,
    /// Directory the audit-cleanup task scans for
    /// `nrr_audit_*` files (same dir as `logs_dir` in production wiring).
    pub audit_dir: PathBuf,
    /// Service-side audit NDJSON retention policy
    /// applied by `diagnostics-audit-cleanup`. Read from `log_retention_config`.
    pub audit_retention: AuditRetentionPolicy,
    /// Shared connection to `nrr_service_state.db`
    /// used by the revisions retention prune task. `None` skips the task
    /// (e.g. test profiles that don't need retention enforcement, or a
    /// recovery-blocked startup where the DB couldn't be opened).
    pub state_db_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
    /// The enforcement cycle: who is present, what their policy is, and the
    /// platform that applies it. `None` skips the task entirely, which is the
    /// honest state for a host where no enforcement path is wired — the daemon
    /// then serves IPC and diagnostics without pretending to enforce.
    pub principal_enforcement: Option<Arc<crate::principal_enforcement::PrincipalEnforcementCycle>>,
    /// Where filter enforcement is separate from the principal cycle, the
    /// first pass must answer before this service can advertise readiness.
    pub startup_filter_pass: Option<StartupFilterPass>,
    /// Traffic counter — sampler + role/settings resolvers driving the
    /// `traffic-sample-tick`. `None` skips the task (traffic DB unavailable /
    /// degraded boot).
    pub traffic_tick: Option<crate::service_tasks::TrafficTickDeps>,
    /// Held alive for the full runtime so the coordinator's lifetime is
    /// explicit. `None` when the audit writer isn't available
    /// (recovery-blocked path). Primary consumers are the
    /// `ApplyFailurePolicyWriter` (forward) and the `CoordinatorPolicyManager`
    /// (read-side queries via `current_active`).
    pub activation_coordinator: Option<Arc<crate::activation_coordinator::ActivationCoordinator>>,
    /// Recheck of the active revisions after an outside write. `None` where
    /// no signing key exists to check against.
    pub revision_watch: Option<crate::revision_watch::RevisionWatch>,
    /// DNS refresh orchestrator. `None` when the
    /// cache DB couldn't be opened (recovery-blocked path); the
    /// supervisor then skips the `dns-refresh-tick` task and the
    /// service runs in cache-only mode (cached IPs eventually expire
    /// and SuffixDomain rules emit zero filters; ExactIp rules are
    /// unaffected).
    pub dns_refresh_orchestrator: Option<Arc<crate::dns_refresh::DnsRefreshOrchestrator>>,
    /// Fired after a DNS-refresh tick that made progress, so the
    /// secondary route table is recomputed for the active user once
    /// freshly-resolved IPs land in the FQDN cache (a domain/zone rule whose
    /// hosts were cold now produces routes). `None` when the route
    /// coordinator isn't available (no WFP/orchestrator). Built by the
    /// wiring layer as a closure over the coordinator + active-SID registry.
    pub route_recompute_hook: Option<RouteRecomputeHook>,
    /// Forgets the link a first contact would route through once its adapter
    /// is gone. `None` where no route coordinator runs.
    pub link_gone_hook: Option<LinkGoneHook>,
    /// The same pass for requests that follow what the observation ticks
    /// learnt: they may wait for a window and share one pass. `None` falls
    /// back to `route_recompute_hook`.
    pub observation_recompute_hook: Option<RouteRecomputeHook>,
    /// Run on graceful service stop to tear down ALL
    /// NRR-owned routes (secondary `/32`s + the mode-A `/2` counter-overlay) so
    /// stopping the service restores pristine networking instead of leaving
    /// stale routes (a later secondary-adapter drop would otherwise black-hole pinned hosts).
    /// Built by the wiring layer as a closure over the coordinator. `None` when
    /// the route path isn't available. Unconditional w.r.t. the rule-scope
    /// setting: both app-driven and service-driven restore networking on stop.
    pub route_teardown_hook: Option<RouteRecomputeHook>,
    /// Resolves the active user's `ExactFqdn` rule
    /// hostnames into the FQDN cache so domain rules produce routes/filters.
    /// `None` when the route path isn't available (no WFP/orchestrator).
    pub rule_hostname_seeder: Option<Arc<crate::rule_hostname_seeder::RuleHostnameSeeder>>,
    /// Returns the routing-active SID (the single active
    /// console user in Free), or `None` when nobody is active. The
    /// rule-hostname seed task keys off this. `None` when the route path
    /// isn't available.
    pub active_routing_sid: Option<ActiveRoutingSidFn>,
    /// Passive DNS-resolution observation source (ETW).
    /// Paired with `dns_observation_consumer`; both `Some` or both `None`.
    /// Drives suffix/zone routing by feeding observed sub-hostnames into
    /// the FQDN cache.
    pub dns_observation_source:
        Option<Arc<dyn nrr_platform_api::dns_observe::DnsObservationSource>>,
    /// Consumer that matches observed resolutions against
    /// active suffix/zone/exact rules and caches the matches.
    pub dns_observation_consumer:
        Option<Arc<crate::dns_observation_consumer::DnsObservationConsumer>>,
    /// Opt-in connection-egress observation
    /// source (WFP net events). Paired with `conn_observation_consumer`; both
    /// `Some` or both `None`. Off by default (diagnostic; privacy-sensitive).
    pub conn_observation_source:
        Option<Arc<dyn nrr_platform_api::conn_observe::ConnectionObservationSource>>,
    /// Consumer that derives each observed
    /// connection's egress interface and emits the trace.
    pub conn_observation_consumer:
        Option<Arc<crate::conn_observation_consumer::ConnectionObservationConsumer>>,
    /// Companion-domain discovery engine. The SAME `Arc` the
    /// DNS-observation consumer feeds and the IPC handlers read, so the slow
    /// proposal tick and the tray see one state. `None` when the observation
    /// path isn't available; the tick is then not spawned.
    pub auto_rules_engine: Option<Arc<crate::auto_rules::AutoRulesEngine>>,
    /// Automatic main-link pass over the parked suggestions, run from the
    /// auto-rules tick when the principal opted in. `None` leaves the check to
    /// the GUI button — the same runner, a different trigger.
    pub auto_rule_probe: Option<crate::service_tasks::AutoProbeWiring>,
    /// Cross-session memory of the destinations an application rule
    /// routes over the additional link. Warm-loaded by the wiring layer before
    /// the first apply; this field only drives the periodic write-back. `None`
    /// when the state DB isn't available; the tick is then not spawned.
    pub app_destination_memory: Option<Arc<crate::app_destination_memory::AppDestinationMemory>>,
    /// Each user's connection history, written back once a minute. `None`
    /// when no trace feeds it; the tick is then not spawned.
    pub conn_history: Option<Arc<crate::conn_history::ConnHistory>>,
    /// External-address notice for the additional link, for the users who
    /// opted in. `None` when the route path or the state database isn't
    /// available; the tick is then not spawned.
    pub secondary_external_address:
        Option<crate::secondary_external_address::ExternalAddressWiring>,
    /// Ends timed pauses. `None` without a pause coordinator; the tick is then
    /// not spawned.
    pub routing_pause_terms: Option<Arc<crate::routing_pause::RoutingPauseTerms>>,
    /// The runtime controller that starts/stops the local DNS resolver on
    /// demand (live re-arm). `run_supervised_runtime`
    /// applies `dns_resolver_mode` to it once tasks are up (arming the
    /// resolver iff the persisted mode is `Resolver`) and calls `stop()` on
    /// shutdown, so an ORDERLY exit restores the NRPT redirect - within a
    /// teardown budget, and only on that path. A kill leaves the redirect
    /// behind; the next boot's `clear_orphan_redirect` is what covers that.
    /// The SAME `Arc` is shared with the service-stability IPC writer, so toggling
    /// enforcement mode in the GUI starts/stops the resolver WITHOUT a restart.
    /// `None` in test profiles / when the platform factory could not be wired.
    pub dns_resolver_controller: Option<Arc<crate::dns_resolver_service::DnsResolverController>>,
    /// The persisted enforcement mode, read when tasks come up and again on
    /// every sign-in: the GUI may have changed it since boot, and a boot
    /// snapshot re-applied on an RDP reconnect would silently undo that.
    pub dns_resolver_mode: EnforcementModeSource,
    /// Push channel so the adapter monitor can notify
    /// subscribed GUIs that the adapter set changed (secondary up/down). The GUI then
    /// auto-refreshes the Interfaces page instead of showing a stale
    /// "available" after the secondary drops. `None` in test profiles / when no bus
    /// is wired (the monitor then just skips the notify).
    pub event_bus: Option<Arc<crate::ipc_handlers::event_bus::EventBus>>,
    /// OS network-change observer. When present,
    /// `run_supervised_runtime` subscribes it (debounced) to the SAME
    /// `route_recompute_hook` so a secondary up/down re-arms routing + kill-switch
    /// within ~500 ms instead of waiting for the 1 s poll / 30 s safety tick.
    /// `None` in test profiles / recovery-blocked path (polling still covers it).
    pub network_change_observer:
        Option<Arc<dyn nrr_platform_api::network_change::NetworkChangeObserver>>,
    /// Fast liveness-probe hook, spawned as the
    /// `secondary-liveness-tick` (~5 s) to probe the bound secondary tunnel and
    /// update the liveness tracker. `None` when the route path isn't available /
    /// in tests. The probe is a no-op while the feature is disabled (window 0).
    pub secondary_liveness_hook: Option<RouteRecomputeHook>,
    /// OS suspend/resume observer. When present, a wake re-drives the route table
    /// through the SAME recompute hook. The neutral gap detector
    /// (`resume-watchdog-tick`) runs regardless, so a platform without an impl
    /// still recovers from sleep — just a few seconds later.
    pub power_event_observer: Option<Arc<dyn nrr_platform_api::power::PowerEventObserver>>,
    /// OS interactive-logon observer. When present, a sign-in re-applies
    /// `dns_resolver_mode` — the arm is gated on a principal existing, so
    /// on a cold boot it is this event that arms Mode B rather than the boot
    /// snapshot. `None` on a platform without an impl; the resolver then arms on
    /// the first later re-arm that finds a user.
    pub logon_session_observer:
        Option<Arc<dyn nrr_platform_api::logon_session::LogonSessionObserver>>,
    /// Drained by the resume watchdog: whoever notices a binding worth
    /// re-resolving (the fail-closed posture heartbeat) sets a flag here instead
    /// of recomputing from inside its own compute. `None` in test profiles.
    pub rebind_requests: Option<Arc<crate::power_resume::RebindRequests>>,
    /// Observation source and store behind application rules: what the program
    /// connects to is what the rule routes. `None` where the platform has no
    /// observation source — application rules then route nothing, which the
    /// lowering already reports as unenforceable.
    pub app_observation: Option<crate::service_tasks::AppObservationWiring>,
    /// Open connections that keep application destinations from ageing out
    /// under a live session. `None` where the platform cannot list them.
    pub live_connection_refresh: Option<crate::service_tasks::LiveConnectionRefreshWiring>,
    /// Observed resolutions feeding the rule-driven cache, applied for every
    /// present principal. `None` where nothing observes DNS.
    pub dns_observation: Option<crate::service_tasks::DnsObservationWiring>,
    /// Everyone whose rules are in force right now, when the platform can name
    /// more than one. Windows has a single console user and leaves this `None`,
    /// falling back to `active_routing_sid`; Linux answers from logind, so a
    /// per-user task covers every logged-in user rather than the first.
    pub present_principals:
        Option<Arc<dyn nrr_platform_api::active_principals::ActivePrincipalSource>>,
    /// Machine-wide network work that waits for a signed-in user (fake-IP
    /// bring-up, the OS DNS-cache seed and flush). Fired by the sign-in event
    /// beside the Mode-B re-arm; `None` runs nothing on sign-in.
    pub sign_in_gate: Option<Arc<crate::logon_rearm::SignInGate>>,
    /// Stops the fake-IP datapath on teardown, so the TUN adapter is closed
    /// by the process that created it rather than found by the next one.
    pub fake_ip_shutdown: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Stops the connection observers on teardown. Their own `Drop` is not
    /// enough: the observation task holds an `Arc` to the source, and a task
    /// the supervisor had to detach never releases it — so the ETW session and
    /// the machine-wide filtering-engine options would outlive the process.
    pub conn_observer_shutdown: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Hands the system DNS back after everything else, whatever the
    /// resolver's own stop did: a stop step that hung kept its redirect to the
    /// listener that is about to die, and on Windows that NRPT rule outlives a
    /// reboot. `true` when nothing of ours is left. `None` where the OS does it
    /// on its own (Linux: `ExecStopPost`).
    pub dns_redirect_release: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// A cheap, idempotent "recompute the active user's routes now" callback.
pub type RouteRecomputeHook = Arc<dyn Fn() + Send + Sync>;

/// One first pass, with an explicit failure independent of periodic retries.
pub type StartupFilterPass = Box<dyn FnOnce() -> Result<(), String> + Send + Sync>;

/// Keep the writer on the service thread. An abandoned writer can rearm
/// filters during teardown. Only the progress reporter runs alongside it.
fn finish_startup_filters(
    controller: &dyn ServiceController,
    liveness: &Arc<crate::task_liveness::TaskLiveness>,
    pass: StartupFilterPass,
) -> Result<(), String> {
    const LIMIT: Duration = crate::task_liveness::DEFAULT_TICK_DEADLINE;
    let watch = liveness.tick_watch(ServiceTaskKind::RouteReconcileSafety, "startup", LIMIT);
    let _tick = watch.tick();
    let start = Instant::now();
    std::thread::scope(|scope| -> Result<(), String> {
        let (done, receiver) = std::sync::mpsc::channel::<()>();
        let reporter = std::thread::Builder::new()
            .name("nrr-start-progress".into())
            .spawn_scoped(scope, move || {
                while matches!(
                    receiver.recv_timeout(Duration::from_secs(5)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) && start.elapsed() < LIMIT
                {
                    controller.report(ServiceRuntimeState::Starting);
                }
            })
            .map_err(|error| error.to_string())?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(pass));
        drop(done);
        reporter
            .join()
            .map_err(|_| "startup progress reporter panicked")?;
        if start.elapsed() >= LIMIT {
            return Err("startup filter pass exceeded its deadline".into());
        }
        result.map_err(|_| "startup filter pass panicked")?
    })
}

/// Told the interface indexes of adapters that stopped carrying traffic.
pub type LinkGoneHook = Arc<dyn Fn(&[u32]) + Send + Sync>;

/// Returns the routing-active SID (Free single-active-user), or `None`.
pub type ActiveRoutingSidFn = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Reads the enforcement mode as persisted right now.
pub type EnforcementModeSource =
    Arc<dyn Fn() -> nrr_domain::enforcement_mode::EnforcementMode + Send + Sync>;

// ── Failure sink ─────────────────────────────────────────────────────────────

/// `TaskFailureSink` impl that turns task failures into health records.
///
/// A task gone for good — retired, or ended outside a stop — lands where
/// [`ServiceTaskKind::health`] says. An `Optional` task between a failure and
/// its restart holds `BackgroundTasks` at `Degraded`, naming every task that is
/// down, until each has ticked again. `Recoverable` restarts stay out of the
/// roll-up: they are brief and bounded, and exhausting them ends in retirement.
struct HealthFailureSink {
    health: Arc<HealthAggregator>,
    /// Tasks currently not running → why.
    down: Mutex<BTreeMap<String, String>>,
    /// Tasks gone for good that report on a component of their own → what they
    /// said. Kept apart from the component's other writers so a task that comes
    /// back takes back only its own verdict.
    retired: Mutex<BTreeMap<String, RetiredVerdict>>,
}

/// The aggregator voice of tasks that ended and may yet return.
const RETIRED_SOURCE: &str = "task-retired";

type RetiredVerdict = (HealthComponent, ServiceHealthSeverity, String);

impl HealthFailureSink {
    fn new(health: Arc<HealthAggregator>) -> Self {
        Self {
            health,
            down: Mutex::new(BTreeMap::new()),
            retired: Mutex::new(BTreeMap::new()),
        }
    }

    /// Say the worst of what retired tasks hold on `component`, or nothing.
    fn publish_retired(
        &self,
        retired: &BTreeMap<String, RetiredVerdict>,
        component: HealthComponent,
    ) {
        let worst = retired
            .values()
            .filter(|(c, _, _)| *c == component)
            .max_by_key(|(_, severity, _)| *severity);
        match worst {
            Some((_, severity, message)) => {
                self.health
                    .record_as(RETIRED_SOURCE, component, *severity, message.clone());
            }
            None => self.health.clear_as(RETIRED_SOURCE, component),
        }
    }

    fn record_background(&self, down: &BTreeMap<String, String>) {
        if down.is_empty() {
            self.health.record(
                HealthComponent::BackgroundTasks,
                ServiceHealthSeverity::Ok,
                "all background tasks running",
            );
            return;
        }
        let names: Vec<String> = down
            .iter()
            .map(|(task, why)| format!("'{task}' ({why})"))
            .collect();
        self.health.record(
            HealthComponent::BackgroundTasks,
            ServiceHealthSeverity::Degraded,
            format!("not running: {}", names.join(", ")),
        );
    }

    /// A task that will not run again. An id the registry does not know still
    /// shows, under `BackgroundTasks`: invisible must be a decision.
    fn task_gone(&self, id: &TaskId, why: String) {
        match ServiceTaskKind::from_id(id.0.as_str()).map(ServiceTaskKind::health) {
            Some(TaskHealth::Invisible(_)) => {}
            Some(TaskHealth::Reports {
                component: HealthComponent::BackgroundTasks,
                ..
            })
            | None => {
                let mut down = self.down.lock().unwrap_or_else(|p| p.into_inner());
                down.insert(id.0.clone(), why);
                self.record_background(&down);
            }
            Some(TaskHealth::Reports {
                component,
                severity,
            }) => {
                let mut retired = self.retired.lock().unwrap_or_else(|p| p.into_inner());
                retired.insert(
                    id.0.clone(),
                    (component, severity, format!("task '{}' {why}", id.0)),
                );
                self.publish_retired(&retired, component);
            }
        }
    }
}

impl TaskFailureSink for HealthFailureSink {
    fn task_failed(&self, id: &TaskId, class: TaskClass, attempt: u8, message: &str) {
        tracing::warn!(
            target: "nrr::supervisor",
            msg_key = "supervised-task-failed",
            task = id.0.as_str(),
            attempt = attempt as u32,
            class = ?class,
            error = %message,
            "task failed",
        );
    }

    fn task_restart_scheduled(
        &self,
        id: &TaskId,
        class: TaskClass,
        attempt: u8,
        delay: Duration,
        message: &str,
    ) {
        tracing::warn!(
            target: "nrr::supervisor",
            msg_key = "supervised-task-restart-scheduled",
            task = id.0.as_str(),
            attempt = attempt as u32,
            delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "task restarts after backoff",
        );
        if class != TaskClass::Optional {
            return;
        }
        let mut down = self.down.lock().unwrap_or_else(|p| p.into_inner());
        down.insert(id.0.clone(), format!("restart pending: {message}"));
        self.record_background(&down);
    }

    fn task_recovered(&self, id: &TaskId, class: TaskClass) {
        tracing::info!(
            target: "nrr::supervisor",
            msg_key = "supervised-task-recovered",
            task = id.0.as_str(),
            "task running again after restart",
        );
        if class == TaskClass::Critical {
            return;
        }
        let mut down = self.down.lock().unwrap_or_else(|p| p.into_inner());
        if down.remove(&id.0).is_some() {
            self.record_background(&down);
        }
        drop(down);
        let mut retired = self.retired.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((component, _, _)) = retired.remove(&id.0) {
            self.publish_retired(&retired, component);
        }
    }

    fn task_terminated_fatal(&self, id: &TaskId, message: &str) {
        tracing::error!(
            target: "nrr::supervisor",
            msg_key = "supervised-task-retired-fatal",
            task = id.0.as_str(),
            error = %message,
            "task retired fatally",
        );
        self.task_gone(id, format!("retired: {message}"));
    }

    fn task_exited(&self, id: &TaskId, class: TaskClass) {
        tracing::error!(
            target: "nrr::supervisor",
            msg_key = "supervised-task-exited",
            task = id.0.as_str(),
            class = ?class,
            "task ended while the service runs",
        );
        self.task_gone(id, "ended while the service runs".to_owned());
    }
}

// ── Entry point ──────────────────────────────────────────────────────────────

/// Run the production service body with full supervisor wiring.
///
/// State sequence on the happy path:
/// `Starting → Running → … → Stopping → Stopped`.
///
/// On bootstrap-blocked path:
/// `Starting → RecoveryRequired → Stopping → Stopped`.
pub fn run_supervised_runtime(
    controller: &dyn ServiceController,
    stop: &StopToken,
    artifacts: BootstrapArtifacts,
    mut deps: SupervisedRuntimeDeps,
) {
    // A second runtime in the same process (tests, console restart) must not be
    // born already tearing down.
    crate::lifecycle::clear_teardown();
    STOP_OVERRAN.store(false, Ordering::SeqCst);
    controller.report(ServiceRuntimeState::Starting);

    let blocked = !artifacts.is_ready_to_run();

    // Health aggregator: SHARED with the IPC handler — `deps.health`
    // is the same `Arc` that `IpcHandlerDeps::health` was built with in
    // `runtime_deps::build_supervised_runtime_deps`. Constructing a
    // second aggregator here would break `ServiceHealthGet` (IPC would
    // serve a different, never-cleared aggregator).
    let health = Arc::clone(&deps.health);
    let liveness = match deps.liveness.clone() {
        Some(liveness) => liveness,
        None => Arc::new(crate::task_liveness::TaskLiveness::new(Arc::clone(&health))),
    };
    health.record_bootstrap(&artifacts.report);
    if let Some(load) = &artifacts.policy_load {
        health.record_policy(load);
    }

    // Supervisor: the failure sink translates task retirements into
    // health records, so a fatal task surfaces in the GUI snapshot.
    let sink: Arc<dyn TaskFailureSink> = Arc::new(HealthFailureSink::new(Arc::clone(&health)));
    let supervisor =
        ServiceSupervisor::new(stop.clone(), sink).with_liveness(Arc::clone(&liveness));

    // Mode B (live re-arm): the DNS resolver runs on its own thread (binds
    // `:53`, blocking-serves), owned by a shared controller so the
    // enforcement-mode setting can start/stop it live. Applied below once
    // tasks are up (never in the recovery-blocked path) and stopped+joined on
    // shutdown so the NRPT redirect + DNS restore complete before the service
    // exits (a dead `:53` must never outlive the service).
    let resolver_controller = deps.dns_resolver_controller.clone();
    // Holds the active network-change subscription + debounce thread;
    // dropped in the Stopping phase (cancels the OS callbacks and stops
    // the debounce thread before the rest of teardown).
    let mut network_rearm: Option<crate::network_rearm::NetworkChangeRearm> = None;
    // Same lifetime as `network_rearm`: dropped in the Stopping phase.
    let mut power_rearm: Option<crate::power_resume::PowerResumeRearm> = None;
    // Same lifetime again: dropped in the Stopping phase.
    let mut logon_rearm: Option<crate::logon_rearm::LogonSessionRearm> = None;

    if blocked {
        // Bootstrap reported Blocking: nothing enforces and nothing is torn
        // down, but the reason has to reach a client. A listener that stays
        // down reads as "service unavailable", the one state nobody can act
        // on; the router refuses everything but reads while this is set.
        crate::lifecycle::mark_recovery_required();
        let reason = artifacts
            .report
            .blocking_reason()
            .unwrap_or_else(|| "start blocked for an unrecorded reason".to_string());
        tracing::error!(
            target: "nrr::lifecycle",
            msg_key = "supervised-start-blocked",
            reason = %reason,
            "start blocked — recovery required; reads are answered, nothing is applied or removed",
        );
        health.record(
            HealthComponent::Policy,
            ServiceHealthSeverity::Blocking,
            reason,
        );
        health.clear_lifecycle_override();
        controller.report(ServiceRuntimeState::RecoveryRequired);
        spawn_health_and_ipc_tasks(
            &supervisor,
            &deps,
            Arc::clone(&health),
            Arc::clone(&liveness),
        );
    } else if let Some(reason) = deps
        .startup_filter_pass
        .take()
        .and_then(|pass| finish_startup_filters(controller, &liveness, pass).err())
    {
        // The failed start owns its observers and DNS redirect, but must
        // leave inherited routes and guards for recovery by the next pass.
        tracing::error!(target: "nrr::lifecycle", %reason, "startup filter pass failed");
        health.record(
            HealthComponent::Apply,
            ServiceHealthSeverity::Blocking,
            reason,
        );
        deps.route_teardown_hook = None;
        controller.startup_failed();
        stop.request_stop();
    } else {
        // Mode B (live re-arm): arm the local DNS resolver to the persisted boot
        // mode BEFORE the IPC accept loop comes up, so a `set(enforcement_mode)`
        // arriving during startup can never be clobbered by this stale boot
        // snapshot (the controller is idempotent + Arc-shared with the writer).
        // In the recovery-blocked path this never runs, so a half-functional
        // service never redirects system DNS. Idempotent → a no-op in Reactive.
        if let Some(controller) = resolver_controller.as_ref() {
            let resolver_boot_mode = (deps.dns_resolver_mode)();
            // Log the boot enforcement mode unconditionally: without this the
            // NDJSON gives no way to tell which mode the service is actually
            // running (a GUI/service mode mismatch is otherwise invisible).
            tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "supervised-enforcement-mode-at-boot",
                boot_mode = resolver_boot_mode.as_slug(),
                "enforcement mode at service boot",
            );
            let outcome = controller.apply_observed(resolver_boot_mode);
            tracing::debug!(target: "nrr::dns-resolver", outcome = ?outcome, "DNS boot apply returned");
        }
        spawn_production_tasks(
            &supervisor,
            &deps,
            Arc::clone(&health),
            Arc::clone(&liveness),
        );
        // Clear the
        // `Starting` lifecycle override on the HealthAggregator so
        // `ServiceHealthGet` over IPC reports `running` once tasks are
        // up. Without this `lifecycle_override` stays `Some(Starting)`
        // forever and the GUI's Diagnostics card displays "Service
        // unavailable" while everything is actually fine.
        health.clear_lifecycle_override();
        // Worst severity defaults to `Unknown` (last in the enum) when
        // no component has reported yet — and the derived-state mapping treats
        // `Unknown -> Starting`. Seed each production component so the snapshot
        // reflects "Running" the instant `clear_lifecycle_override` removes the
        // Starting override. Seed, not record: bootstrap degradation and any
        // `Blocking` a task already reported are verdicts, and `Diagnostics` is
        // never written again after them.
        for component in [
            crate::health::HealthComponent::Ipc,
            crate::health::HealthComponent::Adapters,
            crate::health::HealthComponent::Diagnostics,
        ] {
            health.record_initial(component, ServiceHealthSeverity::Ok, "task spawned");
        }
        controller.report(ServiceRuntimeState::Running);
        spawn_optional_tasks(&supervisor, &deps);
        // Owned by its task: it remembers the database version it last saw.
        if let Some(watch) = deps.revision_watch.take() {
            if let Err(e) = supervisor.spawn(crate::service_tasks::build_revision_watch_task(watch))
            {
                tracing::warn!(
                    target: "nrr::supervisor",
                    error = %e,
                    "spawn revision-integrity-watch failed",
                );
            }
        }

        // An OS network change re-reads the adapters and re-arms routing within
        // the debounce instead of the poll / safety tick. Best-effort: a failed
        // registration leaves the monitor reading every tick. Dropped in the
        // Stopping phase.
        if let Some(observer) = deps.network_change_observer.as_ref() {
            let monitor = Arc::clone(&deps.adapter_monitor);
            let hook = deps.route_recompute_hook.clone();
            let revive = supervisor.revive_signal();
            let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                monitor.note_os_change();
                revive.revive();
                if let Some(hook) = &hook {
                    hook();
                }
            });
            match crate::network_rearm::NetworkChangeRearm::start_observed(
                observer.as_ref(),
                on_change,
                crate::network_rearm::NETWORK_CHANGE_DEBOUNCE,
                Some(Arc::clone(&liveness)),
            ) {
                Ok(rearm) => {
                    deps.adapter_monitor.change_feed_live();
                    tracing::info!(
                        target: "nrr::route-coordinator",
                        msg_key = "supervised-network-change-observer-active",
                        "network-change observer active — event-driven re-arm on interface/route changes",
                    );
                    network_rearm = Some(rearm);
                }
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::route-coordinator",
                        msg_key = "supervised-network-change-observer-register-failed",
                        error = %e,
                        "network-change observer registration failed; relying on the 1s/30s polling fallback",
                    );
                }
            }
        }

        // Prompt half of the resume re-arm; the watchdog tick is the half that
        // needs no OS support and catches what the notification missed.
        if let (Some(observer), Some(hook)) = (
            deps.power_event_observer.as_ref(),
            deps.route_recompute_hook.as_ref(),
        ) {
            // Shares the wake latch with the clock-gap watchdog: one wake, one re-arm.
            match crate::power_resume::PowerResumeRearm::start_deduped(
                observer.as_ref(),
                resume_hook(
                    &supervisor,
                    Arc::clone(hook),
                    &deps.adapter_monitor,
                    deps.rebind_requests.clone(),
                ),
                crate::power_resume::RESUME_DEBOUNCE,
                Some(Arc::clone(&liveness)),
                deps.rebind_requests.clone(),
            ) {
                Ok(rearm) => {
                    tracing::info!(
                        target: "nrr::route-coordinator",
                        msg_key = "supervised-power-event-observer-active",
                        "power-event observer active — re-arm on resume from sleep",
                    );
                    power_rearm = Some(rearm);
                }
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::route-coordinator",
                        msg_key = "supervised-power-event-observer-register-failed",
                        error = %e,
                        "power-event observer registration failed; relying on the resume watchdog",
                    );
                }
            }
        }

        // What actually arms Mode B on a cold boot: the resolver refuses to arm
        // while no one is signed in (no principal, hence no rules), so the boot
        // apply above is a deliberate no-op until this fires. The gate's work
        // waits for the same reason: it changes the machine's network for a
        // user who is not there yet, inside the OS's own sign-in phase.
        if let Some(observer) = deps.logon_session_observer.as_ref() {
            // A user who signs in with no tray is served from this pass rather
            // than the periodic one; a sign-out drops the leaver past the grace.
            let route_pass =
                deps.route_recompute_hook
                    .clone()
                    .map(|hook| crate::logon_rearm::LogonRoutePass {
                        hook,
                        arrival_window: crate::logon_rearm::LOGON_ROUTE_DEBOUNCE,
                        departure_window: crate::logon_rearm::LOGOFF_ROUTE_DEBOUNCE,
                    });
            match crate::logon_rearm::LogonSessionRearm::start_with_routes_observed(
                observer.as_ref(),
                on_signed_in(
                    resolver_controller.clone(),
                    Arc::clone(&deps.dns_resolver_mode),
                    deps.sign_in_gate.clone(),
                ),
                crate::logon_rearm::LOGON_DEBOUNCE,
                route_pass,
                Some(Arc::clone(&liveness)),
            ) {
                Ok(rearm) => {
                    tracing::info!(
                        target: "nrr::dns-resolver",
                        msg_key = "supervised-logon-observer-active",
                        "logon observer active — Mode B arms on sign-in, not during the logon phase",
                    );
                    logon_rearm = Some(rearm);
                    // A sign-in between the boot apply and this subscription
                    // was reported to nobody.
                    if let Some(controller) = resolver_controller.as_ref() {
                        let outcome = controller.arm_if_signed_in_observed();
                        tracing::debug!(target: "nrr::dns-resolver", outcome = ?outcome, "DNS sign-in arm returned");
                    }
                    if let Some(gate) = deps.sign_in_gate.as_ref() {
                        gate.fire_if_signed_in();
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::dns-resolver",
                        msg_key = "supervised-logon-observer-register-failed",
                        error = %e,
                        "logon observer registration failed; Mode B will arm on a later re-arm instead",
                    );
                    if let Some(controller) = resolver_controller.as_ref() {
                        controller.poll_for_sign_in();
                    }
                    if let Some(gate) = deps.sign_in_gate.as_ref() {
                        crate::logon_rearm::SignInGate::poll_until_fired(
                            Arc::clone(gate),
                            stop.clone(),
                            crate::logon_rearm::SIGN_IN_POLL_EVERY,
                        );
                    }
                }
            }
        } else {
            // No sign-in event on this platform: the watchdog and the gate ask.
            if let Some(controller) = resolver_controller.as_ref() {
                controller.poll_for_sign_in();
            }
            if let Some(gate) = deps.sign_in_gate.as_ref() {
                crate::logon_rearm::SignInGate::poll_until_fired(
                    Arc::clone(gate),
                    stop.clone(),
                    crate::logon_rearm::SIGN_IN_POLL_EVERY,
                );
            }
        }
    }

    // Cooperative wait. The supervisor's tasks honour the same stop
    // token; flipping it via SCM Stop / Ctrl+C / shutdown wakes every
    // sleeping task at once.
    while !stop.wait_for(Duration::from_secs(3600)) {}

    let teardown_began = Instant::now();
    // Latch BEFORE anything is stripped: workers that never got a stop-token
    // clone (fake-IP watchdog, network-change re-arm) would otherwise re-install
    // routes and WFP filters behind the teardown, and those outlive the process.
    // The reason travels with the latch: the hooks plan a machine shutdown
    // differently from a service stop.
    let stop_reason = stop
        .stop_reason()
        .unwrap_or(crate::lifecycle_matrix::StopReason::ServiceStop);
    crate::lifecycle::begin_teardown_for(stop_reason);
    tracing::info!(
        target: "nrr::lifecycle",
        msg_key = "supervised-stop-requested-teardown-begins",
        reason = ?stop_reason,
        "stop requested — teardown begins",
    );
    controller.report(ServiceRuntimeState::Stopping);

    // SCM reads a rising checkpoint as progress; reporting `Stopping` once and
    // then parking in a blocking OS call is what makes a slow stop read as a
    // wedged one. Keep reporting while teardown runs, up to the hard limit.
    let teardown_done = AtomicBool::new(false);
    let mut overran = false;
    std::thread::scope(|scope| {
        let progress = scope.spawn(|| {
            report_stop_progress(
                controller,
                &teardown_done,
                STOP_PROGRESS_TICK,
                STOP_PROGRESS_POLL,
                STOP_HARD_LIMIT,
            )
        });

        // Mode B (live re-arm): terminally shut the resolver down FIRST, so its serve
        // loop exits, the NRPT redirect is restored, and `:53` is released before the
        // rest of teardown. `shutdown()` flips the flag, JOINs, AND latches the
        // controller `disarmed` — so an IPC `set(enforcement_mode=Resolver)` still
        // in flight during teardown (the writer calls `apply` after dropping the DB
        // lock, and IPC workers are not drained until `supervisor.shutdown()` below)
        // can NEVER re-arm the resolver after this point. Without the latch that
        // re-arm would spawn a fresh resolver whose NRPT redirect + `:53` bind
        // outlive the process, leaving the OS DNS pointed at a dead listener until
        // the next boot's `clear_orphan_redirect`. Idempotent for an already-stopped
        // resolver (Reactive / never armed).
        if let Some(resolver) = resolver_controller.clone() {
            teardown_step("dns-resolver-stop", RESOLVER_STOP_BUDGET, move || {
                let outcome = resolver.shutdown_observed();
                tracing::debug!(target: "nrr::dns-resolver", outcome = ?outcome, "DNS shutdown returned");
            });
        }
        // The TUN adapter is closed by the process that created it; left open,
        // the driver keeps a dead device that the next start has to find and
        // delete first.
        if let Some(shutdown) = deps.fake_ip_shutdown.clone() {
            teardown_step("fake-ip-stop", RESOLVER_STOP_BUDGET, move || shutdown());
        }
        // Stop the observers before the tasks are drained: an observation tick
        // that is mid-drain finishes against a source that is already
        // unsubscribed, which is harmless, while the reverse leaves a kernel
        // trace session and the machine-wide net-event options behind.
        if let Some(shutdown) = deps.conn_observer_shutdown.clone() {
            teardown_step("conn-observer-stop", CONN_OBSERVER_STOP_BUDGET, move || {
                shutdown()
            });
        }
        // stop the network-change observer next: its guard
        // cancels the OS notifications (blocking until any in-flight callback
        // returns) and stops the debounce thread, so no re-arm fires mid-teardown.
        // The latch above already stopped it from enforcing, so a straggler that
        // outlives the budget can only finish, never re-apply.
        if let Some(rearm) = network_rearm.take() {
            teardown_step("network-rearm-stop", REARM_STOP_BUDGET, move || drop(rearm));
        }
        if let Some(rearm) = power_rearm.take() {
            teardown_step("power-rearm-stop", REARM_STOP_BUDGET, move || drop(rearm));
        }
        if let Some(rearm) = logon_rearm.take() {
            teardown_step("logon-rearm-stop", REARM_STOP_BUDGET, move || drop(rearm));
        }

        let drain_began = Instant::now();
        tracing::info!(
            target: "nrr::lifecycle",
            msg_key = "supervised-teardown-step-entered",
            step = "supervisor-drain",
            "teardown step entered",
        );
        let report = supervisor.shutdown();
        let drain_ms = drain_began.elapsed().as_millis() as u64;
        if report.timed_out() {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-supervisor-shutdown-timed-out",
                total = report.total as u32,
                clean = report.clean as u32,
                detached = %report.detached.join(", "),
                elapsed_ms = drain_ms,
                "supervisor shutdown timed out — some tasks were detached",
            );
        } else {
            tracing::info!(
                target: "nrr::supervisor",
                msg_key = "supervised-supervisor-shutdown-clean",
                total = report.total as u32,
                clean = report.clean as u32,
                elapsed_ms = drain_ms,
                "supervisor drained cleanly",
            );
        }
        // Now that the supervisor's tasks (which could re-add routes) have
        // stopped, the hook runs the stop plan for `teardown_reason()`: routes
        // first, filters last under `FILTER_TEARDOWN_DEADLINE`, nothing at all
        // on a machine shutdown. A crash skips this; the next start adopts or
        // strips what was left.
        if let Some(teardown) = deps.route_teardown_hook.as_ref() {
            let budget = STOP_HARD_LIMIT
                .saturating_sub(teardown_began.elapsed())
                .max(ROUTE_TEARDOWN_FLOOR);
            if !run_route_teardown(teardown, budget) {
                overran = true;
            }
        }
        // Last on the network, still before `Stopped`: names must work once
        // the resolver is gone.
        if let Some(release) = deps.dns_redirect_release.as_ref() {
            if !release() {
                tracing::warn!(
                    target: "nrr::lifecycle",
                    msg_key = "supervised-stop-dns-release-incomplete",
                    "the system DNS could not all be handed back at stop; the next start retries",
                );
            }
        }
        // After the filters: a stop that runs short of time spends it on the
        // network, not on history.
        flush_conn_history_at_stop(deps.conn_history.as_ref());

        teardown_done.store(true, Ordering::Relaxed);
        if progress.join().unwrap_or(false) {
            overran = true;
        }
    });
    if overran {
        STOP_OVERRAN.store(true, Ordering::SeqCst);
    }

    // Before `Stopped`: once SCM sees it the process may be killed at any moment,
    // and a mark written afterwards is lost.
    crate::crash_series::end_run(&artifacts.topology.data_dir);
    controller.report(ServiceRuntimeState::Stopped);
    crate::lifecycle::clear_recovery_required();
    tracing::info!(
        target: "nrr::lifecycle",
        msg_key = "supervised-teardown-complete",
        elapsed_ms = teardown_began.elapsed().as_millis() as u64,
        "teardown complete — service stopped",
    );

    // Keep `artifacts` alive until the very end so any background ports
    // (e.g. `Arc<LogWriter>` shared with the global tracing subscriber
    // installed by `install_ndjson_tracing`) outlive every task.
    drop(artifacts);
}

/// The sign-in re-arm. The mode is read at fire time: a sign-in also means an
/// RDP reconnect or a second user, long after the GUI may have changed it.
fn on_signed_in(
    controller: Option<Arc<crate::dns_resolver_service::DnsResolverController>>,
    mode: EnforcementModeSource,
    gate: Option<Arc<crate::logon_rearm::SignInGate>>,
) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        if let Some(controller) = controller.as_ref() {
            let epoch = controller.mode_epoch();
            let mode = mode();
            tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "supervised-signed-in-apply-enforcement-mode",
                mode = mode.as_slug(),
                "user signed in — rechecking the persisted enforcement mode",
            );
            let outcome = controller.apply_mode_snapshot(epoch, mode);
            let pending = if outcome.is_none() {
                controller.arm_if_signed_in_observed()
            } else {
                None
            };
            tracing::debug!(target: "nrr::dns-resolver", accepted = outcome.is_some(), outcome = ?outcome,
                pending = ?pending, "DNS sign-in mode check returned");
        }
        if let Some(gate) = gate.as_ref() {
            gate.fire();
        }
    })
}

/// The pass hook for the observation ticks: the gathering one when wired.
fn observation_hook(deps: &SupervisedRuntimeDeps) -> Option<RouteRecomputeHook> {
    deps.observation_recompute_hook
        .clone()
        .or_else(|| deps.route_recompute_hook.clone())
}

/// Everyone whose rules are in force, from whichever source this platform has.
///
/// Prefers the multi-user source: a machine that can name several logged-in
/// users must not have their rules seeded for the first one only. Falls back to
/// the single console user, and yields `None` when neither is wired — there is
/// then nobody to act for, which is different from "nobody is logged in".
fn present_principals_fn(
    deps: &SupervisedRuntimeDeps,
) -> Option<crate::service_tasks::PresentPrincipalsFn> {
    if let Some(source) = deps.present_principals.as_ref() {
        let source = Arc::clone(source);
        return Some(Arc::new(move || match source.active_principals() {
            Ok(principals) => principals
                .iter()
                .map(|p| p.as_stored().to_owned())
                .collect(),
            // "Could not ask" is not "nobody is here": acting on an empty list
            // would silently skip a pass for everyone.
            Err(e) => {
                tracing::debug!(
                    target: "nrr::supervisor",
                    error = %e,
                    "could not determine who is present; this pass acts for nobody",
                );
                Vec::new()
            }
        }));
    }
    let active = deps.active_routing_sid.as_ref()?;
    let active = Arc::clone(active);
    Some(Arc::new(move || active().into_iter().collect()))
}

/// Spawn the production task set in the documented startup order:
/// adapter-monitor → health-aggregator → ipc-accept + watcher.
/// Each `spawn` failure is logged via `tracing::error` and the matching
/// health component is set to `Blocking` — but we keep going, because a
/// failed-to-spawn task is not worse than a healthy task that retires
/// later.
/// `hook`, also retrying retired tasks: a wake or a rebind is the likeliest
/// thing to have cleared what retired them.
fn reviving(
    supervisor: &ServiceSupervisor,
    hook: Arc<dyn Fn() + Send + Sync>,
) -> Arc<dyn Fn() + Send + Sync> {
    let revive = supervisor.revive_signal();
    Arc::new(move || {
        revive.revive();
        hook();
    })
}

/// What a wake does, whichever source saw it: the network readings cached
/// before the sleep are dropped and the pass runs in full, the adapter monitor
/// re-reads at once — its state is from before the sleep, and the changes it
/// finds reach the consumers of any other change — and the re-arm runs.
fn resume_hook(
    supervisor: &ServiceSupervisor,
    hook: Arc<dyn Fn() + Send + Sync>,
    monitor: &Arc<nrr_platform_api::AdapterMonitor>,
    requests: Option<Arc<crate::power_resume::RebindRequests>>,
) -> Arc<dyn Fn() + Send + Sync> {
    let monitor = Arc::clone(monitor);
    let rearm = reviving(supervisor, hook);
    Arc::new(move || {
        if let Some(requests) = &requests {
            requests.refresh_for_wake();
        }
        monitor.request_refresh();
        rearm();
    })
}

fn spawn_production_tasks(
    supervisor: &ServiceSupervisor,
    deps: &SupervisedRuntimeDeps,
    health: Arc<HealthAggregator>,
    liveness: Arc<crate::task_liveness::TaskLiveness>,
) {
    // 1. adapter-monitor-tick — foundation for health checks.
    if let Err(e) = supervisor.spawn(build_adapter_monitor_task(
        Arc::clone(&deps.adapter_monitor),
        Arc::clone(&health),
        deps.route_recompute_hook.clone(),
        deps.link_gone_hook.clone(),
        deps.event_bus.clone(),
    )) {
        tracing::error!(
            target: "nrr::supervisor",
            msg_key = "supervised-spawn-adapter-monitor-failed",
            error = %e,
            "spawn adapter-monitor failed",
        );
        health.record(
            HealthComponent::Adapters,
            ServiceHealthSeverity::Blocking,
            format!("spawn adapter-monitor failed: {e}"),
        );
    }

    // 1b. route-reconcile-safety-tick — periodic idempotent re-drive that
    // catches drift the availability-edge monitor can't see: a secondary
    // that re-IPs while staying `Available`, or a baseline change applied
    // with no tray under service-driven scope. Only when the route path
    // exists (coordinator present → hook is Some).
    if let Some(hook) = deps.route_recompute_hook.clone() {
        if let Err(e) = supervisor.spawn(build_route_reconcile_safety_task(hook)) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-route-reconcile-safety-failed",
                error = %e,
                "spawn route-reconcile-safety failed",
            );
        }
    }

    // 1c. secondary-liveness-tick — fast active-probe of the bound secondary
    // tunnel; a no-op while the feature is disabled (window 0).
    if let Some(hook) = deps.secondary_liveness_hook.clone() {
        if let Err(e) = supervisor.spawn(build_secondary_liveness_task(hook)) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-secondary-liveness-failed",
                error = %e,
                "spawn secondary-liveness failed",
            );
        }
    }

    // 1d. resume-watchdog-tick — a wake leaves the binding resolved against a
    // network that is gone, and no event reports it (the OS notifications fired
    // while we were asleep). Also drains the rebind requests a long fail-closed
    // posture raises.
    if let (Some(hook), Some(requests)) = (
        deps.route_recompute_hook.clone(),
        deps.rebind_requests.clone(),
    ) {
        let on_wake = resume_hook(
            supervisor,
            Arc::clone(&hook),
            &deps.adapter_monitor,
            Some(Arc::clone(&requests)),
        );
        if let Err(e) = supervisor.spawn(crate::power_resume::build_resume_watchdog_task(
            requests,
            reviving(supervisor, hook),
            on_wake,
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-resume-watchdog-failed",
                error = %e,
                "spawn resume-watchdog failed",
            );
        }
    }

    // 1e. app-observation-tick — the destinations application rules route, learnt
    // from the connections the programs actually make.
    if let Some(wiring) = deps.app_observation.clone() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_app_observation_task(
            wiring,
            observation_hook(deps),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-app-observation-failed",
                error = %e,
                "spawn app-observation failed",
            );
        }
    }

    // 1e'. live-connection-refresh-tick — destinations a program still holds a
    // connection to stay routed past the freshness window.
    if let Some(wiring) = deps.live_connection_refresh.clone() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_live_connection_refresh_task(
            wiring,
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-live-connection-refresh-failed",
                error = %e,
                "spawn live-connection-refresh failed",
            );
        }
    }

    // 1f. dns-observation-tick — the addresses behind the names domain rules
    // are written in.
    if let Some(wiring) = deps.dns_observation.clone() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_dns_observation_task(wiring)) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-dns-observation-failed",
                error = %e,
                "spawn dns-observation failed",
            );
        }
    }

    spawn_health_and_ipc_tasks(supervisor, deps, health, liveness);
}

/// The two tasks a blocked start still needs: a fresh health snapshot and a
/// listener to serve it over.
fn spawn_health_and_ipc_tasks(
    supervisor: &ServiceSupervisor,
    deps: &SupervisedRuntimeDeps,
    health: Arc<HealthAggregator>,
    liveness: Arc<crate::task_liveness::TaskLiveness>,
) {
    // 2. health-aggregator-tick — keeps snapshot fresh.
    if let Err(e) = supervisor.spawn(build_health_aggregator_task(
        Arc::clone(&health),
        Some(liveness),
    )) {
        tracing::error!(
            target: "nrr::supervisor",
            msg_key = "supervised-spawn-health-aggregator-failed",
            error = %e,
            "spawn health-aggregator failed",
        );
        // No dedicated health component for this task — log only.
    }

    // 3. ipc-accept-loop + ipc-shutdown-watcher — LAST critical pair.
    match build_ipc_accept_task_bundle(
        Arc::clone(&deps.ipc_server),
        Arc::clone(&health),
        &deps.stability,
    ) {
        Ok(bundle) => {
            if let Err(e) = supervisor.spawn(bundle.accept) {
                tracing::error!(
                    target: "nrr::supervisor",
                    msg_key = "supervised-spawn-ipc-accept-loop-failed",
                    error = %e,
                    "spawn ipc-accept-loop failed",
                );
                health.record(
                    HealthComponent::Ipc,
                    ServiceHealthSeverity::Blocking,
                    format!("spawn ipc-accept-loop failed: {e}"),
                );
            }
            if let Err(e) = supervisor.spawn(bundle.shutdown_watcher) {
                tracing::error!(
                    target: "nrr::supervisor",
                    msg_key = "supervised-spawn-ipc-shutdown-watcher-failed",
                    error = %e,
                    "spawn ipc-shutdown-watcher failed",
                );
            }
        }
        Err(e) => {
            tracing::error!(
                target: "nrr::supervisor",
                msg_key = "supervised-ipc-bind-failed",
                error = %e,
                "ipc bind failed",
            );
            health.record(
                HealthComponent::Ipc,
                ServiceHealthSeverity::Blocking,
                format!("ipc bind failed: {e}"),
            );
        }
    }
}

/// Optional housekeeping tasks — spawn only after `Running` is reported
/// so a transient cleanup-task spawn failure never delays the SCM
/// `Running` transition.
fn spawn_optional_tasks(supervisor: &ServiceSupervisor, deps: &SupervisedRuntimeDeps) {
    // 1. operation-results-gc.
    if let Err(e) = supervisor.spawn(build_operation_results_gc_task(
        Arc::clone(&deps.operation_results),
        deps.mutation_tokens.clone(),
    )) {
        tracing::warn!(
            target: "nrr::supervisor",
            msg_key = "supervised-spawn-operation-results-gc-failed",
            error = %e,
            "spawn operation-results-gc failed",
        );
    }

    // 2. diagnostics-cleanup. PathBuf and policy are owned-by-task,
    // so clone out of `deps` (which we hold by reference here so the
    // caller can introspect it after run_supervised_runtime returns).
    if let Err(e) = supervisor.spawn(build_diagnostics_cleanup_task(
        deps.logs_dir.clone(),
        deps.log_retention.clone(),
        deps.cleanup_scope.clone(),
    )) {
        tracing::warn!(
            target: "nrr::supervisor",
            msg_key = "supervised-spawn-diagnostics-cleanup-failed",
            error = %e,
            "spawn diagnostics-cleanup failed",
        );
    }

    // 2b. diagnostics-audit-cleanup. Separate task — prunes `nrr_audit_*`
    // NDJSON by the service-side audit retention policy (never user-triggered).
    if let Err(e) = supervisor.spawn(build_diagnostics_audit_cleanup_task(
        deps.audit_dir.clone(),
        deps.audit_retention.clone(),
    )) {
        tracing::warn!(
            target: "nrr::supervisor",
            msg_key = "supervised-spawn-diagnostics-audit-cleanup-failed",
            error = %e,
            "spawn diagnostics-audit-cleanup failed",
        );
    }

    // 3. revisions-retention-prune. Skipped when the state DB connection
    // wasn't opened (test profiles that disable retention enforcement, or
    // recovery-blocked bootstrap).
    if let Some(conn) = deps.state_db_conn.as_ref() {
        if let Err(e) = supervisor.spawn(build_revisions_retention_task(Arc::clone(conn))) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-revisions-retention-prune-failed",
                error = %e,
                "spawn revisions-retention-prune failed",
            );
        }
    }

    // 3-bis. storage-wal-checkpoint. Same cadence as the pruners above: the
    // cache is swept, then the journals of the databases held open for the
    // whole uptime are folded back and truncated. Skipped when a degraded boot
    // opened none of them.
    {
        let checkpoints = crate::service_tasks::StorageCheckpointDeps {
            cache: deps
                .dns_refresh_orchestrator
                .as_ref()
                .map(|o| o.cache_handle()),
            state: deps.state_db_conn.clone(),
            traffic: deps.traffic_tick.as_ref().map(|t| Arc::clone(&t.sampler)),
        };
        if !checkpoints.is_empty() {
            if let Err(e) = supervisor.spawn(crate::service_tasks::build_storage_checkpoint_task(
                checkpoints,
            )) {
                tracing::warn!(
                    target: "nrr::supervisor",
                    msg_key = "supervised-spawn-storage-wal-checkpoint-failed",
                    error = %e,
                    "spawn storage-wal-checkpoint failed",
                );
            }
        }
    }

    // 3a-bis. principal-enforcement-tick. Asks the presence authority who is
    // logged in, plans for each of them and applies the whole set in one pass.
    if let Some(cycle) = deps.principal_enforcement.clone() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_principal_enforcement_task(
            cycle,
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-principal-enforcement-failed",
                error = %e,
                "principal-enforcement task could not be spawned; policy will NOT be applied",
            );
        }
    }

    // 3b. traffic-sample-tick. Skipped when the traffic DB / sampler wasn't
    // built (degraded boot). Reads interface octet counters, buckets by role,
    // folds deltas into the daily ledger + session totals.
    if let Some(tick) = deps.traffic_tick.clone() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_traffic_sample_task(tick)) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-traffic-sample-tick-failed",
                error = %e,
                "spawn traffic-sample-tick failed",
            );
        }
    }

    // 4. dns-refresh-tick. Skipped when the cache DB couldn't be opened.
    // Drives the DNS resolver against expired hostnames hot-first; the
    // periodic refresh keeps `ExactFqdn` / `SuffixDomain` / `Zone` rule
    // fan-outs producing filters as TTLs age out.
    if let Some(orch) = deps.dns_refresh_orchestrator.as_ref() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_dns_refresh_task(
            Arc::clone(orch),
            observation_hook(deps),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-dns-refresh-tick-failed",
                error = %e,
                "spawn dns-refresh-tick failed",
            );
        }
    }

    // 5. rule-hostname-seed-tick. Resolves the active user's ExactFqdn rule
    // hostnames into the FQDN cache so domain rules actually route. Skipped
    // when the route path isn't available.
    if let (Some(seeder), Some(present)) = (
        deps.rule_hostname_seeder.as_ref(),
        present_principals_fn(deps),
    ) {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_rule_hostname_seed_task(
            Arc::clone(seeder),
            present,
            deps.route_recompute_hook.clone(),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-rule-hostname-seed-tick-failed",
                error = %e,
                "spawn rule-hostname-seed-tick failed",
            );
        }
    }

    // 6. dns-observe-tick. Drains passively-observed DNS resolutions and
    // caches the ones matching an active suffix/zone/exact rule, then
    // recomputes routes. This is how `*.example.com` / `.ru` rules become
    // real routes. Skipped when the route path / ETW observer isn't
    // available.
    if let (Some(source), Some(consumer)) = (
        deps.dns_observation_source.as_ref(),
        deps.dns_observation_consumer.as_ref(),
    ) {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_dns_observe_task(
            Arc::clone(source),
            Arc::clone(consumer),
            observation_hook(deps),
            Some(Arc::clone(&deps.health)),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-dns-observe-tick-failed",
                error = %e,
                "spawn dns-observe-tick failed",
            );
        }
    }

    // 7. conn-observe-tick. Opt-in connection-egress trace: drains observed
    // outbound connections and derives each one's egress interface for
    // diagnostics. Skipped unless the observer was wired (off by default;
    // enabled via the conn-trace setting / NRR_CONN_TRACE).
    if let (Some(source), Some(consumer)) = (
        deps.conn_observation_source.as_ref(),
        deps.conn_observation_consumer.as_ref(),
    ) {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_conn_observe_task_reporting(
            Arc::clone(source),
            Arc::clone(consumer),
            observation_hook(deps),
            Some(Arc::clone(&deps.health)),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-conn-observe-tick-failed",
                error = %e,
                "spawn conn-observe-tick failed",
            );
        }
    }

    // 8. auto-rules-tick. Harvests the companion-domain evidence the observe
    // tick accumulates, offers or applies it per each present user's
    // `auto_rules_mode`, and checks their `?` rules. Optional — never a routing
    // dependency.
    if let (Some(engine), Some(present)) =
        (deps.auto_rules_engine.as_ref(), present_principals_fn(deps))
    {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_auto_rules_task(
            Arc::clone(engine),
            present,
            deps.auto_rule_probe.clone(),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-auto-rules-tick-failed",
                error = %e,
                "spawn auto-rules-tick failed",
            );
        }
    }

    // 9. app-destination-flush-tick. Writes back the destinations
    // of the applications routed over the additional link so the NEXT session's
    // routes exist before those applications connect. Slow (60 s) and Optional —
    // it only refreshes a memory; losing a tick costs at most a re-learn.
    if let Some(memory) = deps.app_destination_memory.as_ref() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_app_destination_flush_task(
            Arc::clone(memory),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-app-destination-flush-tick-failed",
                error = %e,
                "spawn app-destination-flush-tick failed",
            );
        }
    }

    // conn-history-flush-tick. Writes the history the trace folded since the
    // last tick; Optional — a lost tick costs a minute of history.
    if let Some(history) = deps.conn_history.as_ref() {
        if let Err(e) = supervisor.spawn(crate::service_tasks::build_conn_history_flush_task(
            Arc::clone(history),
        )) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-conn-history-flush-tick-failed",
                error = %e,
                "spawn conn-history-flush-tick failed",
            );
        }
    }

    // 10. secondary-external-address-tick. Notices that the
    // additional link has (re)connected and tells the user the address the
    // outside world now sees behind it.
    if let Some(wiring) = deps.secondary_external_address.clone() {
        if let Err(e) = supervisor.spawn(
            crate::service_tasks::build_secondary_external_address_task(wiring),
        ) {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-secondary-external-address-tick-failed",
                error = %e,
                "spawn secondary-external-address-tick failed",
            );
        }
    }

    // 11. routing-pause-term-tick. Ends the pauses whose term ran out.
    if let Some(terms) = deps.routing_pause_terms.clone() {
        if let Err(e) =
            supervisor.spawn(crate::service_tasks::build_routing_pause_terms_task(terms))
        {
            tracing::warn!(
                target: "nrr::supervisor",
                msg_key = "supervised-spawn-routing-pause-term-tick-failed",
                error = %e,
                "spawn routing-pause-term-tick failed",
            );
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
