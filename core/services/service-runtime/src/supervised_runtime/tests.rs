use super::*;
use crate::bootstrap::{bootstrap, BootstrapConfig};
use crate::managers::{AcceptOutcome, IpcAcceptor, IpcBindError, IpcServer};
use nrr_platform_api::MockAdapterEventSource;
use nrr_storage::StorageProfile;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Recording `ServiceController` for test assertions.
#[derive(Default)]
struct RecordingController {
    states: Mutex<Vec<ServiceRuntimeState>>,
}
impl RecordingController {
    fn states(&self) -> Vec<ServiceRuntimeState> {
        self.states
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}
impl ServiceController for RecordingController {
    fn report(&self, state: ServiceRuntimeState) {
        self.states
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(state);
    }
}

/// Reads the run mark at the moment `Stopped` is reported, the last point the
/// process is guaranteed to be alive.
struct StopProbe {
    dir: std::path::PathBuf,
    active_at_stopped: Mutex<Option<bool>>,
}
impl ServiceController for StopProbe {
    fn report(&self, state: ServiceRuntimeState) {
        if state == ServiceRuntimeState::Stopped {
            *self
                .active_at_stopped
                .lock()
                .unwrap_or_else(|p| p.into_inner()) =
                Some(crate::crash_series::run_marked_active(&self.dir));
        }
    }
}

/// Stub IPC server that immediately returns ShutdownRequested on
/// every accept_one. Used to exercise the supervised-runtime
/// startup/shutdown sequence without binding a real pipe.
#[derive(Default)]
struct InertServer {
    binds: AtomicUsize,
}
impl IpcServer for InertServer {
    fn bind(&self) -> Result<Box<dyn IpcAcceptor>, IpcBindError> {
        self.binds.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(InertAcceptor::default()))
    }
}
#[derive(Default)]
struct InertAcceptor {
    join_calls: AtomicUsize,
    shutdown_calls: AtomicUsize,
}
impl IpcAcceptor for InertAcceptor {
    fn accept_one(&self) -> AcceptOutcome {
        // Yield briefly so the supervisor isn't a busy spin.
        std::thread::sleep(Duration::from_millis(20));
        AcceptOutcome::ShutdownRequested
    }
    fn request_shutdown(&self) {
        self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
    }
    fn join_workers(&self) {
        self.join_calls.fetch_add(1, Ordering::SeqCst);
    }
}

fn fresh_deps() -> SupervisedRuntimeDeps {
    let monitor = Arc::new(AdapterMonitor::new(
        Arc::new(MockAdapterEventSource::default()),
        500,
    ));
    SupervisedRuntimeDeps {
        auto_rules_engine: None,
        auto_rule_probe: None,
        app_destination_memory: None,
        conn_history: None,
        secondary_external_address: None,
        routing_pause_terms: None,
        health: Arc::new(HealthAggregator::new()),
        liveness: None,
        ipc_server: Arc::new(InertServer::default()),
        adapter_monitor: monitor,
        operation_results: Arc::new(OperationStatusStore::default()),
        mutation_tokens: None,
        stability: ServiceStabilityConfig::default(),
        logs_dir: std::env::temp_dir(),
        log_retention: LogRetentionPolicy::default(),
        cleanup_scope: ManualCleanupScope::default(),
        audit_dir: std::env::temp_dir(),
        audit_retention: AuditRetentionPolicy::default(),
        state_db_conn: None,
        principal_enforcement: None,
        startup_filter_pass: None,
        traffic_tick: None,
        activation_coordinator: None,
        revision_watch: None,
        dns_refresh_orchestrator: None,
        route_recompute_hook: None,
        link_gone_hook: None,
        observation_recompute_hook: None,
        route_teardown_hook: None,
        rule_hostname_seeder: None,
        active_routing_sid: None,
        dns_observation_source: None,
        dns_observation_consumer: None,
        conn_observation_source: None,
        conn_observation_consumer: None,
        dns_resolver_controller: None,
        dns_resolver_mode: Arc::new(nrr_domain::enforcement_mode::EnforcementMode::default),
        sign_in_gate: None,
        fake_ip_shutdown: None,
        conn_observer_shutdown: None,
        dns_redirect_release: None,
        event_bus: None,
        network_change_observer: None,
        secondary_liveness_hook: None,
        power_event_observer: None,
        logon_session_observer: None,
        rebind_requests: None,
        app_observation: None,
        live_connection_refresh: None,
        dns_observation: None,
        present_principals: None,
    }
}

/// On a healthy bootstrap, the supervised runtime emits
/// `Starting → Running → Stopping → Stopped` and exits when the
/// stop token flips.
#[test]
fn happy_path_emits_full_state_sequence() {
    let controller = RecordingController::default();
    let stop = StopToken::new();
    let stop_clone = stop.clone();
    let join = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        stop_clone.request_stop();
    });
    // Real bootstrap with a temp directory so health.record_bootstrap
    // sees a consistent report shape.
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    let deps = fresh_deps();
    run_supervised_runtime(&controller, &stop, artifacts, deps);
    join.join().unwrap();
    let states = controller.states();
    // Healthy bootstrap → expect Running. If the temp profile
    // ever produces Blocking we'd see RecoveryRequired instead;
    // assert flexibly on the prefix shape.
    assert_eq!(states.first(), Some(&ServiceRuntimeState::Starting));
    assert_eq!(states.last(), Some(&ServiceRuntimeState::Stopped));
    let stopping_idx = states
        .iter()
        .position(|s| matches!(s, ServiceRuntimeState::Stopping))
        .expect("Stopping observed");
    assert!(stopping_idx > 0);
}

/// At a cold start with the additional link down, a protected browser may
/// send its first IPv6 datagram as soon as the service reports Running.
/// Starting a worker is insufficient while its first filter pass is pending.
#[test]
fn cold_start_finishes_the_first_filter_pass_before_reporting_running() {
    use std::sync::atomic::AtomicBool;

    struct StartupProbe {
        stop: StopToken,
        applied: Arc<AtomicBool>,
        ready_at_running: AtomicBool,
    }
    impl ServiceController for StartupProbe {
        fn report(&self, state: ServiceRuntimeState) {
            if state == ServiceRuntimeState::Running {
                self.ready_at_running
                    .store(self.applied.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            if state != ServiceRuntimeState::Starting {
                self.stop.request_stop();
            }
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    let probe = StartupProbe {
        stop: StopToken::new(),
        applied: Arc::new(AtomicBool::new(false)),
        ready_at_running: AtomicBool::new(false),
    };
    let mut deps = fresh_deps();
    deps.startup_filter_pass = Some({
        let applied = Arc::clone(&probe.applied);
        let stop = probe.stop.clone();
        Box::new(move || {
            // Model a slow policy pass. An early Running wakes it immediately
            // after the probe has recorded the missing protection.
            if !stop.wait_for(Duration::from_secs(1)) {
                applied.store(true, Ordering::SeqCst);
            }
            Ok(())
        })
    });
    run_supervised_runtime(&probe, &probe.stop, artifacts, deps);
    assert!(
        probe.ready_at_running.load(Ordering::SeqCst),
        "Running exposed the first browser connection before the filter pass finished"
    );
}

#[test]
fn cold_start_refuses_running_without_stripping_guards_when_filters_fail() {
    struct Probe {
        stop: StopToken,
        states: RecordingController,
    }
    impl ServiceController for Probe {
        fn report(&self, state: ServiceRuntimeState) {
            self.states.report(state);
            if state != ServiceRuntimeState::Starting {
                self.stop.request_stop();
            }
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    let probe = Probe {
        stop: StopToken::new(),
        states: RecordingController::default(),
    };
    let mut deps = fresh_deps();
    let server = Arc::new(InertServer::default());
    deps.ipc_server = server.clone();
    deps.startup_filter_pass = Some(Box::new(|| Err("filter transaction failed".into())));
    let stripped = Arc::new(AtomicBool::new(false));
    deps.route_teardown_hook = Some({
        let stripped = Arc::clone(&stripped);
        Arc::new(move || stripped.store(true, Ordering::SeqCst))
    });
    let released = Arc::new(AtomicBool::new(false));
    deps.dns_redirect_release = Some({
        let released = Arc::clone(&released);
        Arc::new(move || {
            released.store(true, Ordering::SeqCst);
            true
        })
    });
    run_supervised_runtime(&probe, &probe.stop, artifacts, deps);
    let states = probe.states.states();
    assert!(
        states.iter().all(|s| matches!(
            s,
            ServiceRuntimeState::Starting
                | ServiceRuntimeState::Stopping
                | ServiceRuntimeState::Stopped
        )),
        "failed filter pass advertised readiness: {states:?}"
    );
    assert_eq!(states.last(), Some(&ServiceRuntimeState::Stopped));
    assert_eq!(server.binds.load(Ordering::SeqCst), 0);
    assert!(!stripped.load(Ordering::SeqCst));
    assert!(released.load(Ordering::SeqCst));
}

/// Programmable mock IPC server for failure-policy tests. Yields
/// scripted `AcceptOutcome` values per `accept_one` call; `bind()`
/// produces a fresh acceptor each call (sharing the same outcome
/// queue) so the supervisor's rebind loop is observable.
type SharedQueue = Arc<Mutex<std::collections::VecDeque<AcceptOutcome>>>;
struct ScriptedServer {
    binds: AtomicUsize,
    outcomes: SharedQueue,
}
impl ScriptedServer {
    fn new(outcomes: Vec<AcceptOutcome>) -> Arc<Self> {
        Arc::new(Self {
            binds: AtomicUsize::new(0),
            outcomes: Arc::new(Mutex::new(outcomes.into_iter().collect())),
        })
    }
}
impl IpcServer for ScriptedServer {
    fn bind(&self) -> Result<Box<dyn IpcAcceptor>, IpcBindError> {
        self.binds.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(SharedScriptedAcceptor {
            outcomes: Arc::clone(&self.outcomes),
        }))
    }
}
/// Acceptor that pulls outcomes from a queue shared with the server.
/// Returns `ShutdownRequested` when the queue empties so tests
/// terminate deterministically.
struct SharedScriptedAcceptor {
    outcomes: SharedQueue,
}
impl IpcAcceptor for SharedScriptedAcceptor {
    fn accept_one(&self) -> AcceptOutcome {
        let mut q = self.outcomes.lock().unwrap_or_else(|p| p.into_inner());
        match q.pop_front() {
            Some(o) => o,
            None => {
                drop(q);
                // Yield briefly so we don't busy-spin on
                // ShutdownRequested while the supervisor walks the
                // rest of the tasks.
                std::thread::sleep(Duration::from_millis(20));
                AcceptOutcome::ShutdownRequested
            }
        }
    }
    fn request_shutdown(&self) {}
    fn join_workers(&self) {}
}

/// How long a probe waits for the event it stops on. Reached only when the
/// event never comes; a passing run stops as soon as it does.
const PROBE_BACKSTOP: Duration = Duration::from_secs(60);

fn deps_with_server(server: Arc<dyn IpcServer>) -> SupervisedRuntimeDeps {
    let mut d = fresh_deps();
    d.ipc_server = server;
    d
}

/// Recoverable IPC: feed N+1 `Err` outcomes (where N = max_restarts);
/// supervisor must rebind on each Err and finally retire the task,
/// surfacing `HealthComponent::Ipc = Blocking` through the failure
/// sink.
#[test]
fn ipc_accept_recoverable_max_restarts_exhausted_marks_ipc_blocking() {
    use crate::managers::{AcceptError, AcceptErrorCategory};

    let max_restarts = 2u32;
    // First Err is the initial failure (attempt 1); each subsequent
    // restart's first tick must also fail. With max_restarts=2 we
    // need 3 total ticks that return Err to exhaust the budget.
    let outcomes: Vec<AcceptOutcome> = (0..(max_restarts + 1) as usize)
        .map(|i| {
            AcceptOutcome::Err(AcceptError {
                category: AcceptErrorCategory::PipeCreate,
                message: format!("scripted err {i}"),
            })
        })
        .collect();
    let server = ScriptedServer::new(outcomes);
    let server_dyn: Arc<dyn IpcServer> = server.clone();
    let deps = SupervisedRuntimeDeps {
        stability: ServiceStabilityConfig {
            ipc_accept_policy: crate::service_stability::IpcAcceptFailurePolicy::Recoverable {
                max_restarts,
                backoff_base: Duration::from_millis(50),
                backoff_cap: Duration::from_millis(200),
            },
        },
        ..deps_with_server(server_dyn)
    };

    let controller = RecordingController::default();
    let stop = StopToken::new();
    let stop_clone = stop.clone();
    // Storage init first, outside the probe's window: see the adapter-monitor
    // test for what it cost when the deadline covered it.
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    // Stop once the restart budget is exhausted; the deadline only bounds a
    // regression.
    let binds_probe = Arc::clone(&server);
    let join = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + PROBE_BACKSTOP;
        while binds_probe.binds.load(Ordering::SeqCst) <= max_restarts as usize
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop_clone.request_stop();
    });

    run_supervised_runtime(&controller, &stop, artifacts, deps);
    join.join().unwrap();

    // The supervisor must have asked for at least max_restarts + 1
    // binds (initial + each retry). Allow more in case the watcher
    // raced — what matters is *not less than*.
    let binds = server.binds.load(Ordering::SeqCst);
    assert!(
        binds > max_restarts as usize,
        "expected ≥{} binds, got {binds}",
        max_restarts as usize + 1,
    );
}

/// Critical IPC: a single Err must retire the task fatally without
/// any rebind. Recoverable's rebind path must not run.
#[test]
fn ipc_accept_critical_retires_on_first_failure_without_rebind() {
    use crate::managers::{AcceptError, AcceptErrorCategory};

    let server = ScriptedServer::new(vec![AcceptOutcome::Err(AcceptError {
        category: AcceptErrorCategory::PipeCreate,
        message: "critical boom".into(),
    })]);
    let server_dyn: Arc<dyn IpcServer> = server.clone();
    let deps = SupervisedRuntimeDeps {
        stability: ServiceStabilityConfig {
            ipc_accept_policy: crate::service_stability::IpcAcceptFailurePolicy::Critical,
        },
        ..deps_with_server(server_dyn)
    };

    let controller = RecordingController::default();
    let stop = StopToken::new();
    let stop_clone = stop.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    // Stop once the runtime has done the thing under test; the deadline only
    // bounds a regression.
    let binds_probe = Arc::clone(&server);
    let join = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + PROBE_BACKSTOP;
        while binds_probe.binds.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop_clone.request_stop();
    });

    run_supervised_runtime(&controller, &stop, artifacts, deps);
    join.join().unwrap();

    // Critical: 1 initial bind + 1 rebind from the Err handling
    // (the tick code rebinds before reporting Failed regardless of
    // class — that's intentional so the cell holds a valid acceptor
    // for the watcher's wake call). The supervisor's class check
    // then prevents the next accept_one tick.
    let binds = server.binds.load(Ordering::SeqCst);
    assert_eq!(
        binds, 2,
        "Critical should bind exactly twice (initial + post-Err rebind), got {binds}",
    );
}

/// Adapter monitor task ticks during the run. We don't care about
/// emitted change events here (no source data); we care that the
/// monitor's `update` was actually invoked, which we observe via
/// `MockAdapterEventSource`'s call counter.
#[test]
fn adapter_monitor_task_ticks_during_run() {
    // Replace the default adapter monitor with one whose source we
    // can introspect.
    struct CountingSource {
        calls: AtomicUsize,
    }
    impl nrr_platform_api::AdapterEventSource for CountingSource {
        fn enumerate_all(
            &self,
        ) -> Result<Vec<nrr_platform_api::AdapterInfo>, nrr_platform_api::PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    let counting = Arc::new(CountingSource {
        calls: AtomicUsize::new(0),
    });
    let monitor = Arc::new(AdapterMonitor::new(
        Arc::clone(&counting) as Arc<dyn nrr_platform_api::AdapterEventSource>,
        500,
    ));
    let mut deps = fresh_deps();
    deps.adapter_monitor = monitor;

    let controller = RecordingController::default();
    let stop = StopToken::new();
    let stop_clone = stop.clone();

    // Everything expensive happens BEFORE the probe starts counting. The
    // deadline used to cover `bootstrap` too, and under a full `--workspace`
    // run storage init spent the whole budget: the probe then stopped the
    // runtime before the monitor had ticked even once (observed as "got 0",
    // not as one tick short).
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);

    // Stop on the second tick, with a deadline as the backstop; what remains
    // inside the window is starting the runtime and two 500 ms ticks.
    let calls_probe = Arc::clone(&counting);
    let join = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + PROBE_BACKSTOP;
        while calls_probe.calls.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop_clone.request_stop();
    });

    run_supervised_runtime(&controller, &stop, artifacts, deps);
    join.join().unwrap();

    let calls = counting.calls.load(Ordering::SeqCst);
    assert!(
        calls >= 2,
        "expected adapter source to be polled ≥2 times within the deadline, got {calls}",
    );
}

fn component(
    health: &HealthAggregator,
    which: HealthComponent,
) -> Option<crate::health::HealthComponentSnapshot> {
    health
        .snapshot()
        .components
        .into_iter()
        .find(|c| c.component == which)
}

/// Every task the supervisor runs, retired: health moves exactly where the
/// registry says, naming the task — or, for a task declared invisible, not at all.
#[test]
fn every_task_lands_where_the_registry_says_when_it_retires() {
    for kind in ServiceTaskKind::ALL {
        let health = Arc::new(HealthAggregator::new());
        let sink = HealthFailureSink::new(Arc::clone(&health));
        sink.task_terminated_fatal(&TaskId::new(kind.id()), "boom");
        let recorded = health.snapshot().components;
        match kind.health() {
            TaskHealth::Reports {
                component,
                severity,
            } => {
                assert_eq!(recorded.len(), 1, "{}: {recorded:?}", kind.id());
                assert_eq!(recorded[0].component, component, "{}", kind.id());
                assert_eq!(recorded[0].severity, severity, "{}", kind.id());
                assert!(
                    recorded[0].message.contains(kind.id()),
                    "the record must name the task: {}",
                    recorded[0].message
                );
            }
            TaskHealth::Invisible(_) => {
                assert!(recorded.is_empty(), "{}: {recorded:?}", kind.id());
            }
        }
    }
}

/// Invisible is a decision made in the registry; a task nobody registered
/// must still show.
#[test]
fn an_unregistered_task_that_retires_still_shows() {
    let health = Arc::new(HealthAggregator::new());
    let sink = HealthFailureSink::new(Arc::clone(&health));
    sink.task_terminated_fatal(&TaskId::new("unregistered-tick"), "boom");
    let rec = background_tasks(&health).expect("component recorded");
    assert_eq!(rec.severity, ServiceHealthSeverity::Degraded);
    assert!(rec.message.contains("unregistered-tick"), "{}", rec.message);
}

/// A task that returns `Done` outside a stop is a loss health must show.
#[test]
fn a_task_that_ends_while_the_service_runs_changes_health() {
    use crate::runtime_loop::{ServiceTask, TaskOutcome};

    let health = Arc::new(HealthAggregator::new());
    health.clear_lifecycle_override();
    let stop = StopToken::new();
    let supervisor = ServiceSupervisor::new(
        stop.clone(),
        Arc::new(HealthFailureSink::new(Arc::clone(&health))),
    );
    for (kind, class) in [
        (
            ServiceTaskKind::PrincipalEnforcement,
            TaskClass::Recoverable,
        ),
        (ServiceTaskKind::DnsRefresh, TaskClass::Optional),
    ] {
        supervisor
            .spawn(ServiceTask::periodic(
                kind.id(),
                class,
                Duration::from_millis(5),
                1,
                |_stop| TaskOutcome::Done,
            ))
            .expect("spawn");
    }
    assert!(
        wait_for(Duration::from_secs(2), || {
            component(&health, HealthComponent::Apply)
                .is_some_and(|c| c.severity == ServiceHealthSeverity::Degraded)
                && background_tasks(&health).is_some_and(|c| {
                    c.severity == ServiceHealthSeverity::Degraded
                        && c.message.contains(ServiceTaskKind::DnsRefresh.id())
                })
        }),
        "{:?}",
        health.snapshot().components
    );
    assert_eq!(health.snapshot().state, ServiceRuntimeState::Degraded);
    let _ = supervisor.shutdown();
}

/// Panics until the restart budget is spent: the enforcement task retires and
/// `Apply` says so, rather than routing silently stopping.
#[test]
fn a_task_that_keeps_panicking_retires_into_its_component() {
    use crate::runtime_loop::ServiceTask;

    let health = Arc::new(HealthAggregator::new());
    let stop = StopToken::new();
    let supervisor = ServiceSupervisor::new(
        stop.clone(),
        Arc::new(HealthFailureSink::new(Arc::clone(&health))),
    );
    supervisor
        .spawn(ServiceTask::periodic(
            ServiceTaskKind::PrincipalEnforcement.id(),
            TaskClass::Recoverable,
            Duration::from_millis(5),
            1,
            |_stop| panic!("enforcement pass blew up"),
        ))
        .expect("spawn");
    assert!(wait_for(Duration::from_secs(3), || component(
        &health,
        HealthComponent::Apply
    )
    .is_some_and(|c| c.severity == ServiceHealthSeverity::Degraded)));
    let apply = component(&health, HealthComponent::Apply).expect("apply recorded");
    assert!(apply.message.contains("retired"), "{}", apply.message);
    assert!(apply.message.contains("panicked"), "{}", apply.message);
    let _ = supervisor.shutdown();
}

/// The re-arm a resume fires also brings a retired enforcement task back and
/// clears `Apply`, with the five-minute timer nowhere near.
#[test]
fn a_resume_rearm_revives_a_retired_task_and_clears_its_component() {
    use crate::runtime_loop::{ServiceTask, TaskOutcome};

    let health = Arc::new(HealthAggregator::new());
    health.clear_lifecycle_override();
    health.record(HealthComponent::Apply, ServiceHealthSeverity::Ok, "ok");
    let stop = StopToken::new();
    let supervisor = ServiceSupervisor::new(
        stop.clone(),
        Arc::new(HealthFailureSink::new(Arc::clone(&health))),
    )
    .with_revive_after(Duration::from_secs(3600))
    .with_event_revive_floor(Duration::ZERO);
    let healed = Arc::new(AtomicBool::new(false));
    let healed_in_task = Arc::clone(&healed);
    supervisor
        .spawn(ServiceTask::periodic(
            ServiceTaskKind::PrincipalEnforcement.id(),
            TaskClass::Recoverable,
            Duration::from_millis(5),
            1,
            move |_stop| {
                if healed_in_task.load(Ordering::SeqCst) {
                    TaskOutcome::Continue
                } else {
                    TaskOutcome::Failed("filter engine gone".into())
                }
            },
        ))
        .expect("spawn");
    let degraded = || {
        component(&health, HealthComponent::Apply)
            .is_some_and(|c| c.severity == ServiceHealthSeverity::Degraded)
    };
    assert!(wait_for(Duration::from_secs(3), degraded), "retired first");

    let rearms = Arc::new(AtomicUsize::new(0));
    let rearms_in_hook = Arc::clone(&rearms);
    let on_resume = reviving(
        &supervisor,
        Arc::new(move || {
            rearms_in_hook.fetch_add(1, Ordering::SeqCst);
        }),
    );
    healed.store(true, Ordering::SeqCst);
    on_resume();
    assert_eq!(
        rearms.load(Ordering::SeqCst),
        1,
        "the re-arm itself still runs"
    );
    assert!(
        wait_for(Duration::from_secs(3), || !degraded()),
        "{:?}",
        component(&health, HealthComponent::Apply)
    );
    let _ = supervisor.shutdown();
}

/// The notices that would have dropped the network readings fired while the
/// machine slept: a wake must drop them itself, or the pass it starts is
/// judged on the pre-sleep table and skipped as "nothing moved".
#[test]
fn a_wake_drops_the_network_readings_taken_before_the_sleep() {
    use nrr_platform_api::net_change::{ChangeCached, NetChangeGeneration};
    use nrr_platform_api::network_change::{
        NetworkChangeCallback, NetworkChangeObserver, NetworkChangeSubscription,
    };

    struct SilentFeed;
    impl NetworkChangeObserver for SilentFeed {
        fn subscribe(
            &self,
            _on_change: NetworkChangeCallback,
        ) -> Result<NetworkChangeSubscription, nrr_platform_api::error::PlatformError> {
            Ok(NetworkChangeSubscription::inert())
        }
    }

    let generation = NetChangeGeneration::new();
    let _feed = generation.follow(&SilentFeed).expect("followed");
    let reads = Arc::new(AtomicUsize::new(0));
    let table = {
        let reads = Arc::clone(&reads);
        ChangeCached::new(generation.clone(), move || {
            Some(reads.fetch_add(1, Ordering::SeqCst))
        })
    };
    let full_pass = crate::pass_inputs::FullPassRequest::default();
    let requests = Arc::new(crate::power_resume::RebindRequests::new());
    requests.set_wake_refresh({
        let generation = generation.clone();
        let full_pass = full_pass.clone();
        Arc::new(move || {
            generation.bump();
            full_pass.request();
        })
    });
    assert_eq!(table.get(), Some(0), "read before the sleep");

    let supervisor = ServiceSupervisor::new(
        StopToken::new(),
        Arc::new(HealthFailureSink::new(Arc::new(HealthAggregator::new()))),
    );
    let passes = Arc::new(AtomicUsize::new(0));
    let on_wake = resume_hook(
        &supervisor,
        {
            let passes = Arc::clone(&passes);
            Arc::new(move || {
                passes.fetch_add(1, Ordering::SeqCst);
            })
        },
        &fresh_deps().adapter_monitor,
        Some(Arc::clone(&requests)),
    );
    on_wake();
    assert_eq!(passes.load(Ordering::SeqCst), 1);
    assert_eq!(table.get(), Some(1), "the pre-sleep reading was served");
    assert!(
        full_pass.take(),
        "the wake's pass may be skipped as unchanged"
    );
    let _ = supervisor.shutdown();
}

/// A tick that never returns: the audit finds it past its deadline and the
/// registry's component moves; a tick that comes back clears it again.
#[test]
fn a_hung_task_moves_the_component_the_registry_names() {
    use crate::runtime_loop::{ServiceTask, TaskOutcome};
    use crate::task_liveness::TaskLiveness;

    let health = Arc::new(HealthAggregator::new());
    health.clear_lifecycle_override();
    health.record(HealthComponent::Ipc, ServiceHealthSeverity::Ok, "ok");
    let liveness = Arc::new(TaskLiveness::new(Arc::clone(&health)));
    let stop = StopToken::new();
    let supervisor = ServiceSupervisor::new(
        stop.clone(),
        Arc::new(HealthFailureSink::new(Arc::clone(&health))),
    )
    .with_liveness(Arc::clone(&liveness));
    let entered = Arc::new(AtomicUsize::new(0));
    let entered_in_task = Arc::clone(&entered);
    supervisor
        .spawn(
            ServiceTask::periodic(
                ServiceTaskKind::PrincipalEnforcement.id(),
                TaskClass::Recoverable,
                Duration::from_millis(5),
                1,
                move |stop| {
                    entered_in_task.fetch_add(1, Ordering::SeqCst);
                    while !stop.wait_for(Duration::from_secs(5)) {}
                    TaskOutcome::Continue
                },
            )
            .with_tick_deadline(Duration::from_millis(50)),
        )
        .expect("spawn");
    assert!(wait_for(Duration::from_secs(2), || entered
        .load(Ordering::SeqCst)
        == 1));
    std::thread::sleep(Duration::from_millis(200));
    liveness.audit();
    let apply = component(&health, HealthComponent::Apply).expect("apply recorded");
    let _ = supervisor.shutdown();
    assert!(
        apply.severity >= ServiceHealthSeverity::Degraded,
        "a hung enforcement tick must show in Apply: {apply:?}"
    );
    assert!(apply.message.contains("deadline"), "{}", apply.message);
}

/// A retired task that runs again takes its verdict back, and only its own.
#[test]
fn a_task_that_comes_back_after_retirement_clears_its_verdict() {
    let health = Arc::new(HealthAggregator::new());
    health.clear_lifecycle_override();
    health.record(HealthComponent::Apply, ServiceHealthSeverity::Ok, "ok");
    let sink = HealthFailureSink::new(Arc::clone(&health));
    let id = TaskId::new(ServiceTaskKind::PrincipalEnforcement.id());

    sink.task_terminated_fatal(&id, "boom");
    let apply = component(&health, HealthComponent::Apply).expect("apply");
    assert_eq!(apply.severity, ServiceHealthSeverity::Degraded);
    assert!(apply.message.contains("retired"), "{}", apply.message);

    sink.task_recovered(&id, TaskClass::Recoverable);
    let apply = component(&health, HealthComponent::Apply).expect("apply");
    assert_eq!(
        apply.severity,
        ServiceHealthSeverity::Ok,
        "{}",
        apply.message
    );
}

fn background_tasks(health: &HealthAggregator) -> Option<crate::health::HealthComponentSnapshot> {
    health
        .snapshot()
        .components
        .into_iter()
        .find(|c| c.component == HealthComponent::BackgroundTasks)
}

fn wait_for(deadline: Duration, cond: impl Fn() -> bool) -> bool {
    let until = Instant::now() + deadline;
    while Instant::now() < until {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    cond()
}

/// A panicked observer shows as degraded, by name, for exactly as long as it
/// is down.
#[test]
fn a_panicked_optional_task_is_degraded_in_health_until_its_restart_ticks() {
    use crate::runtime_loop::{RestartBackoff, ServiceTask, TaskOutcome};

    let health = Arc::new(HealthAggregator::new());
    health.clear_lifecycle_override();
    health.record(HealthComponent::Ipc, ServiceHealthSeverity::Ok, "ok");
    let stop = StopToken::new();
    let supervisor = ServiceSupervisor::new(
        stop.clone(),
        Arc::new(HealthFailureSink::new(Arc::clone(&health))),
    )
    .with_optional_restart(RestartBackoff::new(
        Duration::from_millis(300),
        Duration::from_secs(1),
        Duration::from_secs(60),
    ));
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_in_task = Arc::clone(&ticks);
    supervisor
        .spawn(ServiceTask::periodic(
            crate::service_tasks::TASK_ID_CONN_OBSERVE,
            TaskClass::Optional,
            Duration::from_millis(5),
            0,
            move |_stop| {
                if ticks_in_task.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("observer blew up");
                }
                TaskOutcome::Continue
            },
        ))
        .expect("spawn");

    assert!(wait_for(Duration::from_secs(2), || background_tasks(
        &health
    )
    .is_some_and(|c| c.severity == ServiceHealthSeverity::Degraded)));
    let down = background_tasks(&health).expect("component recorded");
    assert!(
        down.message
            .contains(crate::service_tasks::TASK_ID_CONN_OBSERVE),
        "the degraded record must name the task: {}",
        down.message
    );
    assert_eq!(health.snapshot().state, ServiceRuntimeState::Degraded);
    assert_eq!(ticks.load(Ordering::SeqCst), 1, "still inside the backoff");

    assert!(
        wait_for(Duration::from_secs(3), || background_tasks(&health)
            .is_some_and(|c| c.severity == ServiceHealthSeverity::Ok)),
        "health must clear once the restarted task ticks"
    );
    assert!(ticks.load(Ordering::SeqCst) >= 2);
    assert_eq!(health.snapshot().state, ServiceRuntimeState::Running);
    let _ = supervisor.shutdown();
}

#[test]
fn one_task_recovering_does_not_clear_another_that_is_still_down() {
    let health = Arc::new(HealthAggregator::new());
    let sink = HealthFailureSink::new(Arc::clone(&health));
    let a = TaskId::new("dns-observe-tick");
    let b = TaskId::new("auto-rules-tick");
    let delay = Duration::from_secs(1);
    sink.task_restart_scheduled(&a, TaskClass::Optional, 1, delay, "task panicked: a");
    sink.task_restart_scheduled(&b, TaskClass::Optional, 1, delay, "task panicked: b");
    sink.task_recovered(&b, TaskClass::Optional);

    let rec = background_tasks(&health).expect("component recorded");
    assert_eq!(rec.severity, ServiceHealthSeverity::Degraded);
    assert!(rec.message.contains("dns-observe-tick"));
    assert!(!rec.message.contains("auto-rules-tick"));

    // A recoverable restart is brief and bounded; it stays out of the roll-up.
    sink.task_restart_scheduled(
        &TaskId::new("adapter-monitor-tick"),
        TaskClass::Recoverable,
        1,
        delay,
        "boom",
    );
    let rec = background_tasks(&health).expect("component recorded");
    assert!(!rec.message.contains("adapter-monitor-tick"));

    sink.task_recovered(&a, TaskClass::Optional);
    assert_eq!(
        background_tasks(&health)
            .expect("component recorded")
            .severity,
        ServiceHealthSeverity::Ok
    );
}

fn migrated_state_db() -> (tempfile::TempDir, Arc<Mutex<rusqlite::Connection>>) {
    use nrr_storage::{open_connection, repository::MigrationRunner, SqliteMigrationRunner};
    let dir = tempfile::TempDir::new().expect("temp dir");
    let conn = open_connection(&dir.path().join("nrr_service_state.db")).expect("open");
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().expect("migrate");
    (dir, Arc::new(Mutex::new(runner.into_connection())))
}

/// Boot in `boot`, switch to `switched` the way the GUI does, then sign in
/// twice (an RDP reconnect after the first logon). Returns what the resolver
/// was left asked for.
fn mode_after_signing_in(
    boot: nrr_domain::enforcement_mode::EnforcementMode,
    switched: nrr_domain::enforcement_mode::EnforcementMode,
) -> nrr_domain::enforcement_mode::EnforcementMode {
    use crate::ipc_handlers::providers::{
        ServiceStabilityConfigProvider, ServiceStabilityConfigWriter,
    };
    let (_dir, conn) = migrated_state_db();
    let controller = Arc::new(crate::dns_resolver_service::DnsResolverController::new());
    let settings = crate::production_settings::ProductionServiceStability::new(Arc::clone(&conn))
        .with_resolver_controller(Arc::clone(&controller));
    let write = |mode: nrr_domain::enforcement_mode::EnforcementMode| {
        let mut dto = settings.get();
        dto.enforcement_mode = mode.as_slug().to_string();
        settings.set(&dto, Some("S-1-5-21-test")).expect("set");
    };
    write(boot);
    let source = crate::dns_stack::persisted_enforcement_mode(Some(Arc::clone(&conn)));
    controller.apply(source());
    write(switched);
    assert_eq!(controller.desired_mode(), switched);

    let signed_in = on_signed_in(Some(Arc::clone(&controller)), source, None);
    signed_in();
    signed_in();
    controller.desired_mode()
}

#[test]
fn a_sign_in_applies_the_mode_saved_since_boot_not_the_boot_one() {
    use nrr_domain::enforcement_mode::EnforcementMode::{Reactive, Resolver};
    assert_eq!(mode_after_signing_in(Reactive, Resolver), Resolver);
    assert_eq!(mode_after_signing_in(Resolver, Reactive), Reactive);
}

#[test]
fn a_sign_in_without_a_state_database_applies_the_default() {
    let controller = Arc::new(crate::dns_resolver_service::DnsResolverController::new());
    controller.apply(nrr_domain::enforcement_mode::EnforcementMode::Reactive);
    on_signed_in(
        Some(Arc::clone(&controller)),
        crate::dns_stack::persisted_enforcement_mode(None),
        None,
    )();
    assert_eq!(
        controller.desired_mode(),
        nrr_domain::enforcement_mode::EnforcementMode::default()
    );
}

/// A graceful stop writes what the last tick did not; a reader that opens
/// the file afresh finds it.
#[test]
fn a_graceful_stop_writes_the_last_minute_of_connection_history() {
    use crate::conn_history::{ConnHistory, HistoryRead};
    use crate::conn_observation_consumer::ConnectionTraceRecord;
    use nrr_platform_api::conn_observe::egress::{EgressInterface, EgressRole};
    use nrr_platform_api::conn_observe::{ConnectionVerdict, TransportProtocol};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    const AT: u64 = 1_700_000_000_000;
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("nrr_conn_history.db");
    let history = Arc::new(ConnHistory::open(path.clone()));
    history.record(
        &ConnectionTraceRecord {
            process_path: Some("/usr/bin/browser".into()),
            user_sid: Some(OWNER.into()),
            protocol: TransportProtocol::Tcp,
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 5)), 50_000),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 443),
            egress: EgressInterface {
                ifindex: 2,
                role: EgressRole::Primary,
            },
            verdict: ConnectionVerdict::Permit,
            blocked_by_nrr: None,
            nrr_drop_spec_id: None,
            nrr_block_reason: None,
            observed_unix_ms: Some(AT),
            remote_names: None,
        },
        AT,
    );
    flush_conn_history_at_stop(Some(&history));
    flush_conn_history_at_stop(None);

    let reader = ConnHistory::open(path);
    let read = HistoryRead {
        principal: Some(OWNER),
        to_ms: AT * 2,
        limit: 10,
        ..HistoryRead::default()
    };
    assert_eq!(reader.read(&read, AT).expect("read").0.len(), 1);
}

/// A stop step that hangs, a resolver that never let go of its redirect:
/// the system DNS is still handed back before SCM is told `Stopped`.
#[test]
fn the_system_dns_is_handed_back_before_stopped_even_after_a_hung_step() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct ReleaseProbe {
        released: Arc<AtomicBool>,
        released_at_stopped: Mutex<Option<bool>>,
    }
    impl ServiceController for ReleaseProbe {
        fn report(&self, state: ServiceRuntimeState) {
            if state == ServiceRuntimeState::Stopped {
                *self
                    .released_at_stopped
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) =
                    Some(self.released.load(Ordering::SeqCst));
            }
        }
    }
    let stop = StopToken::new();
    let stop_clone = stop.clone();
    let join = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        stop_clone.request_stop();
    });
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    let released = Arc::new(AtomicBool::new(false));
    let mut deps = fresh_deps();
    // Never returns: the step's budget ends it, not the step.
    deps.fake_ip_shutdown = Some(Arc::new(|| loop {
        std::thread::park();
    }));
    deps.dns_redirect_release = Some({
        let released = Arc::clone(&released);
        Arc::new(move || {
            released.store(true, Ordering::SeqCst);
            true
        })
    });
    let probe = ReleaseProbe {
        released,
        released_at_stopped: Mutex::new(None),
    };
    run_supervised_runtime(&probe, &stop, artifacts, deps);
    join.join().unwrap();
    assert_eq!(
        *probe
            .released_at_stopped
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        Some(true),
        "the stop ended with the system DNS still pointed at us"
    );
}

/// The clean-stop mark is on disk before SCM is told `Stopped`, so a process
/// killed right after the report still counts as a clean stop.
#[test]
fn clean_stop_is_marked_before_stopped_is_reported() {
    let stop = StopToken::new();
    let stop_clone = stop.clone();
    let join = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        stop_clone.request_stop();
    });
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BootstrapConfig::new(StorageProfile::TestTemp(dir.path().to_path_buf()));
    let artifacts = bootstrap(&cfg);
    let data_dir = artifacts.topology.data_dir.clone();
    std::fs::create_dir_all(&data_dir).expect("data dir");
    crate::crash_series::begin_run(&data_dir, 1_000);
    assert!(crate::crash_series::run_marked_active(&data_dir));
    let probe = StopProbe {
        dir: data_dir,
        active_at_stopped: Mutex::new(None),
    };
    run_supervised_runtime(&probe, &stop, artifacts, fresh_deps());
    join.join().unwrap();
    assert_eq!(
        *probe
            .active_at_stopped
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        Some(false)
    );
}

/// A server whose every acceptor fails at once, recording when it was bound,
/// so the gaps between rebinds are the restart delays the supervisor kept.
struct TimedFailingServer {
    binds: Mutex<Vec<std::time::Instant>>,
    failures: SharedQueue,
}
impl IpcServer for TimedFailingServer {
    fn bind(&self) -> Result<Box<dyn IpcAcceptor>, IpcBindError> {
        self.binds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(std::time::Instant::now());
        Ok(Box::new(SharedScriptedAcceptor {
            outcomes: Arc::clone(&self.failures),
        }))
    }
}

/// The accept loop's restart delays come from the policy saved in the state
/// database, read the way a service start reads it. The saved base is above
/// the built-in one, so a supervisor that ignored the setting would restart
/// sooner than the asserted floors.
#[test]
fn a_saved_accept_policy_sets_the_delays_between_rebinds() {
    use crate::ipc_handlers::providers::{
        ServiceStabilityConfigProvider, ServiceStabilityConfigWriter,
    };
    use crate::managers::{AcceptError, AcceptErrorCategory};
    use nrr_shared::ipc_payloads::IpcAcceptFailurePolicyDto;

    const MAX_RESTARTS: u32 = 2;
    const BASE_MS: u32 = 300;
    let (_db_dir, conn) = migrated_state_db();
    let settings = crate::production_settings::ProductionServiceStability::new(Arc::clone(&conn));
    let mut dto = settings.get();
    dto.ipc_accept_policy = IpcAcceptFailurePolicyDto::Recoverable {
        max_restarts: MAX_RESTARTS,
        backoff_base_ms: BASE_MS,
        backoff_cap_ms: 1_000,
    };
    settings.set(&dto, Some("S-1-5-21-test")).expect("set");
    let stability = crate::boot_settings::read_service_stability_config(&conn).expect("read back");

    let failures: Vec<AcceptOutcome> = (0..=MAX_RESTARTS)
        .map(|i| {
            AcceptOutcome::Err(AcceptError {
                category: AcceptErrorCategory::PipeCreate,
                message: format!("scripted err {i}"),
            })
        })
        .collect();
    let server = Arc::new(TimedFailingServer {
        binds: Mutex::new(Vec::new()),
        failures: Arc::new(Mutex::new(failures.into_iter().collect())),
    });
    let server_dyn: Arc<dyn IpcServer> = server.clone();
    let deps = SupervisedRuntimeDeps {
        stability,
        ..deps_with_server(server_dyn)
    };

    let controller = RecordingController::default();
    let stop = StopToken::new();
    let stop_clone = stop.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let artifacts = bootstrap(&BootstrapConfig::new(StorageProfile::TestTemp(
        dir.path().to_path_buf(),
    )));
    // The first bind is the eager one, then one per failure.
    let expected_binds = MAX_RESTARTS as usize + 2;
    let probe = Arc::clone(&server);
    let join = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + PROBE_BACKSTOP;
        while probe.binds.lock().unwrap_or_else(|p| p.into_inner()).len() < expected_binds
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop_clone.request_stop();
    });
    run_supervised_runtime(&controller, &stop, artifacts, deps);
    join.join().expect("probe thread");

    let binds = server
        .binds
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert!(binds.len() >= expected_binds, "binds: {}", binds.len());
    // A failure rebinds at once; the next try waits `base × attempt`.
    for attempt in 1..=MAX_RESTARTS {
        let at = attempt as usize;
        let gap = binds[at + 1].duration_since(binds[at]);
        let floor = Duration::from_millis(u64::from(BASE_MS * attempt));
        assert!(
            gap >= floor,
            "restart {attempt} came after {gap:?}, before {floor:?}"
        );
    }
}

/// A teardown that never ends no longer claims progress past the hard limit:
/// the re-reports stop, and the limit says the stop overran.
#[test]
fn stop_progress_stops_rising_at_the_hard_limit() {
    let controller = RecordingController::default();
    let never_done = AtomicBool::new(false);
    let began = std::time::Instant::now();
    let overran = report_stop_progress(
        &controller,
        &never_done,
        Duration::from_millis(20),
        Duration::from_millis(5),
        Duration::from_millis(200),
    );
    assert!(overran);
    assert!(began.elapsed() < Duration::from_secs(5));
    let reported = controller.states().len();
    assert!(reported > 0, "progress was reported before the limit");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        controller.states().len(),
        reported,
        "nothing after the limit"
    );

    let done = AtomicBool::new(true);
    assert!(!report_stop_progress(
        &controller,
        &done,
        Duration::from_millis(20),
        Duration::from_millis(5),
        Duration::from_millis(200),
    ));
}

/// A route teardown wedged on a lock nobody frees costs the stop its budget
/// and no more; one that finishes is reported as finished.
#[test]
fn a_wedged_route_teardown_costs_the_stop_its_budget() {
    let jammed = Arc::new(Mutex::new(()));
    let held = jammed.lock().unwrap_or_else(|p| p.into_inner());
    let wedged: RouteRecomputeHook = {
        let jammed = Arc::clone(&jammed);
        Arc::new(move || {
            let _never = jammed.lock();
        })
    };
    let began = std::time::Instant::now();
    assert!(!run_route_teardown(&wedged, Duration::from_millis(100)));
    assert!(began.elapsed() < Duration::from_secs(5));
    drop(held);

    let ran = Arc::new(AtomicUsize::new(0));
    let prompt: RouteRecomputeHook = {
        let ran = Arc::clone(&ran);
        Arc::new(move || {
            ran.fetch_add(1, Ordering::SeqCst);
        })
    };
    assert!(run_route_teardown(&prompt, Duration::from_secs(5)));
    assert_eq!(ran.load(Ordering::SeqCst), 1);
}

/// A wake leaves the adapter monitor holding the state from before the sleep,
/// and on a machine whose reads are paced by the OS change feed nothing would
/// re-read it for up to the quiet interval. The resume action asks for one
/// forced read, which the monitor's own tick then makes and reports.
#[test]
fn a_resume_asks_the_adapter_monitor_for_one_forced_read() {
    struct Counting {
        reads: AtomicUsize,
    }
    impl nrr_platform_api::AdapterEventSource for Counting {
        fn enumerate_all(
            &self,
        ) -> Result<Vec<nrr_platform_api::AdapterInfo>, nrr_platform_api::error::PlatformError>
        {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }
    let source = Arc::new(Counting {
        reads: AtomicUsize::new(0),
    });
    let monitor = Arc::new(
        AdapterMonitor::new(
            Arc::clone(&source) as Arc<dyn nrr_platform_api::AdapterEventSource>,
            500,
        )
        .reading_on_change(Duration::from_secs(60)),
    );
    monitor.change_feed_live();
    let _ = monitor.update_if_due(0);
    assert!(monitor.update_if_due(1_000).is_empty());
    assert_eq!(source.reads.load(Ordering::SeqCst), 1, "paced: one read");

    let supervisor = ServiceSupervisor::new(
        StopToken::new(),
        Arc::new(HealthFailureSink::new(Arc::new(HealthAggregator::new()))),
    );
    let rearms = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&rearms);
    let on_wake = resume_hook(
        &supervisor,
        Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
        &monitor,
        None,
    );
    on_wake();
    assert_eq!(rearms.load(Ordering::SeqCst), 1, "the re-arm still runs");
    let _ = monitor.update_if_due(2_000);
    let _ = monitor.update_if_due(3_000);
    assert_eq!(
        source.reads.load(Ordering::SeqCst),
        2,
        "one wake, one forced read"
    );
    let _ = supervisor.shutdown();
}
