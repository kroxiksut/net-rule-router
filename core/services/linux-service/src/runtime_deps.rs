//! Linux counterpart of `windows-service/runtime_deps.rs`: assembles the
//! [`SupervisedRuntimeDeps`] the shared supervised runtime consumes.
//!
//! The runtime body itself is OS-neutral and already used by Windows; what was
//! missing on Linux was this wiring, which is why the daemon sat in an idle
//! watchdog loop. With it, Linux gets the same supervisor, the same health
//! aggregation, the same IPC accept task and the same retention jobs.
//!
//! ## What is wired and what is honestly absent
//!
//! Wired: health, IPC, adapter monitoring, operation-status GC, log and audit
//! retention, revision signing with its live recheck, and the enforcement
//! cycle — logind names who is present, the per-principal store supplies their
//! rules, nftables applies the lot in one pass, and `sock_diag` closes the
//! owner's connections that a changed rule left on the old path. The same pass
//! tells each user whether their links carry their rules.
//!
//! The recompute hook is the enforcement cycle's own pass, so every neutral
//! caller that knows a re-arm is due — the adapter monitor, the safety tick, the
//! netlink change observer, the resume watchdog — drives the SAME pass the timer
//! drives, and a tunnel coming up is enforced in the debounce window rather than
//! at the next ten-second tick. Graceful stop tears the policy back out through
//! the same object.
//!
//! Connections reach the neutral consumer through the app-destination tick:
//! procfs lists the sockets and NFLOG reports our own drops
//! (`drop_observation`).
//!
//! Absent, with `None` rather than a stub: the power observer (the neutral
//! resume watchdog covers a wake a few seconds later). The local DNS resolver
//! arms only where systemd-resolved carries the machine's lookups
//! (`dns_stack`). What that costs is concrete rather than abstract: rules
//! naming a domain are enforced only for
//! addresses already in the FQDN cache, and the catch-all kill-switch is NOT
//! part of the plan yet — the daemon states both on every apply instead of
//! implying full coverage.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use nrr_diagnostics::ManualCleanupScope;
use nrr_platform_api::adapters::AdapterMonitor;
use nrr_platform_api::network_change::NetworkChangeObserver;
use nrr_platform_linux::network_change::LinuxNetworkChangeObserver;
use nrr_service_runtime::bootstrap::BootstrapArtifacts;
use nrr_service_runtime::ipc_handlers::event_bus::EventBus;
use nrr_service_runtime::service_tasks::DnsObservationWiring;
use nrr_service_runtime::supervised_runtime::{RouteRecomputeHook, SupervisedRuntimeDeps};
use nrr_service_runtime::{HealthAggregator, IpcServer};

use crate::unix_socket_server::UnixDomainSocketServer;

mod drop_observation;
mod system_dns_diagnostics;

use nrr_platform_api::enforcement::{EgressBindingSource, PolicyEnforcer};
use nrr_platform_linux::logind::LogindActivePrincipals;
use nrr_platform_linux::logind_signals::{LogindLogonSessionObserver, LogindPowerEventObserver};
use nrr_platform_linux::nft_policy_enforcer::NftPolicyEnforcer;
use nrr_service_runtime::app_observation_lookup::{AppObservationLookup, AppObservationStore};
use nrr_service_runtime::dns_observation_consumer::DnsObservationConsumer;
use nrr_service_runtime::per_sid_orchestrator::{RoutePolicySource, RulesProvider};
use nrr_service_runtime::principal_enforcement::{PrincipalEnforcementCycle, PrincipalPlanSource};
use nrr_service_runtime::production_handlers_misc::ProductionRoutePolicySource;
use nrr_service_runtime::production_principal_plan::{
    cache_lookup_over, open_cache_store, open_state_connection, ProductionPrincipalPlanSource,
    StoredEgressBindings,
};
use nrr_service_runtime::production_rules_provider::ProductionRulesProvider;
use nrr_service_runtime::route_apply::PlannedRouteApplier;
use nrr_service_runtime::rule_hostname_seeder::RuleHostnameSeeder;
use nrr_service_runtime::secondary_liveness::SecondaryLivenessTracker;

/// Debounce for adapter state changes, in milliseconds. Matches the Windows
/// wiring: a link that flaps must not produce a burst of recomputes.
const ADAPTER_DEBOUNCE_MS: u64 = 500;
/// How stale the adapter list may get when the kernel's change feed missed an
/// event; between events a read of `/sys/class/net` every second is waste.
const QUIET_ADAPTER_READ: std::time::Duration = std::time::Duration::from_secs(15);

/// Build the dependency bundle for the Linux daemon.
///
/// `health` is passed in rather than created here so the IPC health handler and
/// the supervisor share ONE aggregator. Two instances is a bug the Windows side
/// already paid for: IPC reported `starting` with no components forever, because
/// the aggregator being filled was not the one being read.
pub(crate) fn build_runtime_deps(
    artifacts: &BootstrapArtifacts,
    health: Arc<HealthAggregator>,
    ipc: IpcServerParts,
    event_bus: Arc<EventBus>,
    policy: Option<PolicyStack>,
    dns_observation: Option<DnsObservationWiring>,
    adapter_source: Arc<nrr_platform_linux::adapters::LinuxAdapterSource>,
) -> SupervisedRuntimeDeps {
    nrr_platform_linux::kernel_capabilities::probe_at_start();
    nrr_service_runtime::platform_notices::install_source(
        nrr_platform_linux::kernel_capabilities::reported_slugs,
    );
    nrr_service_runtime::boot_clock::install_source(nrr_platform_linux::boot_clock::since_boot);
    // The policy layer arrives whole rather than field by field: every piece of
    // it is present or absent together, and splitting it into arguments invited
    // a caller to pass half of one.
    if let Some(stack) = policy.as_ref() {
        stack.rules_provider.set_health(Arc::clone(&health));
    }
    let recovery_source = policy
        .as_ref()
        .map(|stack| Arc::clone(&stack.recovery_source));
    let wake_refresh = policy.as_ref().map(|stack| Arc::clone(&stack.wake_refresh));
    let dns_compatibility = policy
        .as_ref()
        .map(|stack| stack.block_notice_center.dns_compatibility());
    // The user whose book stops reading is told at once, alone.
    nrr_service_runtime::rules_book_notice::attach_events(Arc::clone(&event_bus));
    let (
        enforcement,
        app_observations,
        cache_store,
        rule_seeder,
        state_conn,
        liveness,
        rules_provider,
        auto_rules,
        traffic_sampler,
        conn_trace,
        dns_capture,
        service_resolver,
        drop_parts,
        first_contact,
        first_contact_v6,
        fail_closed_posture,
    ) = match policy {
        Some(stack) => (
            Some(stack.cycle),
            Some(stack.app_observations),
            Some(stack.cache_store),
            Some(stack.rule_seeder),
            Some(stack.state_conn),
            Some(stack.liveness),
            Some(stack.rules),
            Some(stack.auto_rules),
            stack.traffic_sampler,
            Some(stack.conn_trace),
            stack.dns_capture,
            Some(stack.service_resolver),
            Some(stack.drop_observation),
            Some(stack.first_contact),
            Some(stack.first_contact_v6),
            Some(stack.fail_closed_posture),
        ),
        None => (
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            crate::dns_stack::DnsCapture::Unavailable,
            None,
            None,
            None,
            None,
            None,
        ),
    };
    // One source, two readers: the monitor that reports link changes and the
    // enforcer that resolves bindings against them. Two enumerations would let
    // the pair disagree about the same machine.
    let adapter_monitor = Arc::new(
        AdapterMonitor::new(
            Arc::clone(&adapter_source) as Arc<dyn nrr_platform_api::adapters::AdapterEventSource>,
            ADAPTER_DEBOUNCE_MS,
        )
        .reading_on_change(QUIET_ADAPTER_READ),
    );

    // One pass, many callers. The hook is the cycle's own tick, so a link
    // change, a wake and the safety tick all converge on the object that
    // serialises passes rather than each recomputing its own view.
    let recompute_hook: Option<RouteRecomputeHook> = enforcement.as_ref().map(|cycle| {
        let cycle = Arc::clone(cycle);
        Arc::new(move || {
            cycle.tick_if_changed_logged("recompute");
        }) as RouteRecomputeHook
    });
    // Learnt addresses wait a short window and share one pass, unless a leak
    // guard is blocking.
    let observation_recompute_hook: Option<RouteRecomputeHook> =
        recompute_hook.clone().map(|hook| {
            let posture = fail_closed_posture.clone();
            nrr_service_runtime::recompute_window::gather(
                hook,
                Arc::new(move || {
                    nrr_service_runtime::recompute_window::window_for(
                        posture.as_ref().is_some_and(|p| p.armed()),
                    )
                }),
            )
        });
    // A resolver request that brings a fact no pass input sees (a new
    // exemption) waits on this one, so it never settles for "unchanged".
    let recompute_now: Option<RouteRecomputeHook> = enforcement.as_ref().map(|cycle| {
        let cycle = Arc::clone(cycle);
        Arc::new(move || {
            cycle.tick_logged("resolver");
        }) as RouteRecomputeHook
    });
    // Stopping must restore the machine: policy left in the kernel by an exited
    // daemon is policy nothing maintains, and its leak-guard `drop` would
    // outlive the service that could explain it.
    // The plan is read at stop time: a machine shutdown keeps everything, a
    // service stop removes routes first and filters last (`lifecycle_matrix`).
    let teardown_hook: Option<RouteRecomputeHook> = enforcement.as_ref().map(|cycle| {
        let cycle = Arc::clone(cycle);
        let state_db_path = artifacts.topology.state_db_path.clone();
        Arc::new(move || {
            use nrr_service_runtime::lifecycle_matrix::{
                leak_guard_armed_at, stop_plan, FilterTeardown, LifecycleInputs, RouteTeardown,
            };
            let reason = nrr_service_runtime::lifecycle::teardown_reason();
            let plan = stop_plan(
                reason,
                LifecycleInputs {
                    leak_guard_armed: leak_guard_armed_at(&state_db_path),
                    keep_rule_routes_on_stop: keep_rule_routes_on_stop(&state_db_path),
                },
            );
            if plan.routes == RouteTeardown::Keep && plan.filters == FilterTeardown::Keep {
                tracing::info!(
                    target: "nrr::enforcement",
                    msg_key = "linux-svc-policy-kept-for-shutdown",
                    reason = ?reason,
                    "filters and routes stay in force through this stop: the machine is going down, or a new version takes over",
                );
            }
            if let Err(reason) = cycle.teardown_with(plan) {
                tracing::error!(
                    target: "nrr::enforcement",
                    msg_key = "linux-svc-policy-teardown-failed",
                    reason = %reason,
                    "policy could NOT be removed on stop: the machine may still be enforcing rules no service is maintaining",
                );
            } else if plan.filters == FilterTeardown::RemoveAll {
                tracing::info!(
                    target: "nrr::enforcement",
                    msg_key = "linux-svc-policy-teardown-ok",
                    "policy removed on stop: filters and owned routes are gone",
                );
            }
        }) as RouteRecomputeHook
    });

    // The local resolver answers for the route-table owner: a query reaches it
    // with no trace of who asked. Read from the last pass, so a query never
    // waits on `loginctl`.
    let routing_principal: nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn =
        match enforcement.as_ref() {
            Some(cycle) => {
                let owner = cycle.route_table_owner();
                Arc::new(move || owner.current().map(|p| p.as_stored().to_owned()))
            }
            None => nrr_service_runtime::dns_stack::routing_principal_from(Arc::new(
                LogindActivePrincipals,
            )),
        };
    // Everyone the last pass served: a rule host is one when any of their
    // books names it.
    let served_principals: Option<nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn> =
        enforcement.as_ref().map(|cycle| {
            let owner = cycle.route_table_owner();
            Arc::new(move || {
                owner
                    .served()
                    .iter()
                    .map(|p| p.as_stored().to_owned())
                    .collect::<Vec<_>>()
            }) as nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn
        });
    if let (Some(center), Some(served)) = (dns_compatibility.as_ref(), served_principals.as_ref()) {
        system_dns_diagnostics::attach(center, Arc::clone(served));
    }
    // Made before the resolver's threads exist, so each can hold a lease on it.
    let task_liveness = Arc::new(
        nrr_service_runtime::task_liveness::TaskLiveness::new(Arc::clone(&health))
            .with_event_bus(Arc::clone(&event_bus)),
    );
    nrr_service_runtime::override_recheck::report_to(Arc::clone(&task_liveness));
    let dns_resolver_controller = match (
        state_conn.as_ref(),
        cache_store.as_ref(),
        recompute_now.as_ref(),
    ) {
        (Some(conn), Some(cache), Some(hook)) => crate::dns_stack::resolver_controller(
            &dns_capture,
            nrr_service_runtime::dns_stack::DnsStackInputs {
                dns_compatibility: dns_compatibility.as_ref().map(Arc::downgrade),
                settings_conn: Arc::clone(conn),
                cache: Arc::clone(cache),
                active_sid: Arc::clone(&routing_principal),
                served_sids: served_principals.clone(),
                recompute_hook: recompute_hook.clone().unwrap_or_else(|| hook.clone()),
                forced_recompute_hook: Some(hook.clone()),
                // While the guard holds, a rule host's name is asked only
                // through the tunnel and its address is withheld otherwise.
                // The resolver answers for the route-table owner, so the
                // guard it honours is that principal's own.
                fail_closed_armed: fail_closed_posture.clone().map(|posture| {
                    let principal = Arc::clone(&routing_principal);
                    Arc::new(move || principal().is_some_and(|p| posture.armed_for(&p)))
                        as Arc<dyn Fn() -> bool + Send + Sync>
                }),
                // Each user's guard holds back only the hosts their rules name.
                fail_closed_armed_for: fail_closed_posture.clone().map(|posture| {
                    Arc::new(move |sid: &str| posture.armed_for(sid))
                        as nrr_service_runtime::dns_stack::PrincipalFlag
                }),
                paused: ipc.routing_pause_terms.as_ref().map(|t| t.paused_view()),
                fake_assembly: None,
                fake_ip_running: None,
                fake_ip_secondary_ready: None,
                resolve_fake_ip_by_owner: false,
                // The additional link's rule hosts are asked through the
                // tunnel, so the provider cannot shape their answers.
                egress: Some(nrr_service_runtime::dns_stack::stored_binding_egress_policy_with_activation(
                    Arc::clone(conn),
                    Arc::clone(&routing_principal),
                    served_principals.clone(),
                    ipc.routing_pause_terms.as_ref().map(|t| t.paused_view()),
                    Arc::new(
                        nrr_service_runtime::production_auto_rule_probe::StoredBindingEgress::new(
                            Arc::new(
                                nrr_service_runtime::production_handlers_misc::ProductionRoutePolicySource::new(
                                    Arc::clone(conn),
                                ),
                            ),
                            Arc::new(nrr_platform_linux::LinuxApi),
                        ),
                    ),
                    ipc.activation_coordinator.as_deref(),
                )),
                auto_rules: auto_rules.clone(),
                // And that user has bound a connection: before that the
                // machine's name resolution stays as it was.
                signed_in: Some({
                    let principal = Arc::clone(&routing_principal);
                    let present = Arc::clone(&routing_principal);
                    nrr_service_runtime::routing_setup::resolver_may_arm(
                        Arc::new(move || principal().is_some()),
                        Arc::new(move || present().into_iter().collect()),
                        Arc::clone(conn),
                    )
                }),
                route_coordinator: None,
                // The same hook the coordinator gives the other platform.
                first_contact,
                first_contact_v6,
                outage_blocks: conn_trace
                    .as_ref()
                    .map(|tee| Arc::clone(tee.ring().outage_blocks())),
                liveness: Some(Arc::clone(&task_liveness)),
            },
        ),
        _ => None,
    };
    if let (Some(source), Some(controller)) = (recovery_source, dns_resolver_controller.as_ref()) {
        let _ = source.set(Arc::downgrade(controller));
    }
    // A refused pass is a verdict on `Apply`, not only a log line.
    if let Some(cycle) = enforcement.as_ref() {
        cycle.set_health(Arc::clone(&health));
    }
    // Besides logind's user edges, the enforcement pass asks logind who is
    // present every few seconds: a sign-in missed while the bus was down, and
    // a resolver whose serve thread died, are looked after from there.
    if let (Some(center), Some(controller)) =
        (dns_compatibility.as_ref(), dns_resolver_controller.as_ref())
    {
        center.attach_resolver(Arc::clone(controller));
    }
    if let Some(center) = dns_compatibility.as_ref() {
        center.attach_browser_settings(Arc::new(
            nrr_platform_linux::browser_dns_settings::LinuxBrowserDnsSettings,
        ));
    }
    if let (Some(cycle), Some(controller)) =
        (enforcement.as_ref(), dns_resolver_controller.as_ref())
    {
        let controller = Arc::clone(controller);
        // The tick also asks again while the arm waits: a binding is not a
        // sign-in, and nothing else would arm a resolver held back for one.
        controller.poll_for_sign_in();
        // The pass just published the foreign tunnels the upstream must avoid.
        let follow_tunnels =
            crate::dns_stack::upstream_follower(&dns_capture, Arc::clone(&controller));
        let dns_compatibility = dns_compatibility.clone();
        cycle.set_presence_listener(Arc::new(move || {
            if let Some(center) = dns_compatibility.as_ref() {
                center.refresh_system_dns_isolation();
            }
            controller.try_tick_observed().log_arming("presence-pass");
            if let Some(follow) = follow_tunnels.as_ref() {
                follow();
            }
        }));
    }
    // What the operator saved through the settings page; the IPC surface
    // stores it, and without this read the daemon ran on the factory values.
    let boot = nrr_service_runtime::boot_settings::read_boot_settings(state_conn.as_ref());
    let logs_dir: PathBuf = artifacts.topology.logs_dir.clone();
    // On Linux the two diverge, unlike Windows where both sit under the data
    // root: logs follow FHS into /var/log, while the audit trail stays under
    // /var/lib with the state it attests to — deliberately out of reach of a
    // logrotate config scoped to /var/log.
    let audit_dir: PathBuf = artifacts.topology.data_dir.join("audit");
    let route_owner = enforcement.as_ref().map(|cycle| cycle.route_table_owner());
    let conn_history = conn_trace
        .as_ref()
        .and_then(|tee| tee.ring().history().cloned());

    SupervisedRuntimeDeps {
        health,
        liveness: Some(task_liveness),
        ipc_server: ipc.server,
        adapter_monitor,
        operation_results: Arc::default(),
        mutation_tokens: ipc.mutation_tokens,
        stability: boot.stability,
        logs_dir,
        log_retention: boot.log_retention,
        // Operational logs only: the cleanup job must never touch the audit
        // trail or exported archives, and saying so explicitly beats relying on
        // a default that could change.
        cleanup_scope: ManualCleanupScope {
            operational_logs: true,
            diagnostic_temp_data: false,
            exported_archives: false,
        },
        audit_dir,
        audit_retention: boot.audit_retention,
        // Revision pruning and the state journal checkpoint run on it.
        state_db_conn: state_conn.clone(),
        principal_enforcement: enforcement,
        startup_filter_pass: None,
        // Counting octets per interface: the mechanism has existed since the
        // adapter port landed and was simply never called here, so the traffic
        // page had nothing to show on Linux.
        traffic_tick: traffic_tick(traffic_sampler, state_conn.as_ref(), route_owner),
        activation_coordinator: ipc.activation_coordinator,
        // The boot check covers what was there at start; this covers an edit
        // made while the daemon runs.
        revision_watch: ipc.revision_watch,
        // Domain rules are only as current as the addresses behind them: without
        // this the cache never refreshes, and a rule naming a domain enforces
        // whatever addresses happened to be known when they were first learnt.
        dns_refresh_orchestrator: cache_store.zip(service_resolver).map(|(store, resolver)| {
            let refresher = nrr_service_runtime::dns_refresh::DnsRefreshOrchestrator::new(
                Arc::new(nrr_platform_api::dns_budget::BudgetedDnsResolver::new(
                    resolver,
                )),
                store,
            );
            // Only hosts a rule names, or that were used lately, are worth
            // re-resolving; the rest age out.
            Arc::new(match rules_provider.clone() {
                Some(rules) => refresher.with_use_gate(
                    nrr_service_runtime::dns_refresh::rule_named_hosts(
                        rules,
                        Arc::new(|| {
                            use nrr_platform_api::active_principals::ActivePrincipalSource;
                            match LogindActivePrincipals.active_principals() {
                                Ok(principals) => principals
                                    .iter()
                                    .map(|p| p.as_stored().to_owned())
                                    .collect(),
                                Err(_) => Vec::new(),
                            }
                        }),
                    ),
                    nrr_service_runtime::dns_refresh::REFRESH_USED_WITHIN,
                ),
                None => refresher,
            })
        }),
        route_recompute_hook: recompute_hook.clone(),
        link_gone_hook: None,
        observation_recompute_hook,
        route_teardown_hook: teardown_hook,
        // Both need the per-principal orchestrator's seeding path, which is not
        // ported. `None` skips the task; a stub would have the daemon claim work
        // it does not do.
        rule_hostname_seeder: rule_seeder,
        // The answer here is a list, so the neutral tasks read
        // `present_principals` below instead.
        active_routing_sid: None,
        dns_observation_source: None,
        dns_observation_consumer: None,
        sign_in_gate: None,
        fake_ip_shutdown: None,
        dns_redirect_release: None,
        conn_observer_shutdown: None,
        conn_observation_source: None,
        conn_observation_consumer: None,
        // The same engine the observation consumer feeds, so the slow proposal
        // tick and anything reading suggestions see one state rather than two.
        auto_rules_engine: auto_rules,
        auto_rule_probe: ipc.auto_probe,
        routing_pause_terms: ipc.routing_pause_terms,
        // The connect-time address notice, for the users who opted in.
        secondary_external_address: match (state_conn.as_ref(), served_principals.clone()) {
            (Some(conn), Some(served)) => Some(secondary_external_address(
                &event_bus,
                conn,
                served,
                Arc::clone(&adapter_source)
                    as Arc<dyn nrr_platform_api::adapters::AdapterEventSource>,
                liveness.clone(),
                ipc.adapters_snapshot.clone(),
            )),
            _ => None,
        },
        // `None` where systemd-resolved does not carry the machine's lookups.
        dns_resolver_controller,
        dns_resolver_mode: nrr_service_runtime::dns_stack::persisted_enforcement_mode(
            state_conn.clone(),
        ),
        // Same bus the socket server drains, so the adapter monitor's
        // `AdaptersChanged` actually reaches a subscribed GUI instead of being
        // published into nothing.
        event_bus: Some(event_bus),
        // The kernel's own change feed: a tunnel coming up re-arms policy in
        // the debounce window, and the adapter monitor reads only when it moves.
        network_change_observer: Some(
            Arc::new(LinuxNetworkChangeObserver) as Arc<dyn NetworkChangeObserver>
        ),
        // An `Up` interface says nothing about the path behind it: a tunnel whose
        // peer is gone still presents one. The probe asks the tunnel's own next
        // hop and feeds the tracker the enforcer reads.
        secondary_liveness_hook: match (state_conn.as_ref(), liveness) {
            (Some(conn), Some(tracker)) => Some(secondary_liveness_hook(
                conn,
                Arc::clone(&adapter_source)
                    as Arc<dyn nrr_platform_api::adapters::AdapterEventSource>,
                tracker,
            )),
            _ => None,
        },
        // logind's sleep edge. Where there is no logind the subscription
        // fails once and the clock-gap watchdog is the only wake signal.
        power_event_observer: Some(Arc::new(LogindPowerEventObserver)),
        // logind's user edges: Mode B and the route pass follow a sign-in at
        // once instead of on the next periodic re-arm.
        logon_session_observer: Some(Arc::new(LogindLogonSessionObserver)),
        rebind_requests: recompute_hook.is_some().then(|| {
            let requests = Arc::new(nrr_service_runtime::power_resume::RebindRequests::new());
            if let Some(refresh) = wake_refresh {
                requests.set_wake_refresh(refresh);
            }
            requests
        }),
        // Application rules learn their destinations from the connections the
        // programs make: procfs lists the sockets, and the store is the same one
        // the planner reads. Our own drops join them where NFLOG can be read.
        // The only drain of these sources, so the trace panel reads it here.
        app_observation: app_observations.as_ref().map(|store| {
            drop_observation::app_observation_wiring(
                Arc::new(nrr_platform_linux::conn_observe::ProcfsConnectionObserver::new()),
                drop_observation::start_nflog,
                drop_parts,
                conn_trace.clone(),
                Arc::clone(store),
            )
        }),
        // The observer reports a socket once; this keeps the destinations of
        // sockets still open from ageing out under them.
        live_connection_refresh: app_observations.as_ref().map(|store| {
            nrr_service_runtime::service_tasks::LiveConnectionRefreshWiring {
                source: Arc::new(nrr_platform_linux::conn_observe::ProcfsLiveConnections::new()),
                store: Arc::clone(store),
            }
        }),
        // What those applications talked to LAST session. Without it every
        // restart starts cold, and an app rule enforces nothing until the
        // program happens to connect again.
        app_destination_memory: match (app_observations, state_conn.as_ref(), rules_provider) {
            (Some(store), Some(conn), Some(rules)) => {
                Some(app_destination_memory(store, rules, conn))
            }
            _ => None,
        },
        dns_observation,
        conn_history,
        // logind is the authority on who is logged in, and every per-user task
        // acts for all of them rather than for whoever happens to be first.
        present_principals: Some(Arc::new(LogindActivePrincipals)),
    }
}

/// Build the production IPC server for the daemon.
///
/// With the policy layer present the socket answers the FULL operation set;
/// without it (no state database) it falls back to the handshake trio, because
/// a registry whose providers cannot read anything would answer every question
/// with a plausible-looking blank.
pub(crate) struct IpcServerParts {
    pub server: Arc<dyn IpcServer>,
    /// The dry-run token store the served surface uses, so the housekeeping
    /// tick can collect what expires. `None` on the handshake-only fallback:
    /// with no state database nothing mints a token to begin with.
    pub mutation_tokens: Option<Arc<nrr_service_runtime::MutationTokenStore>>,
    /// Refreshed by every accept; the watchdog pokes the socket and reads it.
    pub accept_heartbeat: Arc<std::sync::atomic::AtomicU64>,
    /// Held for the life of the daemon. `None` on the handshake-only fallback.
    pub activation_coordinator:
        Option<Arc<nrr_service_runtime::activation_coordinator::ActivationCoordinator>>,
    /// The recheck after an outside write; `None` without a signing key.
    pub revision_watch: Option<nrr_service_runtime::revision_watch::RevisionWatch>,
    /// The automatic main-link pass; `None` on the handshake-only fallback.
    pub auto_probe: Option<nrr_service_runtime::service_tasks::AutoProbeWiring>,
    /// Ends timed pauses; `None` on the handshake-only fallback.
    pub routing_pause_terms: Option<Arc<nrr_service_runtime::routing_pause::RoutingPauseTerms>>,
    /// The rows the interfaces screens read; `None` on the handshake-only
    /// fallback.
    pub adapters_snapshot: Option<
        Arc<nrr_service_runtime::production_handlers_misc::MonitoredAdaptersSnapshotProvider>,
    >,
}

pub(crate) fn build_ipc_server(
    artifacts: &BootstrapArtifacts,
    health: Arc<HealthAggregator>,
    event_bus: Arc<EventBus>,
    stack: Option<&PolicyStack>,
    instance: nrr_platform_linux::daemon_lock::DaemonLock,
    verbosity: Option<nrr_service_runtime::TracingVerbosityHandle>,
) -> IpcServerParts {
    let (
        registry,
        audit,
        mutation_tokens,
        activation_coordinator,
        revision_watch,
        auto_probe,
        routing_pause_terms,
        adapters_snapshot,
    ) = match stack {
        Some(stack) => {
            let surface = crate::ipc_deps::build_ipc_surface(
                Arc::clone(&stack.state_conn),
                open_state_connection(&artifacts.topology.cache_db_path),
                artifacts.topology.data_dir.clone(),
                artifacts.topology.logs_dir.clone(),
                artifacts.topology.data_dir.join("audit"),
                artifacts.topology.state_db_path.clone(),
                artifacts.topology.cache_db_path.clone(),
                artifacts.audit_writer.clone(),
                artifacts.log_writer.clone(),
                Arc::new(nrr_platform_linux::LinuxApi),
                Arc::clone(&stack.cycle),
                Arc::clone(&health),
                Arc::clone(&stack.recovery_source),
                Arc::clone(&event_bus),
                gui_binary_path(),
                Some(Arc::clone(&stack.auto_rules)),
                stack.traffic_sampler.clone(),
                Arc::clone(&stack.cache_store),
                stack.conn_trace.ring(),
                stack.app_enforcement.clone(),
                stack.shared_ip_exemptions.clone(),
                Arc::clone(&stack.local_networks)
                    as Arc<dyn nrr_service_runtime::local_network_source::LocalNetworkSource>,
                stack.conn_trace_log.clone(),
                verbosity,
                // Beside the state database it signs, under the same `0700`.
                Arc::new(nrr_platform_linux::key_store::FileKeyStore::in_state_dir(
                    &artifacts.topology.data_dir,
                )),
                Arc::clone(&stack.service_resolver),
                Arc::clone(&stack.block_notice_center),
                Arc::clone(&stack.block_notice_journal),
                Some(nrr_service_runtime::site_check::held_under_everything(
                    stack.fail_closed_posture.clone(),
                    Arc::new(
                        nrr_service_runtime::production_handlers_misc::ProductionRoutePolicySource::new(
                            Arc::clone(&stack.state_conn),
                        ),
                    ),
                )),
            );
            // The daemon's confirmations; an enforcement pass before this
            // saw none, so the protection held.
            nrr_service_runtime::crash_series::withdraw_on_crash_loop(
                &artifacts.topology.data_dir,
                &surface.override_grants,
                nrr_service_runtime::timed_window::now_ms(),
            );
            nrr_service_runtime::override_grants::install(Arc::clone(&surface.override_grants));
            // The gateways of other VPNs each user let through, and the
            // question that asks for them.
            nrr_service_runtime::vpn_gateway_confirm::wire_production(
                Arc::clone(&stack.state_conn),
                Arc::clone(&event_bus),
            );
            // The service accounts a confirmation covers are read again when
            // the set of units changes, never on an enforcement pass.
            if let Some(rule_override) = surface.deps.rule_override.as_ref() {
                nrr_service_runtime::override_recheck::start_for_service(
                    Arc::clone(rule_override),
                    &nrr_platform_linux::service_set_change::LinuxServiceSetChangeObserver::default(
                    ),
                );
            }
            let mut registry = nrr_service_runtime::IpcHandlerRegistry::new();
            nrr_service_runtime::ipc_handlers::register_production_handlers(
                &mut registry,
                surface.deps,
            );
            (
                registry,
                surface.audit,
                Some(surface.mutation_tokens),
                Some(surface.coordinator),
                surface.revision_watch,
                surface.auto_probe,
                Some(surface.routing_pause_terms),
                Some(surface.adapters_snapshot),
            )
        }
        None => {
            if artifacts.usable_state_db().is_none() {
                tracing::error!(
                    target: "nrr::ipc",
                    msg_key = "linux-svc-no-state-database",
                    "no state database: only the handshake, subscription and health operations \
                     are served — the GUI will show the service as needing recovery",
                );
            }
            // Handshake trio only: nothing here mints a dry-run token, and the
            // privileged mutations whose refusal the audit safeguard protects are
            // not served at all.
            (
                crate::run::serving_registry_with(health, Arc::clone(&event_bus)),
                Arc::new(nrr_service_runtime::NoopIpcAuditEmitter)
                    as Arc<dyn nrr_service_runtime::IpcAuditEmitter>,
                None,
                None,
                None,
                None,
                None,
                None,
            )
        }
    };
    // polkit answers "may this user do this" for callers who cannot elevate
    // themselves — which on this platform is everyone but root. Without it a
    // privileged operation from a normal desktop session has no path at all.
    let router = Arc::new(
        nrr_service_runtime::IpcRouter::new(
            registry,
            audit,
            nrr_service_runtime::ipc::MUTATION_QUEUE_CAPACITY,
        )
        .with_managed_policy_storage(stack.map(|stack| Arc::clone(&stack.state_conn)))
        .with_authority(Arc::new(nrr_platform_linux::polkit::PolkitAuthority)),
    );
    let server = UnixDomainSocketServer::new(router)
        .with_event_bus(event_bus)
        .with_daemon_lock(instance);
    IpcServerParts {
        accept_heartbeat: server.accept_heartbeat(),
        server: Arc::new(server),
        mutation_tokens,
        activation_coordinator,
        revision_watch,
        auto_probe,
        routing_pause_terms,
        adapters_snapshot,
    }
}

/// Remember what routed applications talked to, so the next session's routes
/// exist before those applications connect again.
///
/// Warm-loaded here, before the first pass: the whole point is that the routes
/// are already in place when the program dials, and a load that happened after
/// the first apply would be one session late every time.
fn app_destination_memory(
    observations: Arc<AppObservationStore>,
    rules: Arc<dyn RulesProvider>,
    state_conn: &Arc<std::sync::Mutex<rusqlite::Connection>>,
) -> Arc<nrr_service_runtime::app_destination_memory::AppDestinationMemory> {
    use nrr_platform_api::active_principals::ActivePrincipalSource;
    use nrr_storage::app_destinations::AppDestinationsRepository;

    let unix_millis = |at: std::time::SystemTime| {
        at.duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    };
    let memory = Arc::new(
        nrr_service_runtime::app_destination_memory::AppDestinationMemory::new(
            observations,
            rules,
            Arc::new(|| match LogindActivePrincipals.active_principals() {
                Ok(principals) => principals
                    .iter()
                    .map(|p| p.as_stored().to_owned())
                    .collect(),
                Err(_) => Vec::new(),
            }),
            {
                let conn = Arc::clone(state_conn);
                Arc::new(
                    move |owner: Option<&str>, app: &str, ips: &[std::net::IpAddr], now| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        if let Err(e) = AppDestinationsRepository::new(&guard).upsert(
                            owner,
                            app,
                            ips,
                            unix_millis(now),
                        ) {
                            tracing::warn!(
                                target: "nrr::app-routing",
                                msg_key = "linux-svc-app-destinations-persist-failed",
                                error = %e,
                                "application destinations could not be persisted — continuing",
                            );
                        }
                    },
                )
            },
            {
                let conn = Arc::clone(state_conn);
                Arc::new(move |cutoff| {
                    let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                    let repo = AppDestinationsRepository::new(&guard);
                    let cutoff = unix_millis(cutoff);
                    // Rows past the window can never be enforced again, so the
                    // read is also where they go — no retention task of its own.
                    let _ = repo.prune_before(cutoff);
                    repo.load_confirmed_since(cutoff).unwrap_or_default()
                })
            },
        )
        .with_app_takeover({
            // An address a program takes under the setting is its own, so it
            // starts warm too.
            let conn = Arc::clone(state_conn);
            Arc::new(move |principal: &str| {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                    .load_for_sid(principal)
                    .is_ok_and(|p| p.app_rules_take_all_addresses)
            })
        }),
    );
    let admitted = memory.warm_load(std::time::SystemTime::now());
    if admitted > 0 {
        tracing::info!(
            target: "nrr::app-routing",
            msg_key = "linux-svc-app-destinations-restored",
            admitted,
            "application destinations restored from the previous session",
        );
    }
    memory
}

/// The liveness probe: ask each present principal's tunnel whether it is still
/// there, and feed the answer to the tracker.
///
/// Probing the tunnel's own next hop, not a public address: the question is
/// whether the path through this link works, and a public target would also fail
/// when the far side's internet is down — a different fault with a different
/// remedy. An interface with no gateway (the usual point-to-point tunnel) has no
/// next hop to ask, so it is left unprobed rather than guessed at.
fn secondary_liveness_hook(
    state_conn: &Arc<std::sync::Mutex<rusqlite::Connection>>,
    adapters: Arc<dyn nrr_platform_api::adapters::AdapterEventSource>,
    tracker: Arc<SecondaryLivenessTracker>,
) -> RouteRecomputeHook {
    use nrr_platform_api::active_principals::ActivePrincipalSource;
    use nrr_platform_api::reachability::ReachabilityProbe;

    let conn = Arc::clone(state_conn);
    Arc::new(move || {
        // Nothing to decide while the feature is off; the probe stays silent
        // rather than filling the tracker with evidence nobody reads.
        if tracker.window_secs() == 0 {
            return;
        }
        let Ok(principals) = LogindActivePrincipals.active_principals() else {
            return;
        };
        let Ok(links) = adapters.enumerate_all() else {
            return;
        };
        let probe = nrr_platform_linux::reachability::LinuxIcmpProbe;
        let mut probed: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for principal in principals {
            let bound = {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                nrr_storage::RouteBindingsRepository::new(&guard)
                    .load_for_sid(principal.as_stored())
                    .ok()
                    .and_then(|policy| policy.secondary.map(|b| b.display_name))
            };
            let Some(name) = bound else { continue };
            let Some(link) = links
                .iter()
                .find(|a| a.friendly_name == name || a.adapter_name == name)
            else {
                continue;
            };
            // Two users on one tunnel ask once: the answer is about the link.
            if !probed.insert(link.index) {
                continue;
            }
            let Some(next_hop) = link.gateways.first().copied() else {
                continue;
            };
            let reachable = probe.is_reachable(next_hop, LIVENESS_PROBE_TIMEOUT);
            tracker.record(
                link.index,
                reachable,
                nrr_service_runtime::boot_clock::BootInstant::now(),
            );
        }
    })
}

/// The external-address notice for the users who opted in. There is no route
/// coordinator here, so a user's link is the adapter their binding names, up,
/// with an IPv4, and not declared dead by the liveness probe.
fn secondary_external_address(
    event_bus: &Arc<EventBus>,
    state_conn: &Arc<std::sync::Mutex<rusqlite::Connection>>,
    served: nrr_service_runtime::secondary_external_address::ServedSidsFn,
    adapters: Arc<dyn nrr_platform_api::adapters::AdapterEventSource>,
    liveness: Option<Arc<SecondaryLivenessTracker>>,
    interface_rows: Option<
        Arc<nrr_service_runtime::production_handlers_misc::MonitoredAdaptersSnapshotProvider>,
    >,
) -> nrr_service_runtime::secondary_external_address::ExternalAddressWiring {
    use nrr_service_runtime::secondary_external_address::{
        bound_secondary_link, stored_opt_in, ExternalAddressAnnouncer, ExternalAddressWiring,
        SecondaryLinkOfFn,
    };
    let mut announcer = ExternalAddressAnnouncer::new(
        Arc::clone(event_bus),
        Arc::new(|source| {
            nrr_platform_api::probe_external_ipv4_batch(&[source])
                .first()
                .and_then(|outcome| outcome.address())
        }),
    );
    // The interfaces screens show what the check found, unasked.
    if let Some(rows) = interface_rows {
        announcer = announcer.with_observed_sink(Arc::new(move |commit, address| {
            rows.remember_observed_external(commit, address)
        }));
    }
    let announcer = Arc::new(announcer);
    let link_of: SecondaryLinkOfFn = {
        let conn = Arc::clone(state_conn);
        Arc::new(move |sid: &str| {
            let bound = {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                nrr_storage::RouteBindingsRepository::new(&guard)
                    .load_for_sid(sid)
                    .ok()?
                    .secondary?
                    .display_name
            };
            let links = adapters.enumerate_all().ok()?;
            let link = bound_secondary_link(sid, &links, &bound)?;
            let dead = liveness.as_ref().is_some_and(|tracker| {
                tracker.is_dead(
                    link.interface_index,
                    nrr_service_runtime::boot_clock::BootInstant::now(),
                )
            });
            (!dead).then_some(link)
        })
    };
    ExternalAddressWiring {
        announcer,
        served,
        opted_in: stored_opt_in(Arc::clone(state_conn)),
        link_of,
    }
}

/// How long the tunnel's next hop gets to answer. Short: the tick runs every few
/// seconds, and a probe that outlives its own interval measures nothing.
const LIVENESS_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// Assemble the traffic-counter tick, or `None` when there is nothing to count
/// into.
///
/// The ledger counts a machine's interfaces, and a role is a per-user idea: with
/// two users bound to different additional links the same interface would carry
/// two roles at once. The route-table owner's bindings name them: the routes
/// the figures describe are that user's.
fn traffic_tick(
    sampler: Option<TrafficSamplerHandle>,
    state_conn: Option<&Arc<std::sync::Mutex<rusqlite::Connection>>>,
    route_owner: Option<Arc<nrr_service_runtime::route_table_owner::RouteTableOwner>>,
) -> Option<nrr_service_runtime::TrafficTickDeps> {
    let state_conn = state_conn?;
    let sampler = sampler?;
    let route_owner = route_owner?;

    let roles: nrr_service_runtime::TrafficRoleResolver = {
        let conn = Arc::clone(state_conn);
        Arc::new(move || {
            let Some(principal) = route_owner.current() else {
                return (None, None);
            };
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            match nrr_storage::RouteBindingsRepository::new(&guard)
                .load_for_sid(principal.as_stored())
            {
                Ok(policy) => (
                    policy.primary.map(|b| b.display_name),
                    policy.secondary.map(|b| b.display_name),
                ),
                Err(_) => (None, None),
            }
        })
    };
    let settings: nrr_service_runtime::TrafficSettingsResolver = {
        let access = nrr_service_runtime::production_traffic::ProductionTrafficSettings::new(
            Arc::clone(state_conn),
        );
        Arc::new(move || {
            use nrr_service_runtime::production_traffic::TrafficSettingsAccess;
            access
                .get()
                .unwrap_or(nrr_storage::TrafficStatsSettings::DEFAULT)
        })
    };

    Some(nrr_service_runtime::TrafficTickDeps {
        sampler,
        roles,
        settings,
        timezone: Arc::new(nrr_platform_linux::local_time::LinuxTimeZone),
    })
}

/// The one sampler both readers share. A second one would mean a second
/// connection to the ledger: the tick would count into one and the IPC surface
/// would report from the other.
pub(crate) type TrafficSamplerHandle =
    Arc<std::sync::Mutex<nrr_service_runtime::traffic_sampler::TrafficSampler>>;

/// Open the rebuildable traffic ledger and prime a sampler over the Linux
/// interface counters.
///
/// `None` disables the counter rather than failing the daemon: a machine with a
/// broken ledger still routes, and traffic figures are the one thing here that
/// can be recomputed by simply counting again.
fn open_traffic_sampler(path: &std::path::Path) -> Option<TrafficSamplerHandle> {
    use nrr_platform_linux::interface_traffic::LinuxInterfaceCounterSource;
    use nrr_service_runtime::traffic_sampler::TrafficSampler;
    use nrr_storage::SqliteTrafficStore;

    let opened = match nrr_storage::open_traffic_connection_or_rebuild(path) {
        Ok(opened) => opened,
        Err(e) => {
            tracing::warn!(
                target: "nrr::runtime",
                msg_key = "linux-svc-traffic-db-unavailable",
                error = %e,
                path = %path.display(),
                "traffic-stats DB unavailable; the traffic counter is off",
            );
            return None;
        }
    };
    if let Some(reason) = &opened.rebuilt_reason {
        tracing::info!(
            target: "nrr::runtime",
            msg_key = "linux-svc-traffic-db-recreated",
            path = %path.display(),
            reason = %reason,
            "traffic-stats DB was recreated after an open/migration failure",
        );
    }
    let source = Arc::new(LinuxInterfaceCounterSource::new())
        as Arc<dyn nrr_platform_api::InterfaceCounterSource>;
    match TrafficSampler::new(source, SqliteTrafficStore::new(opened.connection)) {
        Ok(sampler) => Some(Arc::new(std::sync::Mutex::new(sampler))),
        Err(e) => {
            tracing::warn!(
                target: "nrr::runtime",
                msg_key = "linux-svc-traffic-sampler-prime-failed",
                error = %e,
                "traffic sampler could not be primed; the traffic counter is off",
            );
            None
        }
    }
}

/// The GUI binary an autostart entry should point at.
///
/// Derived from the product identity rather than typed here, and resolved next
/// to the daemon: a packaged install puts the two side by side, and pointing an
/// autostart entry at a path nobody ships is worse than declining to write one.
fn gui_binary_path() -> std::path::PathBuf {
    let leaf = nrr_shared::product_identity::BinaryRole::Gui.host_file_name();
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(leaf)))
        .unwrap_or_else(|| std::path::PathBuf::from(leaf))
}

/// The policy layer, built once and shared by everything that acts on it.
///
/// One connection and one cycle, deliberately: the timer pass and the pass the
/// GUI triggers on apply must be the same object, or the two would race to
/// replace the same table with plans read at different moments.
pub(crate) struct PolicyStack {
    pub recovery_source: crate::ipc_deps::DnsRecoverySource,
    pub state_conn: Arc<std::sync::Mutex<rusqlite::Connection>>,
    /// Resolutions behind domain rules: the planner reads it, the DNS refresher
    /// keeps it current.
    pub cache_store: Arc<std::sync::Mutex<dyn nrr_storage::repository::CacheRepository + Send>>,
    /// What applications have been seen connecting to — the expression of an
    /// application rule on a platform whose filter engine has no app context.
    pub app_observations: Arc<AppObservationStore>,
    /// The per-principal rule book, shared with everything that needs to know
    /// which applications are routed where.
    pub rules: Arc<dyn RulesProvider>,
    /// The same provider, concrete: a book that stops reading is reported to
    /// health through it.
    pub rules_provider: Arc<ProductionRulesProvider>,
    /// Companion-domain discovery: what the observed resolutions suggest the
    /// user might want a rule for. Suggests only — the mode decides whether
    /// anything is ever authored.
    pub auto_rules: Arc<nrr_service_runtime::auto_rules::AutoRulesEngine>,
    /// Verdict on whether each bound tunnel is still carrying traffic. Written
    /// by the liveness tick, read by the enforcer when it decides whether the
    /// additional link is available.
    pub liveness: Arc<SecondaryLivenessTracker>,
    /// Resolves the hostnames of a principal's rules into the cache before
    /// anything connects to them — without it a domain rule enforces nothing
    /// until something else happens to resolve the name.
    pub rule_seeder: Arc<RuleHostnameSeeder>,
    /// Folds observed resolutions into the cache, on behalf of whichever
    /// principal the caller names.
    pub dns_consumer: Arc<DnsObservationConsumer>,
    /// Which principal the consumer is acting for. Set immediately before each
    /// call: a resolution belongs to the machine, and every present user's rules
    /// get a look at it.
    pub dns_consumer_subject: Arc<std::sync::Mutex<Option<String>>>,
    pub cycle: Arc<PrincipalEnforcementCycle>,
    /// Each principal's rule conflicts: the planner writes, the IPC surface
    /// reads.
    pub app_enforcement: nrr_service_runtime::app_enforcement_status::AppEnforcementStatus,
    /// The addresses the smart leak-guard spared: the planner writes, the IPC
    /// surface reads.
    pub shared_ip_exemptions: nrr_service_runtime::app_enforcement_status::SharedIpExemptionStatus,
    /// The networks the user keeps reachable under the guard: the planner
    /// honours the answers, the IPC surface lists and records them.
    pub local_networks: Arc<nrr_service_runtime::local_network_source::PolicyLocalNetworkSource>,
    /// Whether the guard holds destinations back: the cycle writes it every
    /// pass, the resolver reads it before answering a rule host.
    pub fail_closed_posture: nrr_service_runtime::app_enforcement_status::FailClosedPostureStatus,
    /// The connection-trace panel: the app-destination tick writes it, the IPC
    /// surface reads it.
    pub conn_trace: Arc<nrr_service_runtime::conn_observation_consumer::ConnTraceTee>,
    /// The tee's "write to the log" window, for the settings writer to move.
    pub conn_trace_log: nrr_service_runtime::boot_settings::ConnTraceLogSwitch,
    /// The ledger both readers share: the housekeeping tick counts into it and
    /// the IPC surface reports from it. Two samplers would be two connections,
    /// one counting and the other answering. `None` leaves the counter off.
    pub traffic_sampler: Option<TrafficSamplerHandle>,
    /// Whether the local DNS resolver can take the machine's lookups.
    pub dns_capture: crate::dns_stack::DnsCapture,
    /// Rule-host lookups, shared by the seeder, the refresher and the history
    /// import: one cached server list, behind the user's hosts-file posture.
    pub service_resolver: Arc<dyn nrr_platform_api::dns::DnsResolverPort>,
    /// What the drop consumer needs, taken by the tick that starts it.
    pub drop_observation: drop_observation::DropObservationParts,
    /// The one notice centre: the drop consumer records into it, the mute
    /// operations reload it.
    pub block_notice_center: Arc<nrr_service_runtime::block_notice_center::BlockNoticeCenter>,
    /// The backlog the centre writes and the journal operations serve.
    pub block_notice_journal:
        Arc<dyn nrr_service_runtime::block_notice_journal_store::BlockNoticeJournalStore>,
    /// Routes a rule host's never-seen addresses before the resolver answers.
    pub first_contact: nrr_service_runtime::dns_resolver_ports::FirstContactFn,
    /// The same for an AAAA answer's addresses.
    pub first_contact_v6: nrr_service_runtime::dns_resolver_ports::FirstContactV6Fn,
    /// Run on a wake: the pass re-reads the network and runs in full.
    pub wake_refresh: Arc<dyn Fn() + Send + Sync>,
}

/// Assemble the policy stack, or explain why the daemon cannot enforce.
///
/// `None` is returned only when the state database is unreachable — without it
/// there are no rules to apply, and a cycle over an empty store would flush the
/// table on every tick, which is a policy decision nobody made.
/// The stored stop setting, read fresh at stop time; a setting that cannot be
/// read is the default.
fn keep_rule_routes_on_stop(state_db_path: &std::path::Path) -> bool {
    use nrr_storage::service_stability_config::{
        RoutingStopPolicy, ServiceStabilityConfigRepository,
    };
    let Ok(conn) = nrr_storage::migration::open_connection(state_db_path) else {
        return false;
    };
    ServiceStabilityConfigRepository::new(&conn)
        .get_or_default()
        .map(|r| r.routing_stop_policy == RoutingStopPolicy::Persist)
        .unwrap_or(false)
}

fn require_supported_managed_policy(conn: &rusqlite::Connection) -> Result<(), String> {
    use nrr_storage::managed_policy_transition::{
        ManagedPolicyRecoveryState, ManagedPolicyTransitionRepository,
    };

    match ManagedPolicyTransitionRepository::new(conn).recovery_state() {
        Ok(ManagedPolicyRecoveryState::Stable(snapshot)) if !snapshot.enabled() => Ok(()),
        Ok(ManagedPolicyRecoveryState::Stable(_)) => {
            Err("enabled managed policy requires verified Linux startup recovery".into())
        }
        Ok(
            ManagedPolicyRecoveryState::RestorePrevious(attempt)
            | ManagedPolicyRecoveryState::ReconcileCommitted(attempt),
        ) => {
            let observation = match observe_pending_managed_nft(&attempt) {
                Ok(()) => "expected nftables policy and hold observed".into(),
                Err(error) => format!("nftables policy or hold could not be verified: {error}"),
            };
            Err(format!(
                "pending managed policy transition requires verified Linux recovery ({observation})"
            ))
        }
        Err(error) => Err(format!(
            "cannot verify managed policy startup state: {error}"
        )),
    }
}

fn observe_pending_managed_nft(
    attempt: &nrr_storage::managed_policy_transition::ManagedPolicyTransition,
) -> Result<(), String> {
    use nrr_platform_linux::nft_apply::{NftCliEnforcement, NftManagedHoldBinding};
    use nrr_platform_linux::nft_managed_hold::NftManagedHoldPlan;
    use nrr_service_runtime::{managed_guard_scope, managed_policy_manifest};
    use nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase;

    let guard = attempt
        .require_guard_binding()
        .map_err(|error| error.to_string())?;
    let expected_context = guard
        .require_platform_context()
        .map_err(|error| error.to_string())?;
    let binding = NftManagedHoldBinding::capture().map_err(|error| error.to_string())?;
    if binding.journal_fingerprint() != *expected_context {
        return Err("managed hold boot or network namespace changed".into());
    }
    let manifest = attempt
        .manifest
        .as_ref()
        .ok_or("managed transition manifest is missing")?;
    let scopes: Vec<_> = managed_guard_scope::compile_manifest(manifest)?
        .into_iter()
        .map(|pair| (pair.principal, pair.destination))
        .collect();
    let hold = NftManagedHoldPlan::new(*guard.nonce(), &scopes)?;
    let plans: Vec<_> = managed_policy_manifest::decode(manifest)?
        .into_iter()
        .map(|pair| match attempt.phase {
            ManagedPolicyTransitionPhase::Committed => pair.proposed,
            _ => pair.previous,
        })
        .collect();
    NftCliEnforcement::new()
        .inspect_managed_plans_while_held(&plans, &hold, &binding)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
#[test]
fn linux_refuses_unreconciled_or_enabled_managed_policy_at_startup() {
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_transition::{
        BeginManagedPolicyTransition, ManagedPolicyTransitionRepository, ManagedTransitionManifest,
        ManagedTransitionSubject,
    };
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    let runner = SqliteMigrationRunner::for_state_db(
        rusqlite::Connection::open_in_memory().expect("open database"),
    );
    runner.run_pending_migrations().expect("migrate");
    let conn = runner.into_connection();
    assert!(require_supported_managed_policy(&conn).is_ok());

    let journal = ManagedPolicyTransitionRepository::new(&conn);
    let current = ManagedPolicyRepository::new(&conn).get().expect("current");
    let managed = ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1001)))
        .expect("managed policy");
    let manifest = ManagedTransitionManifest::new(
        "test-v1".into(),
        vec![ManagedTransitionSubject {
            principal: UserPrincipal::from_linux_uid(1001),
            previous_plan: vec![1],
            proposed_plan: vec![2],
        }],
    )
    .expect("manifest");
    let BeginManagedPolicyTransition::Prepared(attempt) = journal
        .prepare(
            &UserPrincipal::from_linux_uid(0),
            &current,
            &managed,
            &manifest,
            1,
        )
        .expect("prepare")
    else {
        panic!("expected a prepared transition");
    };
    let denied_while_previous_configuration_is_independent =
        require_supported_managed_policy(&conn).is_err();

    assert!(journal.mark_guarded(attempt.id, 2).expect("guard"));
    assert!(journal.begin_apply(attempt.id, 3).expect("apply"));
    assert!(journal.mark_verified(attempt.id, 4).expect("verify"));
    assert!(journal.commit(attempt.id, 5).expect("commit"));
    let denied_while_committed_transition_is_pending =
        require_supported_managed_policy(&conn).is_err();
    assert!(journal.finish(attempt.id).expect("finish"));
    let denied_after_enabled_configuration_is_stable =
        require_supported_managed_policy(&conn).is_err();

    assert!(
        denied_while_previous_configuration_is_independent
            && denied_while_committed_transition_is_pending
            && denied_after_enabled_configuration_is_stable,
        "Linux must refuse a restoring or committed transition, and a stable enabled configuration"
    );
}

pub(crate) fn build_policy_stack(
    artifacts: &BootstrapArtifacts,
    adapters: Arc<nrr_platform_linux::adapters::LinuxAdapterSource>,
    // Coverage notices go to the principal they concern, so the cycle needs the
    // push bus: a user whose settings ask for more protection than the machine
    // can arm learns it from their own window, not from the service log.
    events: Arc<EventBus>,
    dns_capture: crate::dns_stack::DnsCapture,
) -> Option<PolicyStack> {
    // Never behind bootstrap's back: a blocked boot leaves the store alone.
    let conn = open_state_connection(artifacts.usable_state_db()?)?;
    // An ordinary enforcement pass can replace the kernel policy before a
    // pending transition has reconciled.
    let admission = {
        let state = conn.lock().ok()?;
        require_supported_managed_policy(&state)
    };
    if let Err(reason) = admission {
        tracing::error!(
            target: "nrr::enforcement",
            %reason,
            "Linux policy runtime is unavailable; recovery is required",
        );
        return None;
    }
    let state_conn = Arc::clone(&conn);
    let conn_for_stability = Arc::clone(&conn);

    let production_rules = Arc::new(ProductionRulesProvider::new(Arc::clone(&conn)));
    let rules: Arc<dyn RulesProvider> = Arc::clone(&production_rules) as Arc<dyn RulesProvider>;
    let rules_for_stack = Arc::clone(&rules);

    // No cache means domain rules resolve to nothing. Said out loud here,
    // because the plans that follow would otherwise look complete while
    // silently covering only the literal-IP rules.
    // One store, two users: the planner reads resolutions out of it and the
    // refresher writes them in. Two connections would be two writers of one
    // SQLite file.
    let cache_store = match open_cache_store(&artifacts.topology.cache_db_path) {
        Some(store) => store,
        None => {
            tracing::error!(
                target: "nrr::enforcement",
                msg_key = "linux-svc-no-fqdn-cache",
                "no FQDN cache: rules naming a domain will be enforced for NO addresses",
            );
            return None;
        }
    };
    let fqdn_cache = cache_lookup_over(Arc::clone(&cache_store));
    nrr_service_runtime::any_zone_sites::install(Arc::clone(&fqdn_cache));
    // A socket keeps the path it was opened on, so a rule change is visible
    // only once the owner's older connections to its hosts are closed.
    let flow_reset = Arc::new(nrr_service_runtime::plan_flow_reset::PlanFlowReset::new(
        Arc::new(nrr_platform_linux::stale_flows::LinuxStaleFlowReset::new()),
        Arc::clone(&fqdn_cache),
    ));

    nrr_service_runtime::doh_seed::seed_shared_baseline(&conn);
    let mut policy_source =
        ProductionRoutePolicySource::new(conn).with_fqdn_cache(Arc::clone(&fqdn_cache));
    // Where our listener does not answer DNS, the canary that turns browser DoH
    // off is never served: the lockdown is the only way to see those names.
    if !dns_capture.answers_dns() {
        policy_source = policy_source.with_doh_lockdown_forced();
    }
    // Without systemd-resolved there is no system cache to flush, and asking
    // `resolvectl` anyway fails on every edge of the additional route.
    let dns_cache_control: Arc<dyn nrr_platform_api::DnsCacheControlPort> =
        if dns_capture.caches_in_resolved() {
            Arc::new(nrr_platform_linux::dns_redirect::ResolvedDnsCacheControl(
                nrr_platform_linux::dns_redirect::SystemDnsCommands,
            ))
        } else {
            Arc::new(nrr_platform_api::NoopDnsCacheControl)
        };
    let policy: Arc<dyn RoutePolicySource> = Arc::new(policy_source);

    // The same resolver the refresh task uses, pointed at the rule book instead
    // of at expiring cache rows: one asks "what is this name now", the other
    // "what are the names my rules mention".
    // While the guard holds destinations back, a rule host with no cached
    // address has nothing protecting it — the seeder then retries in seconds
    // rather than minutes. The cycle below writes the flag on every pass.
    let fail_closed_posture =
        nrr_service_runtime::app_enforcement_status::FailClosedPostureStatus::new();
    let seed_leak_guard: Arc<dyn nrr_service_runtime::dns_resolver::LeakGuardPosture> = {
        let posture = fail_closed_posture.clone();
        Arc::new(move || posture.armed())
    };
    // Whose routes the service accounts follow, recorded by each pass before
    // the enforcer runs; machine-scope filters follow the same user.
    let route_owner = Arc::new(nrr_service_runtime::route_table_owner::RouteTableOwner::default());
    // The hosts-file bypass is on while any served user wants it; nobody
    // served, or an unreadable row, reads as the default (bypass on).
    let hosts_bypass: Arc<dyn Fn() -> bool + Send + Sync> = {
        let owner = Arc::clone(&route_owner);
        let conn = Arc::clone(&state_conn);
        Arc::new(move || {
            let users: Vec<String> = owner
                .served()
                .iter()
                .map(|p| p.as_stored().to_owned())
                .collect();
            nrr_service_runtime::hosts_bypass::stored_bypass_wanted_by_any(&conn, &users)
        })
    };
    // The additional link's rule hosts are asked through the tunnel, past the
    // provider, by the seeder and the refresh too.
    let rule_host_egress = nrr_service_runtime::dns_stack::stored_binding_egress_policy(
        Arc::clone(&state_conn),
        {
            let owner = Arc::clone(&route_owner);
            Arc::new(move || owner.current().map(|p| p.as_stored().to_owned()))
                as nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn
        },
        Some({
            let owner = Arc::clone(&route_owner);
            Arc::new(move || {
                owner
                    .served()
                    .iter()
                    .map(|p| p.as_stored().to_owned())
                    .collect::<Vec<_>>()
            }) as nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn
        }),
        None,
        Arc::new(
            nrr_service_runtime::production_auto_rule_probe::StoredBindingEgress::new(
                Arc::clone(&policy),
                Arc::new(nrr_platform_linux::LinuxApi),
            ),
        ),
    );
    let service_resolver = crate::dns_stack::rule_host_resolver(
        &dns_capture,
        crate::dns_stack::service_dns_resolver(&dns_capture),
        hosts_bypass,
        rule_host_egress,
    );
    let rule_seeder = Arc::new(
        RuleHostnameSeeder::new(
            Arc::new(nrr_platform_api::dns_budget::BudgetedDnsResolver::new(
                Arc::clone(&service_resolver),
            )),
            Arc::clone(&cache_store),
            Arc::clone(&fqdn_cache),
            Arc::clone(&rules),
        )
        .with_leak_guard_posture(seed_leak_guard),
    );

    let bindings: Arc<dyn EgressBindingSource> =
        Arc::new(StoredEgressBindings::new(Arc::clone(&policy)));
    let bindings_for_trace = Arc::clone(&bindings);
    let bindings_for_drops = Arc::clone(&bindings);
    // One source object behind every reader — the filter path, the route path
    // and the exemption reader must see the same machine.
    let adapter_port: Arc<dyn nrr_platform_api::adapters::AdapterEventSource> = adapters;
    let adapter_port_for_inputs = Arc::clone(&adapter_port);
    let adapter_port_for_drops = Arc::clone(&adapter_port);

    // The tracker turns a stream of probe results into a verdict with
    // hysteresis; the enforcer only ever asks it for the verdict. A tunnel that
    // has never answered a probe is unprobeable, not dead — that rule lives in
    // the tracker, not here.
    // Window 0 = the probe records evidence but never declares anything dead.
    // The saved setting is applied below, so an operator who never opted in
    // keeps the interface-state-only behaviour they had.
    let liveness = Arc::new(SecondaryLivenessTracker::new(0));
    let nft_enforcer = Arc::new(
        NftPolicyEnforcer::new(Arc::clone(&bindings), Arc::clone(&adapter_port))
            .keeping_boot_table()
            .with_liveness({
                let liveness = Arc::clone(&liveness);
                Arc::new(move |ifindex| {
                    !liveness.is_dead(ifindex, nrr_service_runtime::boot_clock::BootInstant::now())
                })
            })
            // Service accounts follow the route-table owner's address pins.
            .with_service_accounts({
                let owner = route_owner.reader();
                let sys_uid_max = nrr_platform_linux::service_account_uids::read_sys_uid_max();
                Arc::new(move |present: &[u32]| {
                    nrr_platform_linux::lower_linux::ServiceAccountScope {
                        owner: owner(),
                        uids: nrr_platform_linux::service_account_uids::service_account_uids(
                            sys_uid_max,
                            present,
                        ),
                    }
                })
            }),
    );
    let enforcer: Arc<dyn PolicyEnforcer> = Arc::clone(&nft_enforcer) as Arc<dyn PolicyEnforcer>;

    // The consumer matches an observed name against a principal's rules, and asks
    // WHICH principal through a callback. With several users present the answer
    // differs per call, so the subject is a slot the caller sets rather than a
    // choice made once here.
    let dns_consumer_subject: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));
    // Discovery reads the SAME observations the cache does: a suggestion the
    // user sees must come from the resolutions that actually happened, not from
    // a second, differently-filtered stream.
    let auto_rules = Arc::new(
        nrr_service_runtime::auto_rules::AutoRulesEngine::new(
            Arc::clone(&rules),
            {
                let conn = Arc::clone(&state_conn);
                Arc::new(move |sid: &str| {
                    let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                    nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                        .load_for_sid(sid)
                        .map(|record| record.auto_rules_mode)
                        // A read failure must not widen what the service may do
                        // on the user's behalf: the default suggests and applies
                        // nothing.
                        .unwrap_or_default()
                })
            },
            Arc::new(nrr_service_runtime::auto_rules::SqliteDismissalStore::new(
                Arc::clone(&state_conn),
            )),
            Arc::new(nrr_service_runtime::auto_rules::SqlitePendingStore::new(
                Arc::clone(&state_conn),
            )),
            std::time::SystemTime::now(),
        )
        .with_primary_health_registry(
            nrr_service_runtime::primary_stall_registry::global_primary_stalls(),
        )
        // The user's mode decides which offers change anything.
        .with_behavior_mode_source({
            let policy = Arc::clone(&policy);
            Arc::new(move |sid: &str| {
                nrr_service_runtime::per_sid_orchestrator::behavior_mode_of(policy.as_ref(), sid)
            })
        })
        // The user's "this site refuses" mark: without it the mark is stored
        // and shown, yet the offers never hear it.
        .with_refusing_anchors(
            nrr_service_runtime::production_local_networks::refusing_anchors_reader(Arc::clone(
                &state_conn,
            )),
        )
        // Without it a `?` verdict or a new suggestion reaches a client only
        // when its screen is reopened.
        .with_event_bus(Arc::clone(&events))
        // The rest mirrors Windows: the user's "offer at once" choice, evidence
        // that survives a restart, the wait for the main-link pass, and no
        // offers while the additional link is down.
        .with_eager_delivery_names({
            let conn = Arc::clone(&state_conn);
            Arc::new(move |sid: &str| {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                    .load_for_sid(sid)
                    .map(|record| record.auto_rules_eager_delivery_names)
                    .unwrap_or(false)
            })
        })
        .with_evidence_store(Arc::new(
            nrr_service_runtime::auto_rules::SqliteEvidenceStore::new(Arc::clone(&state_conn)),
        ))
        .with_main_link_pass_enabled({
            let conn = Arc::clone(&state_conn);
            Arc::new(move |sid: &str| {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                    .load_for_sid(sid)
                    .map(|record| record.primary_probe_auto)
                    .unwrap_or(false)
            })
        })
        // The enforcer's own reading, so an offer sees the link as the rules do.
        .with_secondary_ready({
            let enforcer = Arc::clone(&enforcer);
            Arc::new(move |sid: &str| {
                nrr_platform_api::enforcement::UserPrincipal::from_stored(sid)
                    .is_ok_and(|principal| enforcer.channel_availability(&principal).secondary)
            })
        }),
    );

    let dns_consumer = {
        let subject = Arc::clone(&dns_consumer_subject);
        Arc::new(
            DnsObservationConsumer::new(
                Arc::clone(&rules),
                Arc::clone(&cache_store),
                Arc::clone(&fqdn_cache),
                Arc::new(move || subject.lock().unwrap_or_else(|p| p.into_inner()).clone()),
            )
            .with_auto_rules(Arc::clone(&auto_rules))
            // Names for the hosts the rule index cannot name, so a
            // destination that fails on the main link can be spoken about.
            .with_observed_host_names(
                nrr_service_runtime::observed_host_names::global_observed_host_names(),
            ),
        )
    };

    // One store, two readers: the tick that learns destinations and the planner
    // that turns them into flows. Two would mean the planner reading a memory
    // nobody fills — which is what "app rules do nothing" looked like.
    // One store per user: each user's programs teach only that user's plan,
    // since each user's traffic follows their own table here.
    let app_observations = Arc::new(AppObservationStore::per_principal());
    // The planner writes each principal's rule conflicts, the snapshot handler
    // reads them for the Overlaps screen.
    let app_enforcement = nrr_service_runtime::app_enforcement_status::AppEnforcementStatus::new();
    let shared_ip_exemptions =
        nrr_service_runtime::app_enforcement_status::SharedIpExemptionStatus::new();
    // What rules by path cover, listed and watched off the traffic path. A
    // watched folder that gains or loses a program asks for a pass below.
    let app_folders = Arc::new(nrr_platform_api::app_folders::ProgramFolderIndex::new(
        Arc::new(nrr_platform_linux::app_folders::LinuxProgramFolders::new()),
    ));
    // The "Local networks" list and the planner's exemptions read the same
    // stored answers over the same route table.
    let local_networks = Arc::new(
        nrr_service_runtime::local_network_source::PolicyLocalNetworkSource::new(
            Arc::new(nrr_platform_linux::LinuxApi),
            Arc::clone(&adapter_port),
            Arc::clone(&policy),
            Arc::clone(&rules),
            Arc::clone(&fqdn_cache),
            nrr_service_runtime::production_local_networks::stored_local_network_policy(
                Arc::clone(&state_conn),
            ),
        ),
    );
    // This planner publishes each principal's disposition, so the DNS path can
    // tell "first plan pending" from "nothing carries IPv6".
    nrr_service_runtime::ipv6_disposition::global_ipv6_dispositions().expect_plans();
    let plan_source = Arc::new(
        ProductionPrincipalPlanSource::new(
            rules,
            Arc::clone(&policy),
            Arc::clone(&fqdn_cache),
            Arc::new(
                nrr_platform_linux::app_path_resolver::LinuxAppPathResolver::with_program_folders(
                    Arc::clone(&app_folders),
                ),
            ),
            Arc::clone(&app_observations) as Arc<dyn AppObservationLookup>,
        )
        // The resolvers the egress policy asks through the tunnel ride it, in
        // the table the service accounts follow.
        .with_dns_via_secondary(nrr_service_runtime::dns_egress::global_dns_via_secondary())
        // The blanket block's exemptions: the tunnel-server host routes and the
        // attached subnets, read from the same rtnetlink table the route applier
        // writes to.
        .with_machine_facts(
            Arc::new(nrr_platform_linux::LinuxApi),
            Arc::clone(&adapter_port),
        )
        .with_local_networks(Arc::clone(&local_networks))
        .with_own_route_tables(Arc::new(|table: &nrr_platform_api::RouteTableRef| {
            matches!(table, nrr_platform_api::RouteTableRef::Tagged(n)
                if nrr_platform_linux::policy_routing::is_our_table(*n))
        }))
        // A WireGuard server shows in no route, and any server vanishes with
        // its tunnel; the memory keeps planning around both. The same table
        // the network screen reads.
        .with_tunnel_servers(
            Arc::new(
                nrr_service_runtime::tunnel_server_memory::TunnelServerMemory::over_state_db(
                    Arc::clone(&state_conn),
                ),
            ),
            Some(Arc::new(
                nrr_platform_linux::tunnel_endpoints::LinuxTunnelEndpoints::new(),
            )),
        )
        .with_rule_conflicts(app_enforcement.clone())
        .with_shared_ip_exemption_status(shared_ip_exemptions.clone())
        // A reported local segment too wide to be one reaches the user's screen.
        .with_event_bus(Arc::clone(&events))
        .with_service_accounts(Arc::new(
            nrr_service_runtime::dns_stack::configured_dns_servers_now,
        )),
    );
    let plans: Arc<dyn PrincipalPlanSource> =
        Arc::clone(&plan_source) as Arc<dyn PrincipalPlanSource>;

    // The other half of enforcement: rtnetlink puts the /32s in the table so the
    // traffic the filters permit on the tunnel actually goes there. Without it a
    // route-to-secondary rule reads as a block — the packet takes the default
    // path and meets its own leak-guard drop.
    // Each present user's routes go to a table of their own, so one user's
    // rules never steer another's traffic.
    let routes = Arc::new(
        PlannedRouteApplier::new(
            Arc::new(nrr_platform_linux::LinuxApi),
            adapter_port,
            bindings,
        )
        .with_principal_routing(Arc::new(
            nrr_platform_linux::policy_routing::LinuxPrincipalRouting::for_this_machine(),
        )),
    );

    // A rule host's first contact with a new address: its route goes in
    // before the answer leaves, so the first connect takes the link the rule
    // names instead of the main one until the pass catches up. Each served
    // user's own book decides which of the addresses go into their table; the
    // route table owner's also go into the system one.
    let route_ahead = {
        let owner = Arc::clone(&route_owner);
        let plans = Arc::clone(&plan_source);
        let routes = Arc::clone(&routes);
        let enforcer = Arc::clone(&enforcer);
        Arc::new(move |addresses: &[std::net::IpAddr]| {
            let table_owner = owner.current();
            let mut installed_total = 0;
            for principal in owner.served() {
                let intents = plans.first_contact_routes(
                    &principal,
                    enforcer.channel_availability(&principal),
                    addresses,
                );
                if intents.is_empty() {
                    continue;
                }
                let is_owner = table_owner.as_ref() == Some(&principal);
                let plan = nrr_platform_api::enforcement::EnforcementPlan {
                    principal,
                    flows: Vec::new(),
                    routes: intents,
                    policy_rules: Vec::new(),
                };
                match routes.install_ahead(&plan, is_owner) {
                    Ok(installed) => installed_total += installed,
                    Err(error) => {
                        tracing::warn!(
                            target: "nrr::routes",
                            msg_key = "route-first-contact-install-failed",
                            error = %error,
                            "first-contact routes did not install — the next pass adds them",
                        );
                    }
                }
            }
            installed_total
        })
    };
    let first_contact: nrr_service_runtime::dns_resolver_ports::FirstContactFn = {
        let route_ahead = Arc::clone(&route_ahead);
        Arc::new(move |addresses: &[std::net::Ipv4Addr]| {
            let addresses: Vec<std::net::IpAddr> = addresses
                .iter()
                .copied()
                .map(std::net::IpAddr::V4)
                .collect();
            route_ahead(addresses.as_slice())
        })
    };
    let first_contact_v6: nrr_service_runtime::dns_resolver_ports::FirstContactV6Fn =
        Arc::new(move |addresses: &[std::net::Ipv6Addr]| {
            let addresses: Vec<std::net::IpAddr> = addresses
                .iter()
                .copied()
                .map(std::net::IpAddr::V6)
                .collect();
            route_ahead(addresses.as_slice())
        });

    // The persisted window, if the operator set one. Read once at build: a live
    // change reaches the tracker through the settings writer, exactly as on the
    // other platform.
    if let Ok(guard) = conn_for_stability.lock() {
        if let Ok(config) =
            nrr_storage::service_stability_config::ServiceStabilityConfigRepository::new(&guard)
                .get_or_default()
        {
            liveness.set_window_secs(u64::from(config.secondary_liveness_window_secs));
        }
    }

    // Everything a pass reads, as change numbers: an idle pass then costs a few
    // reads instead of a plan and an `nft` run.
    let (pass_inputs, wake_refresh) = {
        use nrr_platform_api::route_table::RouteTablePort;
        use nrr_service_runtime::pass_inputs::{
            applying_revision, change_hashed, hashed, rule_overrides, table_writes,
            verify_verdicts, FullPassRequest, PassInputs, PLAN_BLIND_STATE_TABLES,
        };
        // Routes and adapters are read again only after the kernel reports a
        // change; a refused subscription leaves them read per call.
        let net_change = nrr_platform_api::net_change::NetChangeGeneration::new();
        let net_subscription = net_change.follow(&LinuxNetworkChangeObserver);
        // The kernel's notices fired while the machine slept.
        let full_pass = FullPassRequest::default();
        let wake_refresh: Arc<dyn Fn() + Send + Sync> = {
            let generation = net_change.clone();
            let full_pass = full_pass.clone();
            Arc::new(move || {
                generation.bump();
                full_pass.request();
            })
        };
        let (adapters_cached, _) = change_hashed(net_change.clone(), move || {
            adapter_port_for_inputs.enumerate_all()
        });
        let (routes_cached, routes_fresh) = change_hashed(net_change, || {
            nrr_platform_linux::LinuxApi.get_ip_forward_table()
        });
        let cache = Arc::clone(&cache_store);
        let observations = Arc::clone(&app_observations);
        let inputs = PassInputs::new()
            .with_full_pass_request(full_pass)
            .with_source("applying", applying_revision())
            .with_source("verdicts", verify_verdicts())
            .with_source("overrides", rule_overrides())
            .with_source(
                "state",
                table_writes(
                    artifacts.topology.state_db_path.clone(),
                    PLAN_BLIND_STATE_TABLES,
                ),
            )
            .with_source(
                "cache",
                Arc::new(move || cache.lock().ok()?.change_generation()),
            )
            .with_source("apps", Arc::new(move || Some(observations.generation())))
            .with_source("app-folders", {
                let folders = Arc::clone(&app_folders);
                Arc::new(move || Some(folders.generation()))
            })
            .with_source("adapters", {
                // Owns the subscription: the feed lives as long as the source.
                Arc::new(move || {
                    let _feed = &net_subscription;
                    adapters_cached()
                })
            })
            .with_cached_own_writes_source("routes", routes_cached, routes_fresh)
            // A VPN's rule landing in front of ours moves nothing else a pass
            // reads. Not an own-writes source: a rule landing mid-pass would be
            // absorbed at settle and wait for the next full pass.
            .with_source(
                "rules-in-front",
                hashed(nrr_platform_linux::policy_routing::rules_in_front_of_ours),
            )
            // What the kernel holds of ours: a `flush ruleset` or `ip rule
            // flush` by another program moves nothing else a pass reads. Own
            // writes, like the routes: the pass is what puts them there.
            .with_own_writes_source("nft", {
                let enforcer = Arc::clone(&nft_enforcer);
                Arc::new(move || enforcer.installed_fingerprint())
            })
            .with_own_writes_source(
                "selectors",
                hashed(nrr_platform_linux::policy_routing::installed_selectors_fingerprint),
            );
        (inputs, wake_refresh)
    };

    // Who paused their routing: the pass leaves them out, which is what takes
    // their nft rules and routes down and, on resume, puts them back. A read
    // that fails pauses nobody — the leak guard is not lifted by a failure.
    let paused_principals: Arc<dyn Fn() -> Vec<String> + Send + Sync> = {
        let conn = Arc::clone(&state_conn);
        Arc::new(move || {
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            nrr_storage::pause_state::RoutingPauseStateRepository::new(&guard)
                .list_paused()
                .unwrap_or_default()
        })
    };

    // Writing the trace to the log is a window that closes by itself, the
    // same one the other platform's observer reads; the sentinel file in the
    // data directory forces it on.
    let conn_trace_log = nrr_service_runtime::boot_settings::ConnTraceLogSwitch::at_boot(
        Some(&conn_for_stability),
        nrr_service_runtime::boot_settings::conn_trace_forced(Some(&artifacts.topology.data_dir)),
    );
    let trace_ring =
        Arc::new(nrr_service_runtime::conn_observation_consumer::ConnectionTraceRing::new(1000));
    // The resolver cannot tell whose lookup a name came from: the machine's
    // names would show in every user's history.
    trace_ring.attach_namer(Arc::new(
        nrr_service_runtime::conn_trace_names::ConnTraceNamer::without_shared_names(),
    ));
    // Each user's connection history, folded from the rows the trace sees.
    trace_ring.attach_history(nrr_service_runtime::conn_history::open_for_service(
        artifacts.topology.conn_history_db_path.clone(),
        Some(Arc::clone(&state_conn)),
    ));
    // Whether each present user's channels carry their rules: pushed to that
    // user, served by the snapshot, and the additional route's status opens and
    // closes the outage list the trace ring keeps.
    let enforcement_status =
        nrr_service_runtime::app_enforcement_status::RouteEnforcementStatus::new();
    nrr_service_runtime::startup_quiet::install(
        i64::try_from(nrr_service_runtime::conn_observation_consumer::now_unix_ms())
            .unwrap_or(i64::MAX),
    );
    enforcement_status.watch_outages(Arc::clone(trace_ring.outage_blocks()));
    // `?` address rules are checked for the connections programs make.
    trace_ring.attach_connection_watch({
        let engine = Arc::clone(&auto_rules);
        Arc::new(move |sid: &str, remote: std::net::SocketAddr| {
            engine.note_verify_connection(sid, remote)
        })
    });

    // Notices about our drops: per user, muted per user, kept for a user whose
    // window is closed, and pushed to that user's connections only.
    let block_notice_journal: Arc<
        dyn nrr_service_runtime::block_notice_journal_store::BlockNoticeJournalStore,
    > = Arc::new(
        nrr_service_runtime::block_notice_journal_store::SqliteBlockNoticeJournalStore::new(
            Arc::clone(&state_conn),
        ),
    );
    let block_notice_center = Arc::new(
        nrr_service_runtime::block_notice_center::BlockNoticeCenter::new()
            .with_event_bus(Arc::clone(&events))
            .with_journal(Arc::clone(&block_notice_journal))
            // A drop into a network the user blocked is named by that network.
            .with_blocked_network(
                nrr_service_runtime::block_notice_center::BlockedNetworks::new(Arc::clone(
                    &rules_for_stack,
                ))
                .into_fn(),
            )
            .with_mute_loader({
                let conn = Arc::clone(&state_conn);
                Arc::new(move |sid: &str| {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
                    let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                    nrr_storage::block_notice_mutes::BlockNoticeMutesRepository::new(&guard)
                        .list_active(sid, now_ms)
                        .unwrap_or_default()
                })
            }),
    );
    trace_ring.attach_dns_compatibility(block_notice_center.dns_compatibility());
    {
        let sources = nrr_service_runtime::production_auto_rule_probe::StoredBindingEgress::new(
            Arc::clone(&policy),
            Arc::new(nrr_platform_linux::LinuxApi),
        );
        block_notice_center
            .dns_compatibility()
            .attach_secondary_status(Arc::new(move |sid| {
                use nrr_service_runtime::production_auto_rule_probe::EgressSources;
                Some(sources.egress_source_ips(sid).1.is_some())
            }));
    }
    let drop_observation = drop_observation::DropObservationParts {
        api: Arc::new(nrr_platform_linux::LinuxApi),
        egress_of: drop_observation::egress_of(
            Arc::clone(&enforcer),
            bindings_for_drops,
            adapter_port_for_drops,
        ),
        notice_sink: drop_observation::notice_sink(Arc::clone(&block_notice_center)),
        log_ndjson: conn_trace_log.flag(),
        // A socket older than the pin that caught it never reaches the tunnel.
        stale_flow_reset: Some(Arc::new(
            nrr_platform_linux::stale_flows::LinuxStaleFlowReset::new(),
        )),
        flow_reset_census: Some(Arc::clone(&fqdn_cache)),
    };

    let cycle = Arc::new(
        PrincipalEnforcementCycle::new(Arc::new(LogindActivePrincipals), plans, enforcer)
            .with_routes(routes)
            .with_route_table_owner(route_owner)
            .with_events(events)
            .with_enforcement_status(enforcement_status)
            .with_primary_suggestion(Arc::new(|| {
                nrr_service_runtime::routing_setup::suggest_primary(&nrr_platform_linux::LinuxApi)
            }))
            .with_fail_closed_posture_status(fail_closed_posture.clone())
            .with_dns_cache_control(dns_cache_control)
            .with_pass_inputs(pass_inputs)
            .with_flow_reset(flow_reset)
            .with_paused_principals(paused_principals)
            .with_keep_routes_when_paused({
                let state_db_path = artifacts.topology.state_db_path.clone();
                Arc::new(move || keep_rule_routes_on_stop(&state_db_path))
            }),
    );
    // A program that appeared in a rule's folder is covered without a restart:
    // the index's worker asks for one pass, after the folder went quiet.
    app_folders.set_listener({
        let cycle = Arc::downgrade(&cycle);
        Arc::new(move || {
            if let Some(cycle) = cycle.upgrade() {
                cycle.tick_if_changed_logged("app-folders");
            }
        })
    });

    // A full reset must empty what these hold in memory, or they write it back.
    nrr_service_runtime::principal_reset::register(
        &(auto_rules.clone()
            as Arc<dyn nrr_service_runtime::principal_reset::PrincipalStateHolder>),
    );
    nrr_service_runtime::principal_reset::register(
        &(block_notice_center.clone()
            as Arc<dyn nrr_service_runtime::principal_reset::PrincipalStateHolder>),
    );

    let discovery_observation = Arc::new(
        nrr_service_runtime::discovery_observation::DiscoveryObservationPipeline::new(
            nrr_service_runtime::discovery_observation::DiscoveryObservationWiring {
                engine: Arc::clone(&auto_rules),
                rules: Arc::clone(&rules_for_stack),
                names: nrr_service_runtime::observed_host_names::global_observed_host_names(),
                egress: Arc::new(
                    nrr_service_runtime::production_auto_rule_probe::StoredBindingEgress::new(
                        Arc::clone(&policy),
                        Arc::new(nrr_platform_linux::LinuxApi),
                    ),
                ),
                probe: Arc::new(crate::ipc_deps::LinkBoundPathProbe),
                cadence: nrr_service_runtime::service_tasks::stored_auto_probe_cadence(Arc::clone(
                    &state_conn,
                )),
                limits: nrr_service_runtime::discovery_observation::stored_probe_limits(
                    Arc::clone(&state_conn),
                ),
                primary_default: nrr_service_runtime::discovery_observation::stored_primary_default(
                    Arc::clone(&state_conn),
                ),
                passive_reset_available: false,
                os_cache_available: false,
            },
        )
        .with_https(
            nrr_service_runtime::site_check::https_head::RustlsHttpsHead::new(Arc::new(
                crate::ipc_deps::LinkBoundPathProbe,
            ))
            .map(|head| Arc::new(head) as Arc<dyn nrr_service_runtime::site_check::HttpsHead>),
        ),
    );

    Some(PolicyStack {
        recovery_source: Arc::default(),
        app_enforcement,
        shared_ip_exemptions,
        local_networks,
        fail_closed_posture: fail_closed_posture.clone(),
        drop_observation,
        block_notice_center,
        block_notice_journal,
        first_contact,
        first_contact_v6,
        dns_capture,
        service_resolver,
        state_conn,
        cache_store,
        app_observations,
        rules: rules_for_stack,
        rules_provider: production_rules,
        auto_rules,
        liveness,
        rule_seeder,
        dns_consumer,
        dns_consumer_subject,
        conn_trace: Arc::new(
            nrr_service_runtime::conn_observation_consumer::ConnTraceTee::new(
                trace_ring,
                Arc::new(nrr_platform_linux::LinuxApi),
                bindings_for_trace,
            )
            .with_log_ndjson_flag(conn_trace_log.flag())
            .with_discovery_observation(discovery_observation),
        ),
        conn_trace_log,
        cycle,
        wake_refresh,
        traffic_sampler: open_traffic_sampler(&artifacts.topology.traffic_db_path),
    })
}
