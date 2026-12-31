//! The per-SID apply stack, carved out of
//! [`super::build_supervised_runtime_deps`] because its interface is narrow —
//! eleven values in, fourteen out, nothing else crosses — which stating
//! explicitly is the point of the split.

// Reads the parent's imports rather than restating sixty `use` lines that
// would then drift.
use super::*;

use nrr_service_runtime::lifecycle_matrix::{orphaned_blocks_at_start, OrphanedBlocks};

/// What the stack needs from the boot bundle.
///
/// Owned clones (every field is an `Arc` or a `Copy`) rather than borrows, so
/// the moved body keeps using `Arc::clone(&x)` exactly as it did inline.
pub(super) struct PerSidApplyInputs<'a> {
    /// A background disk walk found an application the last plan lacked.
    pub app_walk_found: Arc<dyn Fn() + Send + Sync>,
    pub artifacts: &'a BootstrapArtifacts,
    pub cache_refresh_secs: u32,
    pub cache_store: Option<Arc<Mutex<dyn nrr_storage::repository::CacheRepository + Send>>>,
    pub enforcement_writes: Arc<nrr_service_runtime::enforcement_write_gate::EnforcementWriteGate>,
    pub event_bus: Arc<EventBus>,
    pub fake_ip_controller: Arc<nrr_service_runtime::fake_ip::FakeIpController>,
    pub health_agg: Arc<HealthAggregator>,
    /// Raised when a route failure needs the next tick to retry in full.
    pub full_pass: nrr_service_runtime::pass_inputs::FullPassRequest,
    pub id_generator: Arc<ProductionIdGenerator>,
    pub liveness_tracker: Arc<nrr_service_runtime::secondary_liveness::SecondaryLivenessTracker>,
    pub reachability_probe: Arc<dyn nrr_platform_windows::reachability::ReachabilityProbe>,
    pub rebind_requests: Arc<nrr_service_runtime::power_resume::RebindRequests>,
    pub settings_conn: Option<Arc<Mutex<Connection>>>,
    pub sid_registry: Arc<ActiveSidRegistry>,
}

/// What it hands back to the rest of the bundle.
///
/// Fourteen fields because fourteen values were read after the block; naming
/// them is the point. `pause_coordinator` and the block-notice stores stay
/// `Option` for the same reason they always were: a degraded boot with no
/// settings DB still has to come up.
pub(super) struct PerSidApplyStack {
    pub api: Arc<dyn WindowsApiPort>,
    pub app_enforcement: nrr_service_runtime::app_enforcement_status::AppEnforcementStatus,
    pub shared_ip_exemptions: nrr_service_runtime::app_enforcement_status::SharedIpExemptionStatus,
    pub block_all_posture: nrr_service_runtime::app_enforcement_status::BlockAllPostureStatus,
    pub learned_vpn_client_apps:
        Arc<nrr_service_runtime::vpn_client_registry::LearnedVpnClientApps>,
    pub killswitch_drop_registry:
        Arc<nrr_service_runtime::killswitch_drop_registry::KillswitchBlockFilterRegistry>,
    pub main_route_verdicts: Arc<nrr_service_runtime::main_route_verdicts::MainRouteVerdicts>,
    pub dns_resolve_now_slot: Arc<std::sync::OnceLock<Arc<DnsRefreshOrchestrator>>>,
    pub block_notice_mute_store:
        Option<Arc<dyn nrr_service_runtime::block_notice_mute_store::BlockNoticeMuteStore>>,
    pub block_notice_journal_store:
        Option<Arc<dyn nrr_service_runtime::block_notice_journal_store::BlockNoticeJournalStore>>,
    pub block_notice_center: Arc<nrr_service_runtime::block_notice_center::BlockNoticeCenter>,
    pub pause_coordinator: Option<Arc<RoutingPauseCoordinator>>,
    pub fake_ip_replan: Arc<dyn Fn() + Send + Sync>,
    /// The seven values the WFP-session branch produces, all `None` together
    /// when no session could be acquired — that is what makes the degraded
    /// boot a single state instead of seven independent ones.
    pub route_path: RoutePathBundle,
}

/// The apply layer's own verdict on `Apply`, cleared once the engine answers.
const WFP_ENGINE_HEALTH_SOURCE: &str = "wfp-engine";

/// The first pass once the engine answered late. The health verdict comes off
/// only when a pass has really run; until then it is retried here, on the
/// opener's thread, and a stop ends the retries.
fn first_pass_after_late_engine(orch: &PerSidApplyOrchestrator, health: &HealthAggregator) {
    let mut pause = std::time::Duration::from_secs(5);
    let mut reported = false;
    loop {
        if nrr_service_runtime::teardown_in_progress() {
            return;
        }
        match orch.settle_and_recompile() {
            Ok(()) => {
                health.clear_as(WFP_ENGINE_HEALTH_SOURCE, HealthComponent::Apply);
                return;
            }
            Err(e) => {
                if !reported {
                    reported = true;
                    tracing::error!(
                        target: "nrr::per_sid_orchestrator",
                        msg_key = "svc-persid-late-engine-settle-failed",
                        error = %e,
                        "first pass after the filtering engine answered failed — retrying",
                    );
                    health.record_as(
                        WFP_ENGINE_HEALTH_SOURCE,
                        HealthComponent::Apply,
                        nrr_service_runtime::state::ServiceHealthSeverity::Degraded,
                        "the filtering engine answered, but rules could not be applied yet; \
                         the service keeps trying",
                    );
                }
            }
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(std::time::Duration::from_secs(60));
    }
}

/// A dead instance's blocks once the engine answered at start: held for the
/// first pass to adopt while anyone has leak protection on, lifted now when
/// nobody does. Runs before any pass is wired, so every block it finds is an
/// orphan.
fn settle_inherited_blocks(orch: &PerSidApplyOrchestrator, startup: OrphanedBlocks) {
    if startup == OrphanedBlocks::AdoptOnFirstPass {
        return;
    }
    // By id first (robust when enumerate under-reports), then every block the
    // enumerate finds.
    orch.strip_inherited_now();
    match orch.cleanup_wfp_blocks_only() {
        Ok(0) => {}
        Ok(n) => tracing::warn!(
            target: "nrr::runtime",
            msg_key = "svc-persid-startup-blocks-stripped",
            stripped_blocks = n as u64,
            "startup reconciliation: stripped orphaned block/kill-switch \
             WFP filter(s) left by a prior instance",
        ),
        Err(e) => tracing::warn!(
            target: "nrr::runtime",
            msg_key = "svc-persid-startup-block-strip-failed",
            error = %e,
            "startup block-filter reconciliation failed",
        ),
    }
}

pub(super) fn build(inputs: PerSidApplyInputs<'_>) -> PerSidApplyStack {
    // Destructured rather than read through `inputs.x`, so the body below is
    // the same text it was inline and the diff shows a move, not a rewrite.
    let PerSidApplyInputs {
        app_walk_found,
        artifacts,
        cache_refresh_secs,
        cache_store,
        enforcement_writes,
        event_bus,
        fake_ip_controller,
        health_agg,
        full_pass,
        id_generator,
        liveness_tracker,
        reachability_probe,
        rebind_requests,
        settings_conn,
        sid_registry,
    } = inputs;

    // ── Per-SID apply orchestrator ──────────────────────────────────
    // Built only when settings_conn AND cache_store both opened and a
    // WFP session can be acquired. Failure on any of the three drops
    // the orchestrator to `None`; the dispatcher path then falls back
    // to `NoopRulesApplyDispatcher` so the supervisor can still come
    // up in a degraded mode (settings work, rules-apply is a no-op).
    let api: Arc<dyn WindowsApiPort> = Arc::new(ProductionWindowsApi);
    // Shared "unenforced application rules" status. The per-SID
    // orchestrator publishes app rules whose exe resolved to no path
    // into it on every filter compute; the SnapshotInitial handler reads the
    // same clone (Arc inside → same Mutex) for the GUI banner. Created once
    // here so both consumers below share it.
    let app_enforcement = nrr_service_runtime::app_enforcement_status::AppEnforcementStatus::new();
    // Shared smart-kill-switch shared-IP exclusion count, same
    // writer/reader split as `app_enforcement` above.
    let shared_ip_exemptions =
        nrr_service_runtime::app_enforcement_status::SharedIpExemptionStatus::new();
    // Shared block-all posture flag, same writer/reader split.
    let block_all_posture =
        nrr_service_runtime::app_enforcement_status::BlockAllPostureStatus::new();
    // Shared "guard blocking, additional link unresolved" flag. Wider than the
    // block-all one above and read by the two places that must not treat a rule
    // host as covered while it is armed: the DNS handler and the rule-hostname
    // seeder. Created here because the seeder is built before the orchestrator
    // that writes it.
    let fail_closed_posture =
        nrr_service_runtime::app_enforcement_status::FailClosedPostureStatus::new();
    let seed_leak_guard: Arc<dyn nrr_service_runtime::dns_resolver::LeakGuardPosture> = {
        let posture = fail_closed_posture.clone();
        Arc::new(move || posture.armed())
    };
    // Proactive VPN-client exemption — registry of client exe
    // paths whose VPN role was verified by a kill-switch drop. Shared: the
    // per-SID orchestrator folds it into the block-all app-exemption set on
    // every compute; the conn-trace consumer (built later) writes into it; the
    // state DB pre-seeds it below so the exemption survives a restart.
    let learned_vpn_client_apps =
        Arc::new(nrr_service_runtime::vpn_client_registry::LearnedVpnClientApps::new());
    let killswitch_drop_registry = Arc::new(
        nrr_service_runtime::killswitch_drop_registry::KillswitchBlockFilterRegistry::new(),
    );
    // What the user's last "check the main route" pass found for their own
    // rules. Written by the probe runner, read back by the rules snapshot.
    let main_route_verdicts =
        Arc::new(nrr_service_runtime::main_route_verdicts::MainRouteVerdicts::new());
    // Filled once the DNS refresher exists; the apply path holds only this
    // slot, so a rule naming an unresolved host can ask for a resolution
    // without the two construction orders having to meet.
    let dns_resolve_now_slot: Arc<std::sync::OnceLock<Arc<DnsRefreshOrchestrator>>> =
        Arc::new(std::sync::OnceLock::new());
    // One resolve pass at a time: applies can arrive in bursts (import, review,
    // activation) and each pass is a run of live DNS round-trips.
    let dns_resolve_now_busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Block-notice reporting — folds the connection observer's qualifying
    // drops into episodes and logs the notices that survive (see
    // `nrr_service_runtime::block_notice_center`). Shared for the same
    // reason as the registries above: constructed once, read/written by the
    // conn-trace consumer built later.
    //
    // Durable per-SID mute store backing `block-notices.mutes.*`. Built
    // alongside `block_notice_center` (same connection) so the two are
    // wired together at every call site — a mute write that reached the
    // store but not the live ledger would only take effect after a restart.
    let block_notice_mute_store: Option<
        Arc<dyn nrr_service_runtime::block_notice_mute_store::BlockNoticeMuteStore>,
    > = settings_conn.as_ref().map(|conn| {
        Arc::new(
            nrr_service_runtime::block_notice_mute_store::SqliteBlockNoticeMuteStore::new(
                Arc::clone(conn),
            ),
        ) as Arc<dyn nrr_service_runtime::block_notice_mute_store::BlockNoticeMuteStore>
    });
    // Backlog for notices raised with no surface subscribed — the shape a user
    // gets by running the service without the tray. Same connection again.
    let block_notice_journal_store: Option<
        Arc<dyn nrr_service_runtime::block_notice_journal_store::BlockNoticeJournalStore>,
    > = settings_conn.as_ref().map(|conn| {
        Arc::new(
            nrr_service_runtime::block_notice_journal_store::SqliteBlockNoticeJournalStore::new(
                Arc::clone(conn),
            ),
        )
            as Arc<dyn nrr_service_runtime::block_notice_journal_store::BlockNoticeJournalStore>
    });
    let block_notice_center = {
        let mut center = nrr_service_runtime::block_notice_center::BlockNoticeCenter::new()
            .with_event_bus(Arc::clone(&event_bus));
        if let Some(journal) = block_notice_journal_store.clone() {
            center = center.with_journal(journal);
        }
        // A drop into a network the user blocked is named by that network.
        if let Some(conn) = settings_conn.as_ref() {
            let rules: Arc<dyn RulesProvider> =
                Arc::new(ProductionRulesProvider::new(Arc::clone(conn)));
            center = center.with_blocked_network(
                nrr_service_runtime::block_notice_center::BlockedNetworks::new(rules).into_fn(),
            );
        }
        // Mutes are personal and must outlive a restart: without the store a
        // silenced host would start shouting again on every service start.
        match settings_conn.as_ref() {
            Some(conn) => {
                let conn = Arc::clone(conn);
                Arc::new(center.with_mute_loader(Arc::new(move |sid: &str| {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                    nrr_storage::block_notice_mutes::BlockNoticeMutesRepository::new(&guard)
                        .list_active(sid, now_ms)
                        .unwrap_or_default()
                })))
            }
            None => Arc::new(center),
        }
    };
    let (
        per_sid_orchestrator,
        route_coordinator,
        rule_hostname_seeder,
        dns_observation_consumer,
        auto_rules_engine,
        app_destination_memory,
    ): RoutePathBundle = match (settings_conn.as_ref(), cache_store.as_ref()) {
        (Some(state_conn), Some(cache_arc)) => {
            // Opened once everything that holds it exists: routes, the DNS
            // path and the seeders never wait on the filtering engine.
            let session = Arc::new(WfpSession::unopened(Arc::clone(&api)));
            // Switch the planner and seed writer together only once the other
            // producers (including refresh) supply owner-scoped records too.
            const PRINCIPAL_CACHE_READY: bool = false;
            let lookup = SqliteFqdnCacheLookup::new(
                Arc::clone(cache_arc),
                FreshnessThresholds {
                    // Same refresh-cadence floor as the store.
                    fallback_ttl_secs: nrr_domain::decision_lookup::clamp_cache_refresh_secs(
                        cache_refresh_secs,
                    ),
                    ..FreshnessThresholds::default_production()
                },
            );
            let fqdn_cache: Arc<dyn FqdnCacheLookup> = Arc::new(if PRINCIPAL_CACHE_READY {
                lookup.with_principal_cache()
            } else {
                lookup
            });
            nrr_service_runtime::doh_seed::seed_shared_baseline(state_conn);
            // The policy source resolves DoH-resolver HOST entries
            // through the FQDN cache (IP entries need no cache).
            let route_source: Arc<dyn RoutePolicySource> = Arc::new(
                ProductionRoutePolicySource::new(Arc::clone(state_conn))
                    .with_fqdn_cache(Arc::clone(&fqdn_cache)),
            );
            nrr_service_runtime::any_zone_sites::install(Arc::clone(&fqdn_cache));
            let production_rules = ProductionRulesProvider::new(Arc::clone(state_conn));
            // A book that stops reading is a health verdict, not a log line.
            production_rules.set_health(Arc::clone(&health_agg));
            // The user whose book stops reading is told at once, alone.
            nrr_service_runtime::rules_book_notice::attach_events(Arc::clone(&event_bus));
            let rules_provider: Arc<dyn RulesProvider> = Arc::new(production_rules);
            // Swap Noop → Production audit
            // sink when the audit writer is available. Without
            // an audit writer (boot before audit init or
            // missing dir ACLs) the orchestrator silently
            // drops records, same as before.
            let audit: Arc<dyn PerSidApplyAudit> = match artifacts.audit_writer.as_ref() {
                Some(writer) => Arc::new(ProductionPerSidApplyAudit::new(
                    Arc::clone(writer),
                    Arc::clone(&id_generator),
                )),
                None => Arc::new(NoopPerSidApplyAudit),
            };
            // A refused install is a verdict on `Apply`, not only an
            // audit line.
            let audit: Arc<dyn PerSidApplyAudit> =
                Arc::new(nrr_service_runtime::apply_health::ApplyHealthAudit::new(
                    audit,
                    Arc::clone(&health_agg),
                ));
            // Build the route coordinator with cloned providers BEFORE
            // the orchestrator moves them.
            // Routing scope (service- vs app-driven) for the coordinator,
            // read without waiting: DNS answers and relayed flows ask it.
            let rule_scope_provider =
                nrr_service_runtime::route_coordinator::rule_scope_from_store(state_conn);
            // Persist an auto-healed secondary/primary binding
            // (autosave the healed binding + banner).
            // When the coordinator matches a stale stored id to exactly
            // one live adapter by saved name, it calls this to rewrite the
            // stored id + name, ending the per-restart NOT-FOUND churn and
            // making the GUI show the real adapter. Same settings
            // connection; invoked OUTSIDE any recompute lock (the binding
            // was loaded and released before the heal), so no re-entrancy.
            let binding_heal_persist: nrr_service_runtime::route_coordinator::BindingHealPersistFn = {
                let conn = Arc::clone(state_conn);
                Arc::new(
                    move |sid: &str, role: &str, healed_id: &str, healed_name: &str| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        let repo =
                            nrr_storage::route_bindings::RouteBindingsRepository::new(&guard);
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        // Fold the healed id into the binding,
                        // KEEPING the prior GUID in known_stable_ids so either
                        // adapter identity is recognised directly next session
                        // (no dependence on the friendly-name heal re-firing).
                        // Idempotent + no-op when the binding row is absent.
                        match repo.heal_binding_identity(sid, role, healed_id, healed_name, now) {
                            Ok(()) => {
                                tracing::info!(target: "nrr::route-coordinator", msg_key = "svc-persid-binding-healed", sid = %sid, role = role, healed_id = %healed_id, "persisted auto-healed binding (stale id folded into known-id set)")
                            }
                            Err(e) => {
                                tracing::warn!(target: "nrr::route-coordinator", msg_key = "svc-persid-binding-heal-persist-failed", sid = %sid, error = %e, "auto-heal persist: heal_binding_identity failed")
                            }
                        }
                    },
                )
            };
            // Remember the MAC of an adapter a binding resolved to, so the
            // binding survives a GUID + ifindex change (Wi-Fi or Bluetooth
            // after sleep). Widens the identity set only — never moves the
            // binding — hence a callback of its own.
            let binding_anchor_persist: nrr_service_runtime::route_coordinator::BindingAnchorPersistFn = {
                        let conn = Arc::clone(state_conn);
                        Arc::new(move |sid: &str, role: &str, anchor_id: &str| {
                            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                            let repo = nrr_storage::route_bindings::RouteBindingsRepository::new(&guard);
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            if let Err(e) = repo.remember_stable_id(sid, role, anchor_id, now) {
                                tracing::warn!(target: "nrr::route-coordinator", msg_key = "svc-persid-mac-anchor-persist-failed", sid = %sid, error = %e, "MAC anchor persist failed");
                            }
                        })
                    };
            // The user's own answers about local networks, read per resolve so
            // a change in Settings lands on the next reconcile.
            let local_network_policy: nrr_service_runtime::route_coordinator::LocalNetworkPolicyFn =
                nrr_service_runtime::production_local_networks::stored_local_network_policy(
                    Arc::clone(state_conn),
                );
            // Safe-disable (ROUTE-half) — the route coordinator gates
            // EVERY recompute on the persistent pause flag, so a paused
            // user's routes are never (re)installed by any re-drive path
            // (active-user listener, 30 s tick, apply-trigger, boot).
            // Reads the SAME settings DB the rules/scope providers use, so
            // it is only ever locked outside a recompute (no re-entrancy).
            let pause_reader: nrr_service_runtime::route_coordinator::PausedCheckFn = {
                use nrr_service_runtime::route_coordinator::PausedRouteDisposition;
                let conn = Arc::clone(state_conn);
                Arc::new(move |sid: &str| {
                    // Poisoned lock → treat as not-paused (Active), matching
                    // the prior forgiving behaviour (never lock a user out).
                    let Ok(g) = conn.lock() else {
                        return PausedRouteDisposition::Active;
                    };
                    let paused = nrr_storage::pause_state::RoutingPauseStateRepository::new(&g)
                        .is_paused(sid)
                        .unwrap_or(false);
                    if !paused {
                        return PausedRouteDisposition::Active;
                    }
                    // Honour the stop-policy
                    // read FRESH under the same lock: Persist keeps the /32
                    // rule-routes (work/corp adapter keeps carrying matched
                    // traffic), Teardown (default) full-clears. Read from the
                    // SAME settings DB `teardown_routes` uses so the safety
                    // tick and the pause action agree.
                    let persist = matches!(
                                nrr_storage::service_stability_config::ServiceStabilityConfigRepository::new(&g)
                                    .get_or_default()
                                    .map(|r| r.routing_stop_policy),
                                Ok(nrr_storage::service_stability_config::RoutingStopPolicy::Persist)
                            );
                    if persist {
                        PausedRouteDisposition::KeepSecondaryHosts
                    } else {
                        PausedRouteDisposition::ClearAll
                    }
                })
            };
            // The observed tunnel servers survive a restart: the catch-all refuses
            // to arm without a server hole. Same connection as the other callbacks.
            let (server_ip_persist, server_ip_loader) = {
                use nrr_service_runtime::tunnel_server_memory::persistence_over;
                persistence_over(Arc::clone(state_conn))
            };
            // Alongside the per-SID WFP orchestrator, the
            // `SecondaryRouteCoordinator` drives the system route table for
            // every served user (real interface routing of IP/FQDN/
            // domain-suffix/zone rules out the secondary adapter); it shares the
            // orchestrator's providers, cloned before the orchestrator consumes
            // them.
            let route_coord = Arc::new(
                nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator::new(
                    Arc::clone(&api) as Arc<dyn nrr_platform_api::route_table::RouteTablePort>,
                    Arc::clone(&rules_provider),
                    Arc::clone(&route_source),
                    Arc::clone(&fqdn_cache),
                    rule_scope_provider,
                )
                .with_enforcement_write_gate(Arc::clone(&enforcement_writes))
                .with_tray_registry(&sid_registry)
                .with_binding_heal_persist(binding_heal_persist)
                .with_binding_anchor_persist(binding_anchor_persist)
                // Tells "the adapter was removed" apart from "the adapter
                // is here and its driver will not start" — the enumeration
                // reports both as nothing, and they need opposite advice.
                .with_device_status(Arc::new(
                    nrr_platform_windows::device_status::WindowsNetworkDeviceStatus,
                ))
                .with_local_network_policy(local_network_policy)
                .with_bootstrap_server_persistence(server_ip_persist, server_ip_loader)
                .with_pause_state(pause_reader)
                .with_liveness_probe(
                    Arc::clone(&liveness_tracker),
                    Arc::clone(&reachability_probe),
                )
                // Same store the connection observer fills and the per-SID
                // filter codegen reads: an application rule's route and its
                // permit must be derived from one set of destinations.
                .with_app_observations(
                    nrr_service_runtime::app_observation_lookup::global_app_observations(),
                )
                // DNS-over-secondary — the SAME flag the egress policy
                // reads, so the resolver /32 routes and the source-bound
                // query sockets can never disagree about the path.
                .with_dns_via_secondary(nrr_service_runtime::dns_egress::global_dns_via_secondary())
                // So "your rules are not in force, and here is why" reaches
                // the GUI banner and the tray instead of only the log.
                .with_event_bus(Arc::clone(&event_bus)),
            );
            // The rule-hostname seeder resolves the active user's
            // `ExactFqdn` rule hostnames into the FQDN cache so domain
            // rules actually produce routes/filters. Shares the cache +
            // rules provider + FQDN lookup. The resolver is the
            // hosts-bypass decorator, so a hosts/adblock loopback pin no
            // longer starves rule seeding.
            let seeder_active_sid: nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn = {
                let reg = Arc::clone(&sid_registry);
                let coord = Arc::clone(&route_coord);
                Arc::new(move || coord.effective_routing_sid(&reg.active_sids()))
            };
            let seeder_served: nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn = {
                let reg = Arc::clone(&sid_registry);
                let coord = Arc::clone(&route_coord);
                Arc::new(move || coord.served_sids(&reg.active_sids()))
            };
            let seeder = nrr_service_runtime::rule_hostname_seeder::RuleHostnameSeeder::new(
                build_hosts_bypass_resolver(
                    Some(Arc::clone(state_conn)),
                    Some(Arc::clone(&seeder_served)),
                    Some(build_dns_egress_policy(
                        &route_coord,
                        Arc::clone(&seeder_active_sid),
                        // The pause registry is built later: a paused
                        // user's host still asks through the tunnel here.
                        Some(nrr_service_runtime::dns_stack::egress_rule_hosts(
                            Arc::clone(state_conn),
                            Arc::clone(&seeder_active_sid),
                            Some(Arc::clone(&seeder_served)),
                            None,
                        )),
                    )),
                ),
                Arc::clone(cache_arc),
                Arc::clone(&fqdn_cache),
                Arc::clone(&rules_provider),
            );
            let seeder = if PRINCIPAL_CACHE_READY {
                use nrr_platform_api::hosts_file::OsHostsFileReader;
                use nrr_service_runtime::dns_egress::PrincipalSourceLookup;
                use nrr_service_runtime::rule_hostname_seeder::secondary_seed_lookup;

                let coordinator = Arc::clone(&route_coord);
                let source: Arc<PrincipalSourceLookup> = Arc::new(move |sid| {
                    if !seeder_served().iter().any(|owner| owner == sid) {
                        return None;
                    }
                    coordinator.resolve_secondary_dns_source(sid)
                });
                let settings = Arc::clone(state_conn);
                let lookup = secondary_seed_lookup(
                    Arc::clone(&source),
                    Arc::new(OsHostsFileReader::new()),
                    move |sid| {
                        let conn = settings.lock().ok()?;
                        let bindings =
                            nrr_storage::route_bindings::RouteBindingsRepository::new(&conn);
                        Some(bindings.load_for_sid(sid).ok()?.resolve_hosts_bypass)
                    },
                );
                seeder.with_scoped_secondary(source, lookup)
            } else {
                seeder
            };
            let route_seeder = Arc::new(
                // While the guard blocks an unresolved link, a rule host
                // with no cached address is an unprotected one — retry in
                // seconds instead of minutes until it has one.
                seeder.with_leak_guard_posture(Arc::clone(&seed_leak_guard)),
            );
            // Carry the destinations of applications routed over the
            // additional link across restarts. An application rule is
            // pinned to that link for every destination, but only a host
            // route derived from an already-known address can put a flow
            // there — so without this every session refuses each of the
            // app's addresses once before learning it. The same
            // observation store the conn-trace consumer writes and the
            // codegen reads, so a
            // remembered destination is indistinguishable from a live one.
            let app_destination_memory = Arc::new(
                nrr_service_runtime::app_destination_memory::AppDestinationMemory::new(
                    nrr_service_runtime::app_observation_lookup::global_app_observations(),
                    Arc::clone(&rules_provider),
                    {
                        // Every served user: each one's application rules
                        // start warm, not only the routing user's.
                        let reg = Arc::clone(&sid_registry);
                        let coord = Arc::clone(&route_coord);
                        Arc::new(move || coord.served_sids(&reg.active_sids()))
                    },
                    {
                        let conn = Arc::clone(state_conn);
                        Arc::new(move |owner: Option<&str>, app: &str, ips: &[_], now| {
                            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                            if let Err(e) =
                                nrr_storage::app_destinations::AppDestinationsRepository::new(
                                    &guard,
                                )
                                .upsert(
                                    owner,
                                    app,
                                    ips,
                                    unix_millis(now),
                                )
                            {
                                tracing::warn!(
                                    target: "nrr::app-routing",
                                    msg_key = "svc-persid-app-destination-persist-failed",
                                    error = %e,
                                    "failed to persist application destinations — continuing",
                                );
                            }
                        })
                    },
                    {
                        let conn = Arc::clone(state_conn);
                        Arc::new(move |cutoff| {
                            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                            let repo =
                                nrr_storage::app_destinations::AppDestinationsRepository::new(
                                    &guard,
                                );
                            let cutoff = unix_millis(cutoff);
                            // Rows past the window can never be enforced
                            // again, so the read is also where they go: one
                            // statement, on a path that already holds the
                            // lock, instead of a retention task of its own.
                            let _ = repo.prune_before(cutoff);
                            repo.load_confirmed_since(cutoff).unwrap_or_default()
                        })
                    },
                )
                .with_app_takeover({
                    // An address a program takes under the setting is its own,
                    // so it starts warm too.
                    let conn = Arc::clone(state_conn);
                    Arc::new(move |sid: &str| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                            .load_for_sid(sid)
                            .is_ok_and(|p| p.app_rules_take_all_addresses)
                    })
                }),
            );
            // Before the first apply: the routes must exist ahead of the
            // applications' first connections, which is the whole point.
            app_destination_memory.warm_load(std::time::SystemTime::now());
            // DNS-observation consumer: matches observed resolutions
            // against the active user's suffix/zone/exact rules and
            // caches the matches. Console-SID-aware: route through the
            // coordinator's effective-routing-SID gate so suffix/zone
            // rules get cached for the active CONSOLE user under
            // service-driven scope with no tray (otherwise only ExactIp
            // enforces from boot).
            // OS resolver-cache reader for the seed path
            // (`seed_from_os_cache`). Windows reads the real cache;
            // other targets get the no-op (empty) reader — the
            // policy/mechanism seam: neutral port, per-OS mechanism.
            let dns_cache_read: Arc<dyn nrr_platform_windows::DnsCacheReadPort> = {
                #[cfg(target_os = "windows")]
                {
                    Arc::new(nrr_platform_windows::WindowsDnsCacheRead::new())
                }
                #[cfg(not(target_os = "windows"))]
                {
                    Arc::new(nrr_platform_windows::NoopDnsCacheRead)
                }
            };
            // Companion-domain discovery. Built here because
            // the DNS-observation consumer below is its feed; the rule
            // AUTHOR is attached later, once the activation coordinator
            // exists. The mode comes straight from the caller's own per-SID
            // `secondary_block_policy` row, so a user who turned discovery
            // off pays nothing at all.
            let auto_rules_engine = Arc::new(
                nrr_service_runtime::auto_rules::AutoRulesEngine::new(
                    Arc::clone(&rules_provider),
                    {
                        let conn = Arc::clone(state_conn);
                        Arc::new(move |sid: &str| {
                            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                            nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                                .load_for_sid(sid)
                                .map(|record| record.auto_rules_mode)
                                // A read failure must not silently widen
                                // what the service may do on the user's
                                // behalf, so fall back to the default
                                // (`suggest`, which applies nothing).
                                .unwrap_or_default()
                        })
                    },
                    Arc::new(nrr_service_runtime::auto_rules::SqliteDismissalStore::new(
                        Arc::clone(state_conn),
                    )),
                    Arc::new(nrr_service_runtime::auto_rules::SqlitePendingStore::new(
                        Arc::clone(state_conn),
                    )),
                    std::time::SystemTime::now(),
                )
                // Same per-SID row as the mode: whether the user asked for
                // delivery-named hosts to be offered without waiting for the
                // evidence. A read failure leaves them not opted in.
                .with_eager_delivery_names({
                    let conn = Arc::clone(state_conn);
                    Arc::new(move |sid: &str| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                            .load_for_sid(sid)
                            .map(|record| record.auto_rules_eager_delivery_names)
                            .unwrap_or(false)
                    })
                })
                // The user's mode decides which offers change anything.
                .with_behavior_mode_source({
                    let policy = Arc::clone(&route_source);
                    Arc::new(move |sid: &str| {
                        nrr_service_runtime::per_sid_orchestrator::behavior_mode_of(
                            policy.as_ref(),
                            sid,
                        )
                    })
                })
                .with_event_bus(Arc::clone(&event_bus))
                // Evidence across restarts: without it a machine that
                // restarts a few times a day never reaches the second
                // window a proposal needs.
                .with_evidence_store(Arc::new(
                    nrr_service_runtime::auto_rules::SqliteEvidenceStore::new(Arc::clone(
                        state_conn,
                    )),
                ))
                // Suggestions wait for the additional route: with it down
                // every address already travels the main link, so there is
                // no half-loaded page to offer a fix for. Same resolve the
                // reconcile does, once per 10 s tick.
                .with_refusing_anchors(
                    nrr_service_runtime::production_local_networks::refusing_anchors_reader(
                        Arc::clone(state_conn),
                    ),
                )
                // A third-party host is only worth a question once the
                // main link has answered for it, so the offer waits while
                // an answer can still arrive. Read live: switching the pass
                // off releases the held questions on the next tick.
                .with_main_link_pass_enabled({
                    let conn = Arc::clone(state_conn);
                    Arc::new(move |sid: &str| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                            .load_for_sid(sid)
                            .map(|record| record.primary_probe_auto)
                            .unwrap_or(false)
                    })
                })
                .with_secondary_ready({
                    let coord = Arc::clone(&route_coord);
                    Arc::new(move |sid: &str| coord.resolve_egress_ifindexes(sid).1.is_some())
                })
                .with_primary_health_registry(
                    nrr_service_runtime::primary_stall_registry::global_primary_stalls(),
                ),
            );
            let observe_consumer = Arc::new(
                nrr_service_runtime::dns_observation_consumer::DnsObservationConsumer::new(
                    Arc::clone(&rules_provider),
                    Arc::clone(cache_arc),
                    Arc::clone(&fqdn_cache),
                    {
                        let reg = Arc::clone(&sid_registry);
                        let coord = Arc::clone(&route_coord);
                        Arc::new(move || coord.effective_routing_sid(&reg.active_sids()))
                    },
                )
                // Every signed-in user's suffix and zone hosts reach the
                // cache their routes are built from, not only the first's.
                .with_present_principals({
                    let reg = Arc::clone(&sid_registry);
                    let coord = Arc::clone(&route_coord);
                    Arc::new(move || coord.served_sids(&reg.active_sids()))
                })
                .with_dns_cache_read(dns_cache_read)
                // Silence the collateral WARN while fake-IP is live: the
                // relay steers those hosts onto the primary by name, so the
                // shared IP is no longer forcing them out the secondary.
                .with_fake_ip_gate({
                    let controller = Arc::clone(&fake_ip_controller);
                    Arc::new(move || controller.is_running())
                })
                // Collateral pin gate: while the secondary is
                // unusable (the gated resolve yields no secondary interface,
                // or a fail-closed block-all is armed) a shared-IP collateral
                // is logged as "pin skipped" instead of "egresses the
                // secondary". Same usability source of truth the conn-observe
                // live-secondary drop counter reads.
                // Judged for the lead user, whose collateral this consumer
                // reports.
                .with_secondary_usable_gate({
                    let reg = Arc::clone(&sid_registry);
                    let coord = Arc::clone(&route_coord);
                    let posture = block_all_posture.clone();
                    Arc::new(move || {
                        if posture.armed() {
                            return false;
                        }
                        coord
                            .effective_routing_sid(&reg.active_sids())
                            .map(|sid| coord.resolve_egress_ifindexes(&sid).1.is_some())
                            .unwrap_or(false)
                    })
                })
                // The observations this consumer discards are
                // the companion candidates. Feeding them costs one hash
                // insert per observation on a drain that already runs.
                .with_auto_rules(Arc::clone(&auto_rules_engine))
                // The same discarded observations, kept as names so
                // the connection observer can say WHICH host is
                // failing on the main link, and the census can count
                // a direct site seen before a rule host took its address.
                .with_observed_host_names(
                    nrr_service_runtime::observed_host_names::global_observed_host_names(),
                ),
            );
            // Per-filter apply-failure mode tracks the admin's stored
            // `ApplyFailurePolicy` (Settings → Routing behavior). Read
            // fresh on every apply so a mid-session change takes effect
            // on the next reconcile/recompile. Map: best-effort → skip
            // un-materializable filters; all-or-nothing / pre-flight →
            // strict (one bad filter aborts the whole revision).
            let failure_mode_source: nrr_service_runtime::per_sid_orchestrator::FilterFailureModeSource = {
                        let conn = Arc::clone(state_conn);
                        Arc::new(move || {
                            let slug = {
                                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                                nrr_storage::policy_settings::ApplyFailurePolicySettingsRepository::new(&guard)
                                    .get_or_default()
                                    .map(|r| r.policy)
                                    .unwrap_or_else(|_| {
                                        nrr_storage::policy_settings::DEFAULT_POLICY_SLUG.to_string()
                                    })
                            };
                            match slug.as_str() {
                                "best-effort" => FilterFailureMode::BestEffort,
                                // all-or-nothing + pre-flight-then-all-or-nothing
                                _ => FilterFailureMode::Strict,
                            }
                        })
                    };
            // Kill-switch: the orchestrator
            // resolves the active user's secondary (VPN) interface and
            // catch-all exemptions through the route coordinator — the
            // same resolution that drives the route table — so the
            // kill-switch pins its egress condition to the live
            // interface and never traps the tunnel / LAN / DHCP. Read
            // fresh on every apply (a secondary reconnect changes the LUID /
            // server IP). Returns `None` → kill-switch off (fail-open).
            let kill_switch_resolver: nrr_service_runtime::per_sid_orchestrator::KillSwitchResolver = {
                        let coord = Arc::clone(&route_coord);
                        Arc::new(move |sid: &str, machine: &nrr_service_runtime::machine_reading::MachineReading| {
                            coord.kill_switch_exemptions(sid, machine)
                        })
                    };
            // What policy may do about IPv6 for this SID: the same
            // coordinator, because the answer is a fact about the links it
            // already resolves.
            let ipv6_guard_resolver: nrr_service_runtime::per_sid_orchestrator::Ipv6GuardResolver = {
                let coord = Arc::clone(&route_coord);
                Arc::new(move |sid: &str, machine: &nrr_service_runtime::machine_reading::MachineReading| {
                            coord.ipv6_guard(sid, machine)
                        })
            };
            // This orchestrator publishes each SID's disposition, so the DNS
            // path can tell "first plan pending" from "nothing carries IPv6".
            nrr_service_runtime::ipv6_disposition::global_ipv6_dispositions().expect_plans();
            // Fail-closed exemptions: resolved even
            // when the secondary is gone, so a fail-closed block-all
            // (mode B) keeps LAN / manageability and lets the tunnel
            // reconnect. Same route coordinator, different entrypoint.
            let fail_closed_exemptions_resolver: nrr_service_runtime::per_sid_orchestrator::FailClosedExemptionsResolver = {
                        let coord = Arc::clone(&route_coord);
                        Arc::new(move |sid: &str, machine: &nrr_service_runtime::machine_reading::MachineReading| {
                            coord.fail_closed_exemptions(sid, machine)
                        })
                    };
            // Which link each connection rides, so a flow sweep spares one
            // on a tunnel the user runs beside ours.
            let flow_links_resolver: nrr_service_runtime::per_sid_orchestrator::FlowLinksResolver = {
                let coord = Arc::clone(&route_coord);
                Arc::new(move |sid: &str, machine: &nrr_service_runtime::machine_reading::MachineReading| {
                            coord.flow_links(sid, machine)
                        })
            };
            // The one reading of the machine each compute hands the three
            // resolvers above, so a pass enumerates it once.
            let machine_reader: nrr_service_runtime::per_sid_orchestrator::MachineReader = {
                let coord = Arc::clone(&route_coord);
                Arc::new(move || coord.read_machine())
            };
            // Learned VPN client apps: pre-seed the
            // verified-client registry from the state DB so the proactive
            // app-scoped exemption arms on the FIRST compute of the
            // session. Survivors only: a since-uninstalled client must not
            // keep its hole in the block-all.
            {
                let loaded = {
                    let guard = state_conn.lock().unwrap_or_else(|p| p.into_inner());
                    nrr_storage::vpn_client_apps::VpnClientAppsRepository::new(&guard)
                        .load()
                        .unwrap_or_default()
                };
                let survivors: Vec<String> = loaded
                    .into_iter()
                    .filter(|p| std::path::Path::new(p).is_file())
                    .collect();
                if !survivors.is_empty() {
                    tracing::info!(
                        target: "nrr::vpn-learn",
                        msg_key = "svc-persid-vpn-client-apps-preseeded",
                        clients = survivors.len(),
                        "pre-seeded verified VPN client apps from the state DB",
                    );
                    learned_vpn_client_apps.seed(&survivors, std::time::SystemTime::now());
                }
            }
            // On-disk filter-id ledger so a hard-killed
            // prior instance's orphaned filters reap BY ID at the next
            // start (robust vs. an unreliable WFP enumerate). Sibling of
            // logs/ under the service data dir.
            let filter_ledger = Arc::new(
                nrr_service_runtime::wfp_filter_ledger::WfpFilterLedger::new(
                    artifacts.topology.data_dir.join("wfp-filters.ledger"),
                ),
            );
            // The DNS refresher is built much further down (it needs the
            // cache and the egress policy), so the apply path reaches it
            // through a slot filled once that construction lands.
            let dns_resolve_slot = Arc::clone(&dns_resolve_now_slot);
            let dns_resolve_busy = Arc::clone(&dns_resolve_now_busy);
            // The one answer to "who holds a filter set": every served
            // user (tray or no tray — see `served_sids`) minus whoever
            // paused, read fresh under the orchestrator's membership lock
            // by the pass, the registry listener, the pause dispatcher and
            // the fake-IP replan alike. Same settings DB the pause writes
            // to, so a flag written before the call is seen by it. A flag
            // read that fails is an unknown answer, never an empty one.
            let enforced_sids: nrr_service_runtime::per_sid_orchestrator::EnforcedSidsSource = {
                let coord = Arc::clone(&route_coord);
                let registry = Arc::clone(&sid_registry);
                let conn = Arc::clone(state_conn);
                Arc::new(move || -> Result<Vec<String>, String> {
                    let paused = {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        nrr_storage::pause_state::RoutingPauseStateRepository::new(&guard)
                            .list_paused()
                            .map_err(|e| format!("pause-state read failed: {e}"))?
                    };
                    Ok(coord
                        .effective_enforcement_sids(&registry.active_sids())
                        .into_iter()
                        .filter(|sid| !paused.iter().any(|p| p == sid))
                        .collect())
                })
            };
            let orch = Arc::new(
                        PerSidApplyOrchestrator::new(
                            Arc::clone(&session),
                            route_source,
                            rules_provider,
                            fqdn_cache,
                            audit,
                        )
                        .with_failure_mode_source(failure_mode_source)
                        .with_enforced_sids(enforced_sids)
                        .with_machine_reader(machine_reader)
                        .with_kill_switch_resolver(kill_switch_resolver)
                        .with_ipv6_guard_resolver(ipv6_guard_resolver)
                        .with_flow_links_resolver(flow_links_resolver)
                        .with_fail_closed_exemptions_resolver(fail_closed_exemptions_resolver)
                        // App-routing via observation: read the
                        // process-wide observed app→IP store the conn-observe
                        // consumer writes into.
                        .with_app_observations(
                            nrr_service_runtime::app_observation_lookup::global_app_observations(),
                        )
                        // Resolve exe name/glob app rules to
                        // concrete paths so their ALE_APP_ID filters materialize.
                        // Wrap the live Windows resolver in the persistence
                        // decorator so a VPN client that is not currently
                        // running/discoverable still resolves to its
                        // last-good on-disk path (the built-in exemptions need a real
                        // path, or the kill-switch traps the client). `state_conn` is
                        // available in this arm, so persistence is always on here.
                        // Wrap THAT in the confirmed-client
                        // fallback, so an exe the user pointed at in onboarding
                        // resolves even on a machine that has never seen it run:
                        // its permit then exists BEFORE the client's first
                        // connection attempt instead of after it.
                        .with_app_resolver(Arc::new(
                            nrr_service_runtime::confirmed_client_app_resolver::ConfirmedClientAppPathResolver::new(
                                Arc::new(
                                    nrr_service_runtime::persistent_app_resolver::PersistentAppPathResolver::new(
                                        Arc::new(
                                            nrr_platform_windows::WindowsAppPathResolver::new()
                                                .with_walk_listener(app_walk_found),
                                        ),
                                        Arc::clone(state_conn),
                                    ),
                                ),
                                nrr_service_runtime::vpn_client_registry::global_confirmed_vpn_clients(),
                            ),
                        ))
                        // Publish app rules that resolved to
                        // no path into the shared status the SnapshotInitial
                        // handler reads for the GUI banner.
                        .with_app_enforcement_status(app_enforcement.clone())
                        // Publish the smart-kill-switch shared-IP
                        // exclusion count for the GUI warning.
                        .with_shared_ip_exemption_status(shared_ip_exemptions.clone())
                        // Publish the block-all posture for the GUI
                        // "leak protection is blocking unknown traffic" banner.
                        .with_block_all_posture_status(block_all_posture.clone())
                        // Publish the wider fail-closed posture the DNS handler
                        // and the seeder key on.
                        .with_fail_closed_posture_status(fail_closed_posture.clone())
                        // Tell the OTHER logged-in principals when somebody
                        // arms a cut the WFP packet layers cannot scope to one
                        // user — their ICMP and IPv6 go with it.
                        .with_events(Arc::clone(&event_bus))
                        .with_enforcement_write_gate(Arc::clone(&enforcement_writes))
                        .with_filter_ledger(Arc::clone(&filter_ledger))
                        // Flush the OS resolver cache
                        // on the fail-closed block-all arming edge so names the
                        // OS cached BEFORE the block re-query on the wire and
                        // become observable (a zone→primary host absent from
                        // the FQDN cache would otherwise get no permit).
                        .with_dns_cache_control(Arc::new(
                            nrr_platform_windows::WindowsDnsCacheControl::new(),
                        ))
                        // Reactive VPN-endpoint learning — publish this SID's
                        // kill-switch/fail-closed Block ids so the conn-trace
                        // consumer's learner can role-verify a drop.
                        .with_killswitch_drop_registry(Arc::clone(&killswitch_drop_registry))
                        // A fail-closed posture that keeps blocking asks the
                        // watchdog for a fresh binding resolution — after a
                        // wake the bound adapter is often a different one.
                        .with_rebind_requests(Arc::clone(&rebind_requests))
                        // Route before block: a destination pin
                        // only tolerates traffic egressing the additional link,
                        // so the destination's `/32` must be in place before
                        // the pin is. The filter pass and the route pass read
                        // the same live caches at different instants, so a
                        // freshly-learned address could otherwise be pinned by
                        // one pass after the other had already run — and be
                        // dropped until the next recompute. Fires only when a
                        // reconcile actually installs a NEW destination block;
                        // an unchanged coverage set never calls it. The route
                        // recompute never re-enters the orchestrator.
                        .with_route_sync({
                            let coord = Arc::clone(&route_coord);
                            let registry = Arc::clone(&sid_registry);
                            nrr_service_runtime::apply_health::route_sync_hook(
                                move || {
                                    coord
                                        .recompute_active(&registry.active_sids())
                                        .map(drop)
                                        .map_err(|e| e.to_string())
                                },
                                Arc::clone(&health_agg),
                                full_pass.clone(),
                            )
                        })
                        // A few freshly pinned hosts route their own addresses;
                        // anything else (or a decline) takes the full pass above.
                        .with_scoped_route_sync({
                            let coord = Arc::clone(&route_coord);
                            Arc::new(move |sid: &str, hosts: &[std::net::IpAddr]| {
                                coord.route_first_contact(sid, hosts) > 0
                            })
                        })
                        // Break the connections a newly enforced destination
                        // inherited: a socket opened before the rule keeps its
                        // interface for life, so the page the user just added a
                        // rule for would otherwise finish over the old link.
                        .with_stale_flow_reset(Arc::new(
                            nrr_platform_windows::stale_flows::WindowsStaleFlowReset::new(),
                        ))
                        // Proactive VPN-client exemption: fold
                        // the verified client paths into the block-all app
                        // exemption set on every compute, so a known client is
                        // permitted BEFORE its first drop of the session.
                        .with_vpn_client_apps_provider({
                            let registry = Arc::clone(&learned_vpn_client_apps);
                            Arc::new(move || registry.current())
                        })
                        // System services get the address pins of every user
                        // the table serves, each narrowed to what the table
                        // actually sends through that user's link.
                        .with_service_accounts(
                            nrr_service_runtime::per_sid_orchestrator::ServiceAccountWiring {
                                routing_owners: {
                                    let coord = Arc::clone(&route_coord);
                                    let registry = Arc::clone(&sid_registry);
                                    Arc::new(move || coord.served_sids(&registry.active_sids()))
                                },
                                routed_elsewhere: {
                                    let coord = Arc::clone(&route_coord);
                                    Arc::new(move |sid: &str, block| {
                                        coord.routed_for_another_user(sid, block)
                                    })
                                },
                                own_executable: std::env::current_exe()
                                    .ok()
                                    .map(|path| path.to_string_lossy().into_owned()),
                                primary_dns: Arc::new(
                                    nrr_service_runtime::dns_stack::configured_dns_servers_now,
                                ),
                            },
                        )
                        // IKEv2 and L2TP/IPsec key exchange comes from the IKEEXT
                        // service in svchost: its handshake passes the service
                        // accounts' share of a guard, and nothing else of theirs.
                        .with_ike_service_images(vec![std::path::Path::new(
                            &std::env::var("SystemRoot")
                                .unwrap_or_else(|_| r"C:\Windows".to_string()),
                        )
                        .join("System32")
                        .join("svchost.exe")
                        .to_string_lossy()
                        .into_owned()])
                        // A rule can name a host nothing has resolved yet — the
                        // browser tab that prompted it is sitting on an
                        // established socket and will never ask DNS again. Ask
                        // for those names ourselves, off this thread: the
                        // addresses land in the cache, the next reconcile builds
                        // the pins, and its teardown breaks the stale sockets.
                        .with_unresolved_hosts_sink({
                            let slot = Arc::clone(&dns_resolve_slot);
                            let busy = Arc::clone(&dns_resolve_busy);
                            Arc::new(move |hosts: Vec<String>| {
                                let Some(refresher) = slot.get().map(Arc::clone) else {
                                    return;
                                };
                                if busy
                                    .compare_exchange(
                                        false,
                                        true,
                                        std::sync::atomic::Ordering::AcqRel,
                                        std::sync::atomic::Ordering::Acquire,
                                    )
                                    .is_err()
                                {
                                    return;
                                }
                                // Clears the flag however the worker ends: a panic
                                // inside the resolver would otherwise stop every
                                // later resolve for good.
                                struct BusyDone(Arc<std::sync::atomic::AtomicBool>);
                                impl Drop for BusyDone {
                                    fn drop(&mut self) {
                                        self.0.store(false, std::sync::atomic::Ordering::Release);
                                    }
                                }
                                let busy_done = BusyDone(Arc::clone(&busy));
                                let spawned = std::thread::Builder::new()
                                    .name("nrr-rule-host-resolve".to_string())
                                    .spawn(move || {
                                        let _busy_done = busy_done;
                                        let summary = refresher
                                            .resolve_now(&hosts, std::time::SystemTime::now());
                                        tracing::info!(
                                            target: "nrr::dns",
                                            msg_key = "svc-persid-rule-host-resolved",
                                            attempted = summary.attempted,
                                            succeeded = summary.succeeded,
                                            "resolved rule hosts that had no confirmed address — enforcement picks them up on the next reconcile",
                                        );
                                    });
                                // A failed spawn drops the closure, and the guard with it.
                                drop(spawned);
                            })
                        })
                        // Fake-IP: the WFP additions (pool permit +
                        // UDP block, real-/32 suppression, real-IP hard-blocks)
                        // follow the LIVE feature state: the persisted toggle,
                        // Resolver mode, AND the TUN stack actually running.
                        // Live in both directions: a plan compiled before the
                        // toggle gains the pool permit on the next compute, and
                        // the plan never suppresses/blocks REAL addresses while
                        // the stack is down and applications still receive them
                        // from DNS (the answerer's fail-open gate keys on the
                        // same `is_running`).
                        .with_fake_ip_context_provider({
                            let conn = Arc::clone(state_conn);
                            let controller = Arc::clone(&fake_ip_controller);
                            Arc::new(move || {
                                if !read_fake_ip_enabled(&conn) {
                                    return None;
                                }
                                let mode = read_enforcement_mode(&conn);
                                if mode
                                    != nrr_domain::enforcement_mode::EnforcementMode::Resolver
                                {
                                    return None;
                                }
                                if !controller.is_running() {
                                    return None;
                                }
                                let (scope, pool) = fake_ip_policy();
                                Some(
                                    nrr_service_runtime::fake_ip::FakeIpEnforcementContext {
                                        scope,
                                        pool,
                                    },
                                )
                            })
                        }),
                    );
            // The orchestrator's install listener is registered AFTER
            // the pause coordinator is built (below), as a PAUSE-AWARE
            // reconcile that skips paused SIDs. The registry is empty at
            // construction (no active SID yet), so deferring the
            // registration races nothing.
            // Startup orphan cleanup: adopt our /32
            // secondary routes left in the OS table by a previous run so
            // the first recompute reconciles them. Runs before any
            // listener can fire (no active SID yet at construction).
            route_coord.adopt_orphans_from_table();
            // A dead instance's filters (a non-dynamic session's survive
            // `taskkill /F` until reboot) stay until the first real pass
            // over a present user adopts them; a pass before the engine
            // opens touches nothing. With nobody's leak protection on, a
            // start whose engine answers in time also lifts the blocks now,
            // before any pass is wired — later, a pass may already hold
            // blocks of its own.
            let startup_orphans =
                orphaned_blocks_at_start(super::offline_reset::leak_guard_armed_anywhere());
            orch.defer_orphans_to_first_pass();
            health_agg.record_as(
                WFP_ENGINE_HEALTH_SOURCE,
                HealthComponent::Apply,
                nrr_service_runtime::state::ServiceHealthSeverity::Degraded,
                "the filtering engine has not handed out a session yet — rules are not \
                 enforced; the service keeps asking and applies them as soon as it answers",
            );
            let on_late: Box<dyn FnOnce() + Send> = {
                let orch = Arc::clone(&orch);
                let health = Arc::clone(&health_agg);
                Box::new(move || first_pass_after_late_engine(&orch, &health))
            };
            if open_wfp_session_or_keep_trying(Arc::clone(&session), on_late) {
                health_agg.clear_as(WFP_ENGINE_HEALTH_SOURCE, HealthComponent::Apply);
                settle_inherited_blocks(&orch, startup_orphans);
            }
            (
                Some(orch),
                Some(route_coord),
                Some(route_seeder),
                Some(observe_consumer),
                Some(auto_rules_engine),
                Some(app_destination_memory),
            )
        }
        // No apply stack will ever own the filters, so a dead instance's
        // blocks are lifted here or by nobody (leak protection still keeps them).
        _ => {
            strip_orphaned_block_filters_standalone();
            (None, None, None, None, None, None)
        }
    };

    fn routing_pause_audit(
        writer: Option<&Arc<nrr_diagnostics::AuditWriter>>,
        ids: &Arc<ProductionIdGenerator>,
    ) -> Arc<dyn nrr_service_runtime::RoutingPauseAudit> {
        match writer {
            Some(writer) => Arc::new(
                nrr_service_runtime::production_routing_pause_audit::ProductionRoutingPauseAudit::new(
                    Arc::clone(writer),
                    Arc::clone(ids),
                ),
            ),
            None => Arc::new(NoopRoutingPauseAudit),
        }
    }
    // Routing-pause coordinator, wired to the REAL
    // orchestrator dispatcher now that the orchestrator exists. `pause` /
    // `pause_all_active` (safe-disable) / `resume` therefore actually
    // remove/reinstall the SID's WFP filters, instead of the old Noop that only
    // persisted the flag. Falls back to Noop when WFP is unavailable.
    let pause_coordinator = settings_conn.as_ref().map(|conn| {
        let dispatcher: Arc<dyn PauseDispatcher> = match per_sid_orchestrator.as_ref() {
            Some(orch) => Arc::new(OrchestratorPauseDispatcher::new(Arc::clone(orch))),
            None => Arc::new(NoopPauseDispatcher),
        };
        let mut coord = RoutingPauseCoordinator::new(
            Arc::clone(conn),
            Arc::clone(&sid_registry),
            dispatcher,
            routing_pause_audit(artifacts.audit_writer.as_ref(), &id_generator),
            Arc::new(SystemClock),
        );
        // Safe-disable (ROUTE-half) — hand the route coordinator to the pause
        // coordinator so `pause` / `pause_all_active` / `resume` tear down and
        // restore the single-owner ROUTE table (not just WFP filters) for the
        // effective routing user. `Arc::clone` (borrow) so `route_coordinator`
        // stays available for the hooks/triggers built later. When WFP/route
        // path is unavailable (`None`) the pause coordinator stays WFP-only.
        if let Some(rc) = route_coordinator.as_ref() {
            coord = coord.with_route_coordinator(Arc::clone(rc));
        }
        Arc::new(coord)
    });

    // A tray connect or exit settles membership through the orchestrator's one
    // decider (served minus paused, read under its membership lock), the same
    // call the pass and the pause dispatcher make — so an exit during a pass
    // can no longer be overtaken by the pass's older view. A decider that
    // cannot answer (pause-flag read error) touches nothing. The route table,
    // which every served user's routes share, moves after it.
    listen_filters_then_routes(
        &sid_registry,
        per_sid_orchestrator
            .as_ref()
            .map(|orch| (orch, settle_membership)),
        route_coordinator
            .as_ref()
            .map(|coord| (coord, recompute_routes)),
    );

    // Recompile the held filter sets right after a fake-IP stack transition.
    // The per-SID codegen reads the fake-IP context LIVE (see
    // `with_fake_ip_context_provider`), but nothing else would recompute at the
    // moment of a toggle — the pool permit (or its removal) would otherwise
    // wait for the next unrelated recompute. Membership is settled first,
    // under the same lock, so the replan recompiles exactly the sets the
    // decider keeps and never installs one for a user who just left. A
    // window-free recompile, not an add-only install: a transition also
    // REMOVES filters, and the MAKE-then-BREAK diff deletes them in one pass.
    let fake_ip_replan: Arc<dyn Fn() + Send + Sync> = {
        let orch = per_sid_orchestrator.clone();
        Arc::new(move || {
            let Some(orch) = orch.as_ref() else {
                return;
            };
            if let Err(e) = orch.settle_and_recompile() {
                tracing::error!(
                    target: "nrr::fake-ip",
                    msg_key = "svc-persid-fakeip-recompile-failed",
                    error = %e,
                    "fake-IP replan: recompile of the held filter sets failed",
                );
            }
        })
    };

    PerSidApplyStack {
        api,
        app_enforcement,
        shared_ip_exemptions,
        block_all_posture,
        learned_vpn_client_apps,
        killswitch_drop_registry,
        main_route_verdicts,
        dns_resolve_now_slot,
        block_notice_mute_store,
        block_notice_journal_store,
        block_notice_center,
        pause_coordinator,
        fake_ip_replan,
        route_path: (
            per_sid_orchestrator,
            route_coordinator,
            rule_hostname_seeder,
            dns_observation_consumer,
            auto_rules_engine,
            app_destination_memory,
        ),
    }
}

/// Membership transitions settle the filters first and move the routes second:
/// listeners run in registration order, so a transition never moves traffic
/// before the guard over it has settled. Held weakly, as both reach the
/// registry back through their own deciders.
fn listen_filters_then_routes<F, R, S, U>(
    registry: &ActiveSidRegistry,
    filters: Option<(&Arc<F>, S)>,
    routes: Option<(&Arc<R>, U)>,
) where
    F: Send + Sync + 'static,
    R: Send + Sync + 'static,
    S: Fn(&F) + Send + Sync + 'static,
    U: Fn(&R, &[String]) + Send + Sync + 'static,
{
    if let Some((filters, settle)) = filters {
        let filters = Arc::downgrade(filters);
        registry.add_listener(Arc::new(move |_snapshot: &[String]| {
            if let Some(filters) = filters.upgrade() {
                settle(&filters);
            }
        }));
    }
    if let Some((routes, recompute)) = routes {
        let routes = Arc::downgrade(routes);
        registry.add_listener(Arc::new(move |snapshot: &[String]| {
            if let Some(routes) = routes.upgrade() {
                recompute(&routes, snapshot);
            }
        }));
    }
}

fn settle_membership(orch: &PerSidApplyOrchestrator) {
    if let Err(e) = orch.settle() {
        tracing::error!(
            target: "nrr::per_sid_orchestrator",
            msg_key = "svc-persid-pause-aware-reconcile-failed",
            error = %e,
            "membership settle on active-user change failed",
        );
    }
}

fn recompute_routes(
    coord: &nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator,
    snapshot: &[String],
) {
    if let Err(e) = coord.recompute_active(snapshot) {
        tracing::error!(
            target: "nrr::route-coordinator",
            msg_key = "svc-persid-route-recompute-failed",
            error = %e,
            "route recompute on active-user change failed",
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nrr_platform_windows::{
        MockWindowsApi, WfpAction, WfpFilterAction, WfpFilterId, WfpFilterSpec, WfpLayerKey,
    };
    use nrr_service_runtime::fqdn_cache_lookup::MockFqdnCacheLookup;
    use nrr_service_runtime::per_sid_orchestrator::{NoopRulesProvider, PerSidPolicySnapshot};

    struct NoPolicy;
    impl RoutePolicySource for NoPolicy {
        fn load_for_sid(&self, _sid: &str) -> Option<PerSidPolicySnapshot> {
            None
        }
    }

    fn filter(raw: u64, action: WfpAction) -> WfpFilterSpec {
        WfpFilterSpec {
            layer: WfpLayerKey::AleAuthConnectV4,
            action,
            remote_ip: Some(std::net::Ipv4Addr::new(192, 0, 2, raw as u8)),
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: 0x10_0000 + raw,
            id: WfpFilterId::from_raw(raw),
            user_sid: None,
            app_pattern: None,
            local_interface_luid: None,
            remote_subnet: None,
            remote_subnet_v6: None,
            ip_protocol: None,
            remote_subnet_set: Vec::new(),
        }
    }

    /// The engine as a crashed instance left it (two blocks, one permit), and
    /// the next start's orchestrator over it, orphans deferred as at boot.
    fn start_after_crash(api: &Arc<MockWindowsApi>) -> PerSidApplyOrchestrator {
        let crashed = WfpSession::open(Arc::clone(api) as Arc<dyn WindowsApiPort>).unwrap();
        crashed
            .execute_wfp_plan(&[
                WfpFilterAction::AddFilter(filter(1, WfpAction::Block)),
                WfpFilterAction::AddFilter(filter(2, WfpAction::Permit)),
                WfpFilterAction::AddFilter(filter(3, WfpAction::Block)),
            ])
            .unwrap();
        let session =
            Arc::new(WfpSession::open(Arc::clone(api) as Arc<dyn WindowsApiPort>).unwrap());
        let orch = PerSidApplyOrchestrator::new(
            session,
            Arc::new(NoPolicy),
            Arc::new(NoopRulesProvider),
            Arc::new(MockFqdnCacheLookup::new()),
            Arc::new(NoopPerSidApplyAudit),
        );
        orch.defer_orphans_to_first_pass();
        orch
    }

    fn installed(api: &MockWindowsApi, action: WfpAction) -> Vec<u64> {
        let mut ids: Vec<u64> = api
            .wfp_filters
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.action == action)
            .map(|f| f.id.raw)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// A membership change settles the filters before it moves the routes,
    /// and the registry keeps neither side alive.
    #[test]
    fn a_transition_settles_the_filters_before_it_moves_the_routes() {
        use nrr_shared::ipc::IpcClientProfile;
        use std::sync::Mutex;

        struct Side(&'static str, Arc<Mutex<Vec<&'static str>>>);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let filters = Arc::new(Side("filters", Arc::clone(&seen)));
        let routes = Arc::new(Side("routes", Arc::clone(&seen)));
        let registry = ActiveSidRegistry::new();
        listen_filters_then_routes(
            &registry,
            Some((&filters, |side: &Side| side.1.lock().unwrap().push(side.0))),
            Some((&routes, |side: &Side, _: &[String]| {
                side.1.lock().unwrap().push(side.0)
            })),
        );

        registry.on_connect("S-1-5-21-1-1-1-1001", IpcClientProfile::TrayLightweight);

        assert_eq!(*seen.lock().unwrap(), vec!["filters", "routes"]);
        assert_eq!(Arc::strong_count(&filters), 1);
        assert_eq!(Arc::strong_count(&routes), 1);
    }

    #[test]
    fn a_start_after_a_crash_keeps_the_blocks_while_someone_has_leak_protection() {
        let api = Arc::new(MockWindowsApi::new());
        let orch = start_after_crash(&api);

        settle_inherited_blocks(&orch, orphaned_blocks_at_start(true));

        assert_eq!(
            installed(&api, WfpAction::Block),
            vec![1, 3],
            "the blocks hold until the first pass adopts them"
        );
    }

    #[test]
    fn a_start_after_a_crash_lifts_the_blocks_when_nobody_has_leak_protection() {
        let api = Arc::new(MockWindowsApi::new());
        let orch = start_after_crash(&api);

        settle_inherited_blocks(&orch, orphaned_blocks_at_start(false));

        assert!(installed(&api, WfpAction::Block).is_empty());
        assert_eq!(installed(&api, WfpAction::Permit), vec![2]);
    }
}
