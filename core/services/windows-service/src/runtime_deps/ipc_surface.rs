//! Assembly of the IPC handler surface, carved out of
//! [`super::build_supervised_runtime_deps`] because this is where nearly the
//! whole dependency graph is finally read — as a parameter list that fact is
//! stated once instead of spread across the surrounding function.
//!
//! What deliberately stays in the caller: the audit emitter, the router, and
//! the named pipe server. They consume the registry this builds, and pipe
//! construction is the Windows-specific reason `runtime_deps` exists at all.

use super::*;

mod managed_activation_preflight;

/// Everything the handler surface reads.
pub(super) struct IpcSurfaceInputs<'a> {
    pub artifacts: &'a BootstrapArtifacts,
    pub activation_coordinator: Option<Arc<ActivationCoordinator>>,
    pub api: Arc<dyn WindowsApiPort>,
    pub app_enforcement: nrr_service_runtime::app_enforcement_status::AppEnforcementStatus,
    pub auto_rules_engine: Option<Arc<nrr_service_runtime::auto_rules::AutoRulesEngine>>,
    pub autostart_helper: Arc<AutostartHelper<ProductionAutostartRegistry>>,
    pub block_all_posture: nrr_service_runtime::app_enforcement_status::BlockAllPostureStatus,
    pub block_notice_center: Arc<nrr_service_runtime::block_notice_center::BlockNoticeCenter>,
    pub block_notice_journal_store:
        Option<Arc<dyn nrr_service_runtime::block_notice_journal_store::BlockNoticeJournalStore>>,
    pub block_notice_mute_store:
        Option<Arc<dyn nrr_service_runtime::block_notice_mute_store::BlockNoticeMuteStore>>,
    pub block_notice_rule_author: Option<Arc<dyn nrr_service_runtime::auto_rules::AutoRuleAuthor>>,
    pub cache_store: Option<Arc<Mutex<dyn nrr_storage::repository::CacheRepository + Send>>>,
    pub dns_resolver_controller:
        Arc<nrr_service_runtime::dns_resolver_service::DnsResolverController>,
    pub event_bus: Arc<EventBus>,
    pub fake_ip_assembly: Arc<nrr_service_runtime::fake_ip::FakeIpAssembly>,
    pub fake_ip_controller: Arc<nrr_service_runtime::fake_ip::FakeIpController>,
    pub fake_ip_replan: Arc<dyn Fn() + Send + Sync>,
    pub health_agg: Arc<HealthAggregator>,
    pub liveness_tracker: Arc<nrr_service_runtime::secondary_liveness::SecondaryLivenessTracker>,
    pub main_route_verdicts: Arc<nrr_service_runtime::main_route_verdicts::MainRouteVerdicts>,
    pub mutation_tokens: Arc<MutationTokenStore>,
    pub pause_coordinator: Option<Arc<RoutingPauseCoordinator>>,
    pub per_sid_orchestrator: Option<Arc<PerSidApplyOrchestrator>>,
    pub recovery_audit_sink: Option<Arc<dyn RecoveryAuditSink>>,
    pub route_coordinator:
        Option<Arc<nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator>>,
    pub settings_conn: Option<Arc<Mutex<Connection>>>,
    pub shared_ip_exemptions: nrr_service_runtime::app_enforcement_status::SharedIpExemptionStatus,
    pub sid_registry: Arc<ActiveSidRegistry>,
    pub traffic_sampler: Option<Arc<Mutex<nrr_service_runtime::traffic_sampler::TrafficSampler>>>,
    pub tray_path: PathBuf,
    /// Moved in, not borrowed: the writer below takes ownership so a
    /// mid-session "Verbose service logging" save takes effect live.
    pub verbosity_handle: Option<TracingVerbosityHandle>,
}

/// What the assembly hands back.
pub(super) struct IpcSurface {
    /// The on-disk connection-trace NDJSON switch, driven by its window
    /// (opened by the settings writer, closed by its deadline) and read by the
    /// observer per batch. The ring below is always built; only the disk sink
    /// is opt-in.
    pub conn_trace_ndjson: Arc<std::sync::atomic::AtomicBool>,
    pub conn_trace_ring:
        Option<Arc<nrr_service_runtime::conn_observation_consumer::ConnectionTraceRing>>,
    /// Filled while the handlers are wired (the probe runner is built there)
    /// and read when the supervised tasks are assembled.
    pub auto_probe_wiring: Option<nrr_service_runtime::service_tasks::AutoProbeWiring>,
    /// The rows the interfaces screens read; the connect-time address check
    /// files what it observes there.
    pub adapters_snapshot: Option<Arc<MonitoredAdaptersSnapshotProvider>>,
    pub registry: IpcHandlerRegistry,
}

pub(super) fn build(inputs: IpcSurfaceInputs<'_>) -> IpcSurface {
    // Destructured so the moved body reads exactly as it did inline.
    let IpcSurfaceInputs {
        artifacts,
        activation_coordinator,
        api,
        app_enforcement,
        auto_rules_engine,
        autostart_helper,
        block_all_posture,
        block_notice_center,
        block_notice_journal_store,
        block_notice_mute_store,
        block_notice_rule_author,
        cache_store,
        dns_resolver_controller,
        event_bus,
        fake_ip_assembly,
        fake_ip_controller,
        fake_ip_replan,
        health_agg,
        liveness_tracker,
        main_route_verdicts,
        mutation_tokens,
        pause_coordinator,
        per_sid_orchestrator,
        recovery_audit_sink,
        route_coordinator,
        settings_conn,
        shared_ip_exemptions,
        sid_registry,
        traffic_sampler,
        tray_path,
        verbosity_handle,
    } = inputs;

    // ── Full IPC handler registration ─────────────────────────────────
    // Registered via `register_production_handlers`. All catalog ops have
    // a production handler; a few fall back to Noop/degraded impls
    // (`NoopMutationExecutor`, etc.) when their dependency chain (WFP
    // session, settings DB) could not be built at boot.
    //
    // Connection-trace ring: written by the observer (built later in
    // `build_conn_trace_pair`), read by `conn-trace.entries.list`. Always
    // created — a bounded in-memory buffer, never persisted. The on-disk NDJSON
    // sink is the privacy-sensitive output: a window that closes by itself,
    // shared with the settings writer so a request applies without a restart.
    // The sentinel file forces it on for the life of the process.
    let conn_trace_log = nrr_service_runtime::boot_settings::ConnTraceLogSwitch::at_boot(
        settings_conn.as_ref(),
        nrr_service_runtime::boot_settings::conn_trace_forced(
            std::env::var_os("ProgramData")
                .map(|root| std::path::PathBuf::from(root).join("NetRuleRouter"))
                .as_deref(),
        ),
    );
    let conn_trace_ndjson = conn_trace_log.flag();
    let conn_trace_ring: Option<
        Arc<nrr_service_runtime::conn_observation_consumer::ConnectionTraceRing>,
    > = Some(Arc::new(
        nrr_service_runtime::conn_observation_consumer::ConnectionTraceRing::new(1000),
    ));
    // Each user's connection history, folded from the rows the trace sees.
    if let Some(ring) = conn_trace_ring.as_ref() {
        ring.attach_history(nrr_service_runtime::conn_history::open_for_service(
            artifacts.topology.conn_history_db_path.clone(),
            settings_conn.clone(),
        ));
    }
    if let (Some(ring), Some(cache)) = (conn_trace_ring.as_ref(), cache_store.as_ref()) {
        ring.attach_namer(Arc::new(
            nrr_service_runtime::conn_trace_names::ConnTraceNamer::production(Arc::clone(cache))
                .with_fake_ip_pool(fake_ip_assembly.binding_view()),
        ));
    }

    // Filled while the IPC handlers are wired (the probe runner is built
    // there) and read when the supervised tasks are assembled below.
    let mut auto_probe_wiring: Option<nrr_service_runtime::service_tasks::AutoProbeWiring> = None;
    let mut adapters_snapshot: Option<Arc<MonitoredAdaptersSnapshotProvider>> = None;
    let mut registry = IpcHandlerRegistry::new();
    if let (Some(conn), Some(coord)) = (settings_conn.as_ref(), pause_coordinator.as_ref()) {
        let cache_db_path = artifacts.topology.cache_db_path.clone();
        let logs_dir_for_usage = artifacts.topology.logs_dir.clone();

        // Security alerts repository, shared between the
        // SecurityAlertsList handler (read filter) and the
        // ProductionMutationExecutor (ack/resolve writes).
        let alerts_repo: Arc<dyn nrr_diagnostics::audit::alert::SecurityAlertsRepository> =
            Arc::new(ProductionSecurityAlertsRepository::new(Arc::clone(conn)));

        // ApplyFailurePolicy writer: bus + coordinator forward.
        let mut apply_failure_writer = ProductionApplyFailurePolicy::new(Arc::clone(conn))
            .with_event_bus(Arc::clone(&event_bus));
        if let Some(c) = activation_coordinator.as_ref() {
            apply_failure_writer = apply_failure_writer.with_coordinator(Arc::clone(c));
        }

        // Health reporter: real `HealthAggregator` impl. CRITICAL:
        // pulled from the outer `health_agg` so the SAME Arc is shared
        // with `SupervisedRuntimeDeps.health`. Constructing a second
        // aggregator here (the pre-fix shape) made `ServiceHealthGet`
        // serve a stale "starting / no components" snapshot forever,
        // because the supervisor's `clear_lifecycle_override` + seeding
        // ran against a different instance.
        let health: Arc<dyn HealthReporter> = Arc::clone(&health_agg) as Arc<dyn HealthReporter>;

        // Policy manager: production `CoordinatorPolicyManager` when
        // coordinator is available; otherwise a degraded read-only stub.
        let policy: Arc<dyn PolicyManager> = match activation_coordinator.as_ref() {
            Some(c) => Arc::new(CoordinatorPolicyManager::new(
                Arc::clone(c),
                Arc::clone(conn),
            )),
            None => Arc::new(nrr_service_runtime::ipc_handlers::stub::DegradedPolicyManager),
        };

        // Read the state DB schema
        // version once for the diagnostic archive's `health.json`. Uses the
        // SAME already-open `conn` (shared `Arc<Mutex<Connection>>`) rather
        // than opening a second connection; a lock/query failure degrades to
        // `None` (health.json omits the field) rather than failing startup.
        let state_schema_version: Option<u32> = conn
            .lock()
            .ok()
            .and_then(|guard| nrr_storage::migration::read_schema_version(&guard).ok());

        // Production diagnostics facade. Composes
        // existing readers (LogReader, AuditReader, alerts repo) +
        // raw SQLite reads of cache/state DBs into the wire-shaped
        // DTOs the GUI's diagnostics section consumes. Opens its own
        // cache connection so it doesn't contend with the per-SID
        // orchestrator's `SqliteFqdnCacheLookup` (WAL allows
        // concurrent readers; the per-call Mutex is the only point
        // of contention and reads are inexpensive single-row
        // queries).
        let diagnostics_cache_conn: Option<Arc<Mutex<Connection>>> = {
            let path = &artifacts.topology.cache_db_path;
            match nrr_storage::migration::open_connection(path) {
                Ok(c) => Some(Arc::new(Mutex::new(c))),
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::runtime",
                        msg_key = "svc-ipc-diagnostics-cache-open-failed",
                        error = %e,
                        path = %path.display(),
                        "diagnostics facade: cache connection open failed; \
                         cache_health card will report unhealthy",
                    );
                    None
                }
            }
        };
        let diagnostics: Arc<dyn DiagnosticsFacade> = Arc::new(
            ProductionDiagnosticsFacade::new(
                artifacts.topology.logs_dir.clone(),
                artifacts.topology.data_dir.join("audit"),
                diagnostics_cache_conn,
                Arc::clone(&alerts_repo),
                Some(Arc::clone(conn)),
            )
            .with_application_recovery_provider({
                let controller = Arc::clone(&dns_resolver_controller);
                let routes = route_coordinator.clone();
                Arc::new(move |audience| {
                    controller.application_recovery(|| match audience {
                        nrr_shared::diagnostics_dto::DiagnosticsAudience::Principal(sid) => routes
                            .as_ref()
                            .map(|routes| routes.application_recovery_for_sid(sid))
                            .unwrap_or_default(),
                        nrr_shared::diagnostics_dto::DiagnosticsAudience::Machine => {
                            Default::default()
                        }
                    })
                })
            })
            .with_log_writer(artifacts.log_writer.clone())
            // Restarts the service sealed are honoured; any other is an event.
            .with_chain_restart_key(
                activation_coordinator
                    .as_ref()
                    .and_then(|c| c.audit_restart_key()),
            )
            // "Did the service slow my boot" is the standing suspicion of every
            // background service. The card answers it with the two moments
            // measured — the host log's sign-in phase, and this process's own
            // start — rather than with a reassurance.
            .with_boot_timing(
                std::sync::Arc::new(nrr_platform_windows::event_log::WindowsEventLog::new()),
                nrr_service_runtime::process_started_at_ms(),
            ),
        );

        // Build the sampler-backed traffic-counter provider + writer
        // from the function-scope `traffic_sampler`. `None` keeps
        // `traffic-stats.get`/`set` as `UnimplementedHandler`.
        let traffic_stats = traffic_sampler.as_ref().map(|sampler| {
            let settings = Arc::new(
                nrr_service_runtime::production_traffic::ProductionTrafficSettings::new(
                    Arc::clone(conn),
                ),
            )
                as Arc<dyn nrr_service_runtime::production_traffic::TrafficSettingsAccess>;
            Arc::new(
                nrr_service_runtime::production_traffic::ProductionTrafficStats::new(
                    Arc::clone(sampler),
                    settings,
                ),
            )
        });

        // Wire the address-recorder into the adapters
        // snapshot provider so a user-requested external-IP probe persists
        // through the SAME `TrafficSampler` connection the routine sampler
        // tick already owns (never a second connection to
        // `nrr_traffic_stats.db`). `None` when the traffic sampler itself
        // failed to open — the probe still runs, it just does not persist.
        let mut adapters_snapshot_provider = MonitoredAdaptersSnapshotProvider::new(
            Arc::clone(&api) as Arc<dyn nrr_platform_api::route_table::RouteTablePort>,
            Arc::new(nrr_platform_windows::WindowsInterfaceRows)
                as Arc<dyn nrr_platform_api::InterfaceRowsPort>,
        )
        .with_caller_bindings(
            nrr_service_runtime::production_handlers_misc::stored_caller_bindings(Arc::clone(conn)),
        );
        if let Some(sampler) = traffic_sampler.as_ref() {
            adapters_snapshot_provider = adapters_snapshot_provider.with_address_recorder(
                Arc::new(
                    nrr_service_runtime::production_traffic::SamplerAdapterAddressRecorder::new(
                        Arc::clone(sampler),
                    ),
                ) as Arc<dyn nrr_service_runtime::AdapterAddressRecorder>,
            );
        }

        // One instance reads and writes the stability config: the running
        // verbose-logging window ("until restart" is never stored) lives in
        // it, and a Get from a second instance would not see it.
        let service_stability = Arc::new({
            let mut writer = ProductionServiceStability::new(Arc::clone(conn))
                // The writer drives the live liveness
                // window: a `set` applies it to the tracker without a restart.
                .with_liveness_tracker(Arc::clone(&liveness_tracker))
                // The writer also starts/stops
                // the local DNS resolver on an `enforcement_mode` change,
                // without a restart (Mode B live re-arm). Same shared
                // controller the boot path arms.
                .with_resolver_controller(Arc::clone(&dns_resolver_controller))
                // A fake-IP toggle (or a mode
                // flip) reconciles the TUN/relay stack live, no restart. The
                // apply is offloaded to a thread: bringing the driver up can
                // take seconds and must never stall the IPC reply (the
                // writer's live-apply contract). The controller serialises
                // concurrent applies internally, so racing toggles are safe.
                // The replan after `apply` recompiles the active SIDs'
                // WFP sets so the pool permit / real-IP suppression track
                // the stack transition immediately (the codegen reads the
                // fake-IP context live, but needs a compute to happen).
                .with_fake_ip_apply({
                    let controller = Arc::clone(&fake_ip_controller);
                    let replan = Arc::clone(&fake_ip_replan);
                    // One worker applies the latest request after a quiet spell, so a burst
                    // of clicks never reaches the controller out of order.
                    let queue = Arc::new(nrr_service_runtime::fake_ip::FakeIpApplyQueue::new(
                        nrr_service_runtime::fake_ip::FAKE_IP_APPLY_QUIET,
                        Arc::new(move |req: FakeIpApplyRequest| {
                            use nrr_platform_api::DnsCacheControlPort;
                            controller.apply(req.desired);
                            replan();
                            // A real transition leaves the OS cache answering from the previous
                            // world; flush only when the writer names a resolve-affecting change,
                            // so a plain re-save sets off no machine-wide re-resolve wave.
                            if req.dns_flush_reasons.is_empty() {
                                return;
                            }
                            let reason = req.dns_flush_reasons.join(",");
                            match nrr_platform_windows::WindowsDnsCacheControl::new()
                                .flush_resolver_cache()
                            {
                                Ok(()) => tracing::info!(
                                    target: "nrr::fake-ip",
                                    msg_key = "svc-ipc-fakeip-dns-flush-ok",
                                    enabled = req.desired,
                                    reason = %reason,
                                    "flushed OS DNS resolver cache after fake-IP transition",
                                ),
                                Err(e) => tracing::warn!(
                                    target: "nrr::fake-ip",
                                    msg_key = "svc-ipc-fakeip-dns-flush-failed",
                                    error = %e,
                                    enabled = req.desired,
                                    reason = %reason,
                                    "OS DNS resolver cache flush after fake-IP transition failed — stale answers persist until TTL",
                                ),
                            }
                        }),
                    ));
                    Arc::new(move |req: FakeIpApplyRequest| queue.submit(req))
                })
                // DNS-over-secondary — a toggle stores into the shared
                // process flag the query sockets and the route coordinator
                // both read, so it takes effect on the next query and the
                // next reconcile, with no restart.
                .with_dns_via_secondary_flag(
                    nrr_service_runtime::dns_egress::global_dns_via_secondary(),
                )
                // Fast DNS answers — same live-flag contract: the Mode-B
                // resolver reads it per query.
                .with_dns_fast_answers_flag(
                    nrr_service_runtime::dns_resolver::global_dns_fast_answers(),
                )
                // Fake-IP UDP relay — unlike the flag-only toggles above,
                // this changes the emitted `ks-fakeip-pool` WFP filters, so
                // the hook both stores the new value into the shared live
                // flag the per-SID codegen reads AND replans the active
                // SIDs, reusing the same `fake_ip_replan` closure the
                // fake-IP toggle drives above. Offloaded to a thread so
                // the (possibly multi-SID) WFP recompute never stalls this
                // IPC reply.
                .with_udp_relay_apply({
                    let replan = Arc::clone(&fake_ip_replan);
                    Arc::new(move |desired: bool| {
                        nrr_service_runtime::fake_ip::global_udp_relay_enabled()
                            .store(desired, std::sync::atomic::Ordering::Relaxed);
                        let replan = Arc::clone(&replan);
                        std::thread::spawn(move || replan());
                    })
                })
                // Fake-IP instant reset — the dial path reads this flag
                // fresh per dial and it never feeds WFP filter
                // generation, so (unlike UDP relay above) storing the new
                // value IS the whole live apply: no replan thread needed.
                .with_instant_rst_flag(
                    nrr_service_runtime::fake_ip::global_instant_rst_enabled(),
                )
                .with_conn_trace_log(&conn_trace_log);
            // The live tracing filter: a verbose-logging request applies at
            // once and a window ends on time. `None` on a boot without a log
            // writer.
            if let Some(handle) = verbosity_handle {
                writer =
                    writer.with_verbosity_control(Arc::new(handle) as Arc<dyn VerbosityControl>);
            }
            writer
        });

        let adapters_snapshot_provider = Arc::new(adapters_snapshot_provider);
        adapters_snapshot = Some(Arc::clone(&adapters_snapshot_provider));
        let mut deps = IpcHandlerDeps::new(
            Arc::new(NoopIpcAuditEmitter) as Arc<dyn nrr_service_runtime::IpcAuditEmitter>,
            health,
            policy,
            adapters_snapshot_provider as Arc<dyn AdaptersSnapshotProvider>,
            Arc::new(
                ProductionRulesSnapshotProvider::new(Arc::clone(conn))
                    .with_main_route_verdicts(Arc::clone(&main_route_verdicts))
                    // So an application rule can show what it is holding: the
                    // same store the codegen turns into host routes.
                    .with_app_observations(
                        nrr_service_runtime::app_observation_lookup::global_app_observations(),
                    ),
            ) as Arc<dyn RulesSnapshotProvider>,
            diagnostics,
            // ProductionMutationExecutor handles RulesUpdate
            // end-to-end via the coordinator. Other MutationKind variants
            // return structured "not implemented" errors. When the
            // coordinator isn't available (recovery-blocked path),
            // executors can't be constructed — fall through to nothing
            // (the registry path below is gated on coord presence anyway).
            match activation_coordinator.as_ref() {
                Some(c) => {
                    let mut exec = ProductionMutationExecutor::new(Arc::clone(c));
                    if let Some(sink) = recovery_audit_sink.as_ref() {
                        exec = exec.with_recovery_audit_sink(Arc::clone(sink));
                    }
                    exec = exec.with_alerts_repo(Arc::clone(&alerts_repo));
                    // A new rule naming another user's folder is refused too.
                    exec = exec.with_path_coverage(app_path_coverage());
                    // A network over the tunnel server, an attached network or
                    // the fake-IP pool is refused where the submission lands.
                    let facts_coordinator = route_coordinator.clone();
                    exec = exec.with_network_screen(Arc::new(
                        nrr_service_runtime::network_rule_screen::ProductionNetworkScreen::new(
                            Arc::new(move |principal| {
                                facts_coordinator
                                    .as_ref()
                                    .map(|c| c.network_route_facts(principal))
                                    .unwrap_or_default()
                            }),
                            Some(*fake_ip_assembly.pool()),
                        ),
                    ));
                    if let Some(writer) = artifacts.audit_writer.as_ref() {
                        exec = exec.with_audit_writer(Arc::clone(writer));
                    }
                    // Thread the state DB connection
                    // through so the dry-run path runs real
                    // `score_candidate` instead of the count-based
                    // heuristic.
                    exec = exec.with_state_conn(Arc::clone(conn));
                    // Emit MutationProgress push
                    // events through the shared event bus so the
                    // GUI's MutationsModel tracks `hasInFlight`.
                    exec = exec.with_event_bus(Arc::clone(&event_bus));
                    // A `RulesResetToBaseline` deletes the
                    // caller's per-SID revisions and must recompile their
                    // live WFP filters from the now-effective baseline. Use
                    // the same orchestrator trigger `route.policy.update`
                    // uses; only when WFP/orchestrator is available.
                    if let Some(orch) = per_sid_orchestrator.as_ref() {
                        let trigger = build_apply_trigger(
                            orch,
                            &sid_registry,
                            route_coordinator.as_ref(),
                            pause_coordinator.as_ref(),
                        );
                        exec = exec.with_apply_trigger(trigger);
                    }
                    // Thread the pause coordinator
                    // so `safe_disable` performs the REAL enforcement teardown
                    // (per-active-SID remove + persisted pause) via routing-pause.
                    exec = exec.with_pause_coordinator(Arc::clone(coord));
                    // Administrative rules lock, enforced where mutations
                    // land — the IPC handler refuses the same submission
                    // earlier, this is the backstop.
                    exec = exec.with_stability_provider(Arc::new(ProductionServiceStability::new(
                        Arc::clone(conn),
                    ))
                        as Arc<dyn ServiceStabilityConfigProvider>);
                    Arc::new(exec) as Arc<dyn MutationExecutor>
                }
                None => {
                    Arc::new(nrr_service_runtime::NoopMutationExecutor) as Arc<dyn MutationExecutor>
                }
            },
            Arc::clone(&mutation_tokens),
            Arc::new(OperationStatusStore::default()),
            Arc::clone(&event_bus),
            Arc::new(ProductionRoutePolicyProvider::new(Arc::clone(conn)))
                as Arc<dyn RoutePolicyProvider>,
            Arc::new(ProductionRoutePolicyWriter::new(Arc::clone(conn)))
                as Arc<dyn RoutePolicyWriter>,
            Arc::new(ProductionMigrationStatusProvider::new(Arc::clone(conn)))
                as Arc<dyn MigrationStatusProvider>,
            Arc::new(ProductionMigrationCompletionWriter::new(Arc::clone(conn)))
                as Arc<dyn MigrationCompletionWriter>,
            // Settings (phase 1+2)
            Arc::new(ProductionRetentionSettings::new(Arc::clone(conn)))
                as Arc<dyn RetentionSettingsProvider>,
            Arc::new(
                ProductionRetentionSettings::new(Arc::clone(conn))
                    .with_event_bus(Arc::clone(&event_bus)),
            ) as Arc<dyn RetentionSettingsWriter>,
            // Log/audit retention config (provider + writer share the conn).
            Arc::new(ProductionLogRetentionConfig::new(Arc::clone(conn)))
                as Arc<dyn LogRetentionConfigProvider>,
            Arc::new(ProductionLogRetentionConfig::new(Arc::clone(conn)))
                as Arc<dyn LogRetentionConfigWriter>,
            Arc::new(ProductionApplyFailurePolicy::new(Arc::clone(conn)))
                as Arc<dyn ApplyFailurePolicyProvider>,
            Arc::new(apply_failure_writer) as Arc<dyn ApplyFailurePolicyWriter>,
            Arc::new(ProductionStorageUsage::new(
                artifacts.topology.state_db_path.clone(),
                cache_db_path,
                logs_dir_for_usage,
            )) as Arc<dyn StorageUsageProvider>,
            Arc::new(ProductionRoutingPause::new(
                Arc::clone(conn),
                Arc::clone(coord),
            )) as Arc<dyn RoutingPauseProvider>,
            Arc::new(
                ProductionRoutingPause::new(Arc::clone(conn), Arc::clone(coord))
                    .with_event_bus(Arc::clone(&event_bus)),
            ) as Arc<dyn RoutingPauseWriter>,
            Arc::new(ProductionAutostart::new(
                Arc::clone(conn),
                Arc::clone(&autostart_helper),
                tray_path.clone(),
            )) as Arc<dyn AutostartProvider>,
        )
        .with_alerts_repo(Arc::clone(&alerts_repo))
        // On the ordinary single-user machine the answer is "nobody else" and
        // the user clears their own integrity alert unaided.
        .with_other_principals_reader(
            nrr_service_runtime::revision_signing::other_principals_hold_revisions(Arc::clone(
                conn,
            )),
        )
        .with_service_stability(
            Arc::clone(&service_stability) as Arc<dyn ServiceStabilityConfigProvider>,
            service_stability as Arc<dyn ServiceStabilityConfigWriter>,
        )
        // Archive directory + app version for the
        // diagnostics export handler. Archives directory is a
        // sibling of `logs/` and `audit/` under `data_dir`.
        .with_archives_config(
            artifacts.topology.data_dir.join("archives"),
            env!("CARGO_PKG_VERSION").to_string(),
        )
        // Collect host system info (OS/CPU/RAM) once at the
        // composition root (only here, in the Windows binary, can we call the
        // Windows collector) so the diagnostic archive's system_info.json can
        // identify the reporting host.
        .with_system_info(nrr_platform_windows::system_info::collect())
        // Attach the state-schema
        // version read above (same `conn`) for `health.json`.
        .with_state_schema_version(state_schema_version)
        .with_browser_policy_state(Arc::clone(conn))
        .with_managed_policy_requests(Arc::clone(conn))
        .with_managed_owner_selection_and_preflight(
            activation_coordinator.clone(),
            Arc::new(nrr_platform_windows::managed_owner::WindowsManagedOwnerVerifier),
            Some(managed_activation_preflight::observer(
                per_sid_orchestrator.as_ref().map(Arc::downgrade),
            )),
        )
        // Hand a finished archive to the user who asked for it. The service
        // tree is closed to ordinary accounts, so without this the export is a
        // file its requester cannot open.
        .with_file_handoff(Arc::new(
            nrr_platform_windows::file_handoff::IcaclsFileHandoff,
        ))
        // Fail-Closed probe wired against the same
        // settings DB connection. Reads per-SID `route_bindings`
        // every call (no caching) so policy changes reflected in
        // subsequent SnapshotInterfacesGet responses without restart.
        .with_fail_closed_probe(
            Arc::new(nrr_service_runtime::ProductionFailClosedProbe::new(
                Arc::clone(conn),
            ))
                as Arc<dyn nrr_service_runtime::ipc_handlers::providers::FailClosedStateProbe>,
        )
        // Preset export source reads the active
        // revision via `RevisionsRepository` and projects it to
        // canonical rules-file txt bytes for the
        // `preset.export.get` IPC op.
        .with_preset_export_source(Arc::new(
            nrr_service_runtime::production_preset_exporter::ProductionPresetExporter::new(
                Arc::clone(conn),
            ),
        )
            as Arc<dyn nrr_service_runtime::production_preset_exporter::PresetExportSource>)
        // Merge-preview source reconciles the caller's linked
        // rules-file text with their active revision (per-SID read-through)
        // for the `rules.merge-preview` IPC op. Reuses the same state DB
        // connection as the preset exporter.
        .with_merge_preview_source(Arc::new(
            nrr_service_runtime::production_merge_preview::ProductionMergePreviewSource::new(
                Arc::clone(conn),
            ),
        )
            as Arc<dyn nrr_service_runtime::production_merge_preview::MergePreviewSource>)
        // Settings export source reads per-SID
        // `route_bindings` + behavior mode and emits docs/en/rules-file-format.md Settings Export Format
        // YAML for the `settings.export.full` IPC op. Clock stamps
        // the `exported_at` field.
        .with_settings_export_source(
            Arc::new(
                nrr_service_runtime::production_settings_exporter::ProductionSettingsExporter::new(
                    Arc::clone(conn),
                ),
            )
                as Arc<dyn nrr_service_runtime::production_settings_exporter::SettingsExportSource>,
            Arc::new(SystemClock) as Arc<dyn nrr_service_runtime::activation_coordinator::Clock>,
        )
        // Share the same status the per-SID orchestrator
        // publishes unresolved app rules into, so SnapshotInitial can surface
        // them to the GUI as a banner.
        .with_app_enforcement_status(app_enforcement.clone())
        // Same split for the smart-kill-switch shared-IP count.
        .with_shared_ip_exemption_status(shared_ip_exemptions.clone())
        // Same split for the block-all posture banner flag.
        .with_block_all_posture_status(block_all_posture.clone());
        // Wire the post-write recompile hook
        // so a routing-active user's `route.policy.update` recompiles their
        // WFP filters mid-session. Only when the orchestrator exists (WFP available); otherwise the
        // update stays persist-only and applies on the next tray connect.
        let policy_trigger =
            per_sid_orchestrator.as_ref().map(|orch| {
                let trigger = build_apply_trigger(
                    orch,
                    &sid_registry,
                    route_coordinator.as_ref(),
                    pause_coordinator.as_ref(),
                );
                match activation_coordinator.as_ref() {
                Some(coordinator) => Arc::new(
                    nrr_service_runtime::activation_coordinator::ManagedPolicyApplyTrigger::new(
                        Arc::clone(coordinator),
                        trigger,
                    ),
                ) as Arc<dyn nrr_service_runtime::ipc_handlers::providers::RoutePolicyApplyTrigger>,
                None => trigger,
            }
            });
        if let Some(trigger) = policy_trigger.clone() {
            deps = deps.with_route_policy_apply_trigger(trigger);
        }
        // Wire the per-SID link-provider app writer so
        // `route.link-provider.set` resolves to the real handler (same
        // state-DB-backed impl as the route-policy writer).
        deps = deps.with_link_provider_writer(Arc::new(ProductionRoutePolicyWriter::new(
            Arc::clone(conn),
        ))
            as Arc<dyn nrr_service_runtime::ipc_handlers::providers::LinkProviderWriter>);
        // The gateways of other VPNs each user let through, and the question
        // that asks for them.
        nrr_service_runtime::vpn_gateway_confirm::wire_production(
            Arc::clone(conn),
            Arc::clone(&event_bus),
        );
        // Wire the full-reset auxiliary-state purger, same shape as the
        // route-policy writer above.
        // A full reset erases the user's connection history too.
        let mut purger =
            nrr_service_runtime::production_handlers_misc::ProductionPrincipalDataPurger::new(
                Arc::clone(conn),
            );
        if let Some(ring) = conn_trace_ring.as_ref() {
            purger = purger.with_conn_history(Arc::clone(ring));
        }
        deps = deps.with_principal_data_purger(Arc::new(purger)
            as Arc<dyn nrr_service_runtime::ipc_handlers::providers::PrincipalDataPurger>);
        // Wire the shared DoH resolver baseline store so
        // `doh.resolvers.get` / `doh.resolvers.set` resolve to real handlers.
        deps = deps.with_doh_resolver_store(Arc::new(
            nrr_service_runtime::production_handlers_misc::ProductionDohResolverListStore::new(
                Arc::clone(conn),
            ),
        )
            as Arc<dyn nrr_service_runtime::ipc_handlers::doh_resolvers::DohResolverListStore>);
        // The home-network suffix list the DNS guard leaves to the main link.
        {
            use nrr_service_runtime::production_local_dns_suffixes::{
                ProductionLocalDnsSuffixContext, ProductionLocalDnsSuffixStore,
            };
            deps = deps.with_local_dns_suffixes(
                Arc::new(ProductionLocalDnsSuffixStore::new(Arc::clone(conn))),
                Arc::new(ProductionLocalDnsSuffixContext::new(Arc::new(
                    ProductionRulesProvider::new(Arc::clone(conn)),
                ))),
            );
        }
        // Wire the FQDN/IP cache repository so the
        // `cache.clear` IPC op can clear it. Only when the cache DB opened.
        if let Some(cache) = cache_store.clone() {
            deps = deps.with_cache_repository(cache);
        }
        // Wire the opt-in browser-history seeder so
        // `diagnostics.seed-from-browser-history` resolves to the real handler.
        // Only when the cache DB opened (nothing to cache into otherwise). The
        // seeded entries are picked up by the next periodic reconcile (like the
        // OS-cache seed), so no recompute hook is threaded here.
        if let Some(cache) = cache_store.clone() {
            let history: Arc<dyn nrr_platform_api::browser_history::BrowserHistoryReadPort> = {
                #[cfg(target_os = "windows")]
                {
                    Arc::new(nrr_platform_windows::WindowsBrowserHistoryRead::new())
                }
                #[cfg(not(target_os = "windows"))]
                {
                    Arc::new(nrr_platform_api::browser_history::NoopBrowserHistoryRead)
                }
            };
            history.discard_leftover_copies();
            let rules: Arc<dyn RulesProvider> =
                Arc::new(ProductionRulesProvider::new(Arc::clone(conn)));
            // The boot auto-seed runs for each served user who opted in, each
            // from their own browser profiles.
            let served_sids: nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn = {
                let reg = Arc::clone(&sid_registry);
                let coord = route_coordinator.clone();
                Arc::new(move || match coord.as_ref() {
                    Some(c) => c.served_sids(&reg.active_sids()),
                    None => Vec::new(),
                })
            };
            let resolver: Arc<dyn nrr_platform_api::dns::DnsResolverPort> =
                Arc::new(nrr_platform_api::dns_budget::BudgetedDnsResolver::new(
                    Arc::new(WindowsDnsResolver::new()),
                ));
            let seeder = Arc::new(
                nrr_service_runtime::browser_history_seeder::BrowserHistorySeeder::new(
                    history, rules, resolver, cache,
                ),
            );
            deps = deps.with_browser_history_seeder(Arc::clone(&seeder));
            // Opt-in AUTOMATIC seed at boot: when the active
            // SID's stored policy has `browser_history_auto_seed`, run ONE seed
            // pass without the manual button. Detached worker with a bounded
            // retry: the active SID resolves only once the session roster and
            // route coordinator settle after service start. Never elevates
            // above the manual path — same seeder, same rule gate.
            {
                let seeder = Arc::clone(&seeder);
                let policy_conn = Arc::clone(conn);
                let spawned = std::thread::Builder::new()
                    .name("nrr-bh-autoseed".into())
                    .spawn(move || {
                        for _ in 0..12 {
                            std::thread::sleep(std::time::Duration::from_secs(5));
                            let users = served_sids();
                            if users.is_empty() {
                                continue;
                            }
                            for sid in users {
                            let enabled = policy_conn
                                .lock()
                                .ok()
                                .and_then(|guard| {
                                    nrr_storage::route_bindings::RouteBindingsRepository::new(
                                        &guard,
                                    )
                                    .load_for_sid(&sid)
                                    .ok()
                                })
                                .map(|r| r.browser_history_auto_seed)
                                .unwrap_or(false);
                            if enabled {
                                tracing::info!(
                                    target: "nrr::browser-history",
                                    msg_key = "svc-ipc-browser-history-autoseed-run",
                                    "auto-seed opt-in enabled — running boot browser-history seed",
                                );
                                // A manual import already running covers it.
                                if let Some(run) = seeder.try_begin(&sid) {
                                    let _ = run.run(std::time::SystemTime::now());
                                }
                            }
                            }
                            // Everyone present was consulted — one boot pass,
                            // not a periodic loop.
                            break;
                        }
                    });
                if let Err(e) = spawned {
                    tracing::warn!(
                        target: "nrr::browser-history",
                        msg_key = "svc-ipc-browser-history-autoseed-spawn-failed",
                        error = %e,
                        "could not spawn boot browser-history auto-seed worker",
                    );
                }
            }
        }
        // Wire the OS resolver-cache flush port so the GUI's split
        // "clear OS DNS cache" button flushes the real OS cache (same
        // mechanism as the boot / block-all-edge flushes).
        deps = deps
            .with_dns_cache_control(Arc::new(nrr_platform_windows::WindowsDnsCacheControl::new()));
        // Local networks under the kill-switch: the same coordinator that
        // computes the exemptions also answers what it discovered, so the list
        // the user ticks and the set the enforcement applies cannot drift.
        // "Does this address answer on the main link?" — asked when the user
        // presses Check, and on the auto-rules tick when they opted in.
        // Bounded by their own limits; the verdicts travel the same health
        // channel observed traffic uses.
        if let (Some(engine), Some(coord), Some(cache_arc), Some(conn_for_probe)) = (
            auto_rules_engine.as_ref(),
            route_coordinator.as_ref(),
            cache_store.as_ref(),
            settings_conn.as_ref(),
        ) {
            // `?` rules: the check runs from the engine's own tick; a verdict
            // re-applies its owner's policy the way a policy edit does.
            engine.attach_verify_primary(nrr_service_runtime::auto_rules::VerifyPrimaryWiring {
                probe: Arc::new(nrr_service_runtime::path_probe::SystemPathProbe),
                egress: Arc::clone(coord)
                    as Arc<dyn nrr_service_runtime::production_auto_rule_probe::EgressSources>,
                include_subdomains: {
                    let conn = Arc::clone(conn_for_probe);
                    Arc::new(move |sid: &str| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        nrr_service_runtime::production_rules_provider::include_subdomains_for(
                            &guard, sid,
                        )
                    })
                },
                keeps_names_off_main: {
                    let conn = Arc::clone(conn_for_probe);
                    Arc::new(move |sid: &str| {
                        let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                        nrr_service_runtime::production_rules_provider::keeps_names_off_main_for(
                            &guard, sid,
                        )
                    })
                },
                reapply: policy_trigger.clone().map(|trigger| {
                    Arc::new(move |sid: &str| trigger.on_policy_changed(sid))
                        as Arc<dyn Fn(&str) + Send + Sync>
                }),
            });
            let fqdn_for_probe: Arc<dyn FqdnCacheLookup> = Arc::new(SqliteFqdnCacheLookup::new(
                Arc::clone(cache_arc),
                FreshnessThresholds::default_production(),
            ));
            let probe_runner = Arc::new(
                nrr_service_runtime::production_auto_rule_probe::ProductionAutoRuleProbe::new(
                    Arc::clone(engine),
                    fqdn_for_probe,
                    Arc::clone(coord),
                    Arc::new(nrr_service_runtime::path_probe::PathProber::new(Arc::new(
                        nrr_service_runtime::path_probe::SystemPathProbe,
                    ))),
                    {
                        // The user's own bounds, clamped by `ProbeLimits::new`
                        // — a stored value can widen nothing.
                        let conn = Arc::clone(conn_for_probe);
                        Arc::new(move |sid: &str| {
                            use nrr_service_runtime::path_probe::ProbeLimits;
                            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                            let repo =
                                nrr_storage::route_bindings::RouteBindingsRepository::new(&guard);
                            match repo.load_for_sid(sid) {
                                Ok(record) => ProbeLimits::new(
                                    std::time::Duration::from_millis(u64::from(
                                        record.primary_probe_timeout_ms,
                                    )),
                                    record.primary_probe_max_targets as usize,
                                    std::time::Duration::from_secs(u64::from(
                                        record.primary_probe_repeat_secs,
                                    )),
                                ),
                                Err(_) => ProbeLimits::default(),
                            }
                        })
                    },
                )
                .with_verdicts(Arc::clone(&main_route_verdicts))
                .with_https(
                    nrr_service_runtime::site_check::https_head::RustlsHttpsHead::new(Arc::new(
                        nrr_service_runtime::path_probe::SystemPathProbe,
                    ))
                    .map(|head| {
                        Arc::new(head) as Arc<dyn nrr_service_runtime::site_check::HttpsHead>
                    }),
                )
                .with_primary_probe_guard(
                    nrr_service_runtime::discovery_observation::stored_primary_probe_guard(
                        Arc::clone(conn_for_probe),
                    ),
                )
                // Its own prober: the repeat-suppression is per instance, and a
                // shared one would skip every host the main-link pass had just
                // asked about.
                .with_secondary_prober(Arc::new(nrr_service_runtime::path_probe::PathProber::new(
                    Arc::new(nrr_service_runtime::path_probe::SystemPathProbe),
                )))
                // A host making an offer about itself has no rule, so nothing
                // cached its addresses.
                .with_observed_names(
                    nrr_service_runtime::observed_host_names::global_observed_host_names(),
                ),
            );
            // The user's own opt-in decides whether the tick runs the pass; the
            // stored repeat window is what keeps it a check rather than a
            // stream of connections.
            auto_probe_wiring = Some(nrr_service_runtime::service_tasks::AutoProbeWiring {
                runner: Arc::clone(&probe_runner)
                    as Arc<dyn nrr_service_runtime::ipc_handlers::providers::AutoRuleProbeRunner>,
                cadence: nrr_service_runtime::service_tasks::stored_auto_probe_cadence(Arc::clone(
                    conn_for_probe,
                )),
            });
            // A site that does not open while none of the user's surfaces
            // runs: their tray is started for one card, unless they muted it.
            if let Some(mutes) = block_notice_mute_store.clone() {
                use nrr_service_runtime::ipc_handlers::providers::AutoRuleProbeRunner;
                fn now_unix_ms() -> i64 {
                    let now = nrr_service_runtime::conn_observation_consumer::now_unix_ms();
                    i64::try_from(now).unwrap_or(i64::MAX)
                }
                let bus = Arc::clone(&event_bus);
                let gate = Arc::new(nrr_service_runtime::site_notice::SiteNoticeGate::new(
                    Arc::new(
                        nrr_platform_windows::site_notice::WindowsSiteNotice::beside_this_binary(),
                    ),
                    mutes,
                    Arc::new(move |sid: &str| bus.has_subscriber_for(sid)),
                ));
                let told = Arc::clone(&gate);
                engine.attach_site_not_opening(Arc::new(move |sid: &str, host: &str| {
                    told.site_not_opening(sid, host, now_unix_ms());
                }));
                let runner = Arc::clone(&probe_runner);
                let cadence = nrr_service_runtime::service_tasks::stored_auto_probe_cadence(
                    Arc::clone(conn_for_probe),
                );
                engine.attach_main_link_blocked_parked(Arc::new(
                    move |sid: &str, id: &str, host: &str| {
                        let now = now_unix_ms();
                        if !gate.would_tell(sid, host, now) {
                            return;
                        }
                        // With their own opt-in to automatic checks the
                        // additional link is asked first, and its answer
                        // tells; without it nothing is sent to ask.
                        if cadence(sid).enabled {
                            let _ = runner.probe(sid, &[id.to_owned()], &[]);
                        } else {
                            gate.site_not_opening(sid, host, now);
                        }
                    },
                ));
            }
            deps = deps.with_auto_rule_probe(probe_runner);
            // "Is it us or the site?": the same probe and links, the caller's
            // own trace and ledger, and the routes the explain probe answers.
            let routes =
                nrr_service_runtime::site_check::ExplainRoutes::new(deps.diagnostics.clone());
            let site_check = nrr_service_runtime::site_check::SiteCheckWiring {
                probe: Arc::new(nrr_service_runtime::path_probe::SystemPathProbe),
                egress: Arc::clone(coord)
                    as Arc<dyn nrr_service_runtime::production_auto_rule_probe::EgressSources>,
                cache: Arc::new(SqliteFqdnCacheLookup::new(
                    Arc::clone(cache_arc),
                    FreshnessThresholds::default_production(),
                )),
                routes: Arc::new(routes),
                engine: Some(Arc::clone(engine)),
                trace: conn_trace_ring.clone(),
                https: nrr_service_runtime::site_check::https_head::RustlsHttpsHead::new(Arc::new(
                    nrr_service_runtime::path_probe::SystemPathProbe,
                ))
                .map(|h| Arc::new(h) as Arc<dyn nrr_service_runtime::site_check::HttpsHead>),
                traffic_held: per_sid_orchestrator.as_ref().map(|orch| {
                    let orch = Arc::clone(orch);
                    Arc::new(move |sid: &str| orch.block_all_armed_for(sid))
                        as nrr_service_runtime::site_check::TrafficHeld
                }),
            };
            let checker = Arc::new(nrr_service_runtime::site_check::SiteChecker::new(
                site_check,
            ));
            checker.attach_manual(
                nrr_service_runtime::site_check::ManualSiteCheckWiring::production(
                    Arc::clone(conn_for_probe),
                    Arc::clone(coord)
                        as Arc<dyn nrr_service_runtime::production_auto_rule_probe::EgressSources>,
                    Arc::new(nrr_platform_windows::WindowsDnsCacheRead::new()),
                    Arc::new(|| {
                        upstream_dns_pool()
                            .current()
                            .or_else(nrr_service_runtime::site_check::captured_dns_upstream)
                    }),
                ),
            );
            deps = deps.with_site_check(checker);
        }
        // The one fact about a routed site nothing here can measure: the user
        // says it, and it only ever un-quietens that site's companions.
        if let Some(conn) = settings_conn.as_ref() {
            deps = deps.with_refusing_anchors(Arc::new(
                nrr_service_runtime::production_local_networks::ProductionRefusingAnchors::new(
                    Arc::clone(conn),
                ),
            ));
        }
        if let (Some(conn), Some(coord)) = (settings_conn.as_ref(), route_coordinator.as_ref()) {
            deps = deps.with_local_networks(Arc::new(
                nrr_service_runtime::production_local_networks::ProductionLocalNetworks::new(
                    Arc::clone(coord)
                        as Arc<dyn nrr_service_runtime::local_network_source::LocalNetworkSource>,
                    Arc::clone(conn),
                ),
            ));
        }
        // Wire the third-party binary inspector so the GUI
        // can show the user WHERE the shipped Wintun driver is, its SHA-256 and
        // who signed it, rather than only asserting that it is genuine.
        deps = deps.with_third_party_integrity(Arc::new(
            nrr_platform_windows::fake_ip::WindowsThirdPartyIntegrity::new(),
        ));
        // The rule form's count of what a rule by path covers for the caller.
        deps = deps.with_app_path_coverage(app_path_coverage());
        // Confirming a rule the protection of system programs refuses. Accounts
        // here are SIDs; the uid ceiling only completes the description.
        if let (Some(grants), Some(conn)) = (
            nrr_service_runtime::override_grants::installed(),
            settings_conn.as_ref(),
        ) {
            let rule_override = Arc::new(nrr_service_runtime::ipc_handlers::RuleOverrideDeps {
                grants: Arc::clone(grants),
                conn: Arc::clone(conn),
                folders: Some(Arc::new(
                    nrr_platform_windows::app_folders::WindowsProgramFolders::new(),
                )),
                live: Some(Arc::new(
                    nrr_platform_windows::conn_observe::live::WindowsLiveConnections::new(),
                )),
                unix_sys_uid_max: nrr_service_runtime::ipc_handlers::DEFAULT_UNIX_SYS_UID_MAX,
            });
            // The service accounts a confirmation covers are read again when
            // the set of services changes, never on an enforcement pass.
            nrr_service_runtime::override_recheck::start_for_service(
                Arc::clone(&rule_override),
                &nrr_platform_windows::service_set_change::WindowsServiceSetChangeObserver,
            );
            deps = deps.with_rule_override(rule_override);
        }
        // Wire the connection-trace ring so `conn-trace.entries.list`
        // serves recent observed connections (same Arc the observer feeds).
        if let Some(ring) = conn_trace_ring.clone() {
            deps = deps.with_conn_trace_ring(ring);
        }
        // Wire the sampler-backed traffic-counter provider + writer.
        if let Some(ts) = traffic_stats.as_ref() {
            deps = deps.with_traffic_stats(
                Arc::clone(ts) as Arc<dyn nrr_service_runtime::TrafficStatsProvider>,
                Arc::clone(ts) as Arc<dyn nrr_service_runtime::TrafficStatsWriter>,
            );
        }
        if let Some(state_conn) = settings_conn.as_ref() {
            deps = deps.with_ctl_rules_source(Arc::new(ProductionRulesProvider::new(Arc::clone(
                state_conn,
            ))));
        }
        // Expected-route inputs for the conn-trace viewer: rules +
        // FQDN cache + routing-active SID. Each row then carries where policy
        // EXPECTS it to egress, so the GUI can flag a secondary-expected flow
        // that actually left over the primary. A trace row names no user, so
        // the expectation is the longest-served user's.
        if let (Some(state_conn), Some(cache_arc)) = (settings_conn.as_ref(), cache_store.as_ref())
        {
            let rules: Arc<dyn nrr_service_runtime::per_sid_orchestrator::RulesProvider> =
                Arc::new(ProductionRulesProvider::new(Arc::clone(state_conn)));
            let fqdn: Arc<dyn FqdnCacheLookup> = Arc::new(SqliteFqdnCacheLookup::new(
                Arc::clone(cache_arc),
                FreshnessThresholds::default_production(),
            ));
            let active_sid: nrr_service_runtime::dns_observation_consumer::ActiveSidFn = {
                let reg = Arc::clone(&sid_registry);
                let coord = route_coordinator.clone();
                Arc::new(move || match coord.as_ref() {
                    Some(c) => c.effective_routing_sid(&reg.active_sids()),
                    None => reg.active_sids().first().cloned(),
                })
            };
            deps = deps.with_conn_trace_expectation(rules, fqdn, active_sid);
        }
        // Share the ONE assembly's read-only binding view so
        // the cache viewer and the synthetic explain probe surface the virtual
        // address a host currently resolves to. Same Arc the resolver / relay
        // draw from, so the address shown matches what is served.
        deps = deps.with_fake_ip_bindings(fake_ip_assembly.binding_view());
        // The coordinator pushes its enforcement reports on change only; the
        // snapshot serves the standing ones to a client that connects later.
        if let Some(coord) = route_coordinator.as_ref() {
            deps = deps.with_route_enforcement_status(coord.enforcement_status());
            // The additional route's status opens and closes the outage list
            // the trace ring keeps.
            if let Some(ring) = conn_trace_ring.as_ref() {
                coord
                    .enforcement_status()
                    .watch_outages(Arc::clone(ring.outage_blocks()));
            }
        }
        // Live fake-IP datapath probe for `service.health.get` /
        // `snapshot.initial.get`, so the GUI can show "fake-IP is ON but the
        // datapath is down" instead of staying silent through an outage.
        // `datapath_status` takes only the controller's short-lived mutex —
        // cheap enough for the health side channel.
        deps = deps.with_fake_ip_datapath_probe({
            let controller = Arc::clone(&fake_ip_controller);
            Arc::new(move || controller.datapath_status())
        });
        // The SAME companion-discovery engine the observation feed
        // writes into and the proposal tick drives, so the tray's list/accept/
        // dismiss act on exactly the suggestions the service parked.
        if let Some(engine) = auto_rules_engine.as_ref() {
            deps = deps.with_auto_rules(Arc::clone(engine));
            // `?` address rules are checked for the connections programs make.
            if let Some(ring) = conn_trace_ring.as_ref() {
                let engine = Arc::clone(engine);
                ring.attach_connection_watch(Arc::new(
                    move |sid: &str, remote: std::net::SocketAddr| {
                        engine.note_verify_connection(sid, remote)
                    },
                ));
            }
        }
        // Block-notice mutes: the durable store plus the SAME
        // `block_notice_center` the connection observer feeds, so a mute set
        // through IPC silences the very next matching episode.
        if let Some(store) = block_notice_mute_store.clone() {
            deps = deps.with_block_notice_mutes(store, Arc::clone(&block_notice_center));
        }
        // The SAME backlog the centre appends to, so a surface reads what the
        // drop path recorded.
        if let Some(store) = block_notice_journal_store.clone() {
            deps = deps.with_block_notice_journal(store);
        }
        // "Route this blocked host" — the SAME author the companion-domain
        // engine's accept path uses.
        if let Some(author) = block_notice_rule_author.clone() {
            deps = deps.with_block_notice_author(author);
        }
        register_production_handlers(&mut registry, Arc::new(deps));
    }
    // If the settings DB couldn't be opened (e.g. recovery path), the
    // registry stays empty — the supervisor will not transition to
    // `Running` because bootstrap was Blocking.

    IpcSurface {
        conn_trace_ndjson,
        conn_trace_ring,
        auto_probe_wiring,
        adapters_snapshot,
        registry,
    }
}

/// What a rule by program path covers for one person, read once per ask.
fn app_path_coverage() -> Arc<nrr_service_runtime::app_path_coverage::AppPathCoverage> {
    Arc::new(
        nrr_service_runtime::app_path_coverage::AppPathCoverage::new(
            Arc::new(nrr_platform_windows::app_folders::WindowsProgramFolders::new()),
            nrr_platform_api::enforcement::EnforcementCapabilities::current().app_path_rules,
        ),
    )
}
