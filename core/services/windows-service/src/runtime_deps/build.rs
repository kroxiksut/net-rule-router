//! Assembles the production `SupervisedRuntimeDeps` bundle — the top-level
//! function that calls every other submodule in this tree.

use super::*;
use nrr_platform_windows::win32_ffi::wfp_filter::{
    inspect_managed_startup_blocks, StartupBlockInventory, StartupBootGuardReadback,
};

/// The exit code of a process the hang watchdog ended. Any non-zero exit
/// without a `Stopped` report is a crash to SCM, which runs its recovery.
const HUNG_SERVICE_EXIT_CODE: i32 = 3;

fn check_managed_policy_startup(conn: Option<&Connection>) -> Result<(), String> {
    check_managed_policy_startup_with_repair(
        conn,
        read_managed_startup_filters,
        super::managed_readback::check,
        inspect_restart_state,
        restore_restart_blocks,
    )
}

fn inspect_restart_state(
    owner: &nrr_domain::user_principal::UserPrincipal,
    manifest: &nrr_storage::managed_policy_transition::ManagedTransitionManifest,
    blocks: &[nrr_platform_api::types::WfpFilterSpec],
) -> Result<StartupBlockInventory, String> {
    let owner = owner.clone();
    let blocks = blocks.to_vec();
    let users: Vec<_> = manifest
        .subjects()
        .iter()
        .map(|row| row.principal.clone())
        .collect();
    // Domain lookup and the first BFE call can stall. Only these reads may
    // outlive their shared budget; the worker cannot enter the writer.
    // The durable plan is pinned again before starting the synchronous write.
    super::boot_budgets::with_budget(
        "managed startup identities and filter inventory",
        std::time::Duration::from_secs(10),
        move || {
            use nrr_platform_windows::managed_owner::verify_managed_owner_identity;
            verify_managed_owner_identity(&owner)?;
            for user in users {
                if user != owner {
                    verify_managed_owner_identity(&user)?;
                }
            }
            inspect_managed_startup_blocks(&blocks)
        },
    )
    .map_err(|error| error.to_string())
}

fn restore_restart_blocks(blocks: &[nrr_platform_api::types::WfpFilterSpec]) -> Result<(), String> {
    let start = std::time::Instant::now();
    // SQLite holds the exact stable generation throughout this call. Never
    // detach a writer or try to acquire a second database lock from WFP.
    nrr_platform_windows::win32_ffi::wfp_filter::restore_managed_startup_blocks(blocks, || {
        if nrr_service_runtime::teardown_in_progress()
            || start.elapsed() >= std::time::Duration::from_secs(10)
        {
            return Err(nrr_platform_windows::PlatformError::Transient {
                operation: "managed startup blocks",
                detail: "shutdown or restoration deadline reached".into(),
            });
        }
        Ok(())
    })
    .map_err(|error| error.to_string())
}

pub(crate) fn read_managed_startup_filters(
    filters: Vec<nrr_platform_api::types::WfpFilterSpec>,
) -> Result<StartupBootGuardReadback, String> {
    // A BFE RPC can block even before the native enumeration deadline.
    // Only a read may outlive this startup budget.
    super::boot_budgets::with_budget(
        "managed startup WFP readback",
        std::time::Duration::from_secs(10),
        move || {
            nrr_platform_windows::win32_ffi::wfp_filter::verify_managed_static_filter_set_at_startup(
                &filters,
            )
        },
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
fn check_managed_policy_startup_with_readback(
    conn: Option<&Connection>,
    readback: impl FnMut(
        Vec<nrr_platform_api::types::WfpFilterSpec>,
    ) -> Result<StartupBootGuardReadback, String>,
    check_paths: impl FnMut(
        &Connection,
        &nrr_storage::managed_policy_transition::ManagedTransitionManifest,
        bool,
    ) -> Result<super::managed_readback::LivePaths, String>,
) -> Result<(), String> {
    check_managed_policy_startup_with_repair(
        conn,
        readback,
        check_paths,
        |_, _, _| Ok(StartupBlockInventory::Missing),
        |_| Ok(()),
    )
}

fn check_managed_policy_startup_with_repair(
    conn: Option<&Connection>,
    mut readback: impl FnMut(
        Vec<nrr_platform_api::types::WfpFilterSpec>,
    ) -> Result<StartupBootGuardReadback, String>,
    mut check_paths: impl FnMut(
        &Connection,
        &nrr_storage::managed_policy_transition::ManagedTransitionManifest,
        bool,
    ) -> Result<super::managed_readback::LivePaths, String>,
    inspect: impl FnOnce(
        &nrr_domain::user_principal::UserPrincipal,
        &nrr_storage::managed_policy_transition::ManagedTransitionManifest,
        &[nrr_platform_api::types::WfpFilterSpec],
    ) -> Result<StartupBlockInventory, String>,
    restore: impl FnOnce(&[nrr_platform_api::types::WfpFilterSpec]) -> Result<(), String>,
) -> Result<(), String> {
    use nrr_storage::managed_policy_transition::{
        ManagedPolicyRecoveryState, ManagedPolicyTransitionRepository,
    };

    let conn = conn.ok_or("managed policy state database is unavailable")?;
    let journal = ManagedPolicyTransitionRepository::new(conn);
    let recovery_state = || {
        journal
            .recovery_state()
            .map_err(|error| format!("cannot verify managed policy startup state: {error}"))
    };
    let state = recovery_state()?;
    let (reason, retained) = match &state {
        ManagedPolicyRecoveryState::Stable(snapshot) if !snapshot.enabled() => return Ok(()),
        ManagedPolicyRecoveryState::Stable(snapshot) => {
            let manifest = journal
                .stable_manifest(snapshot)
                .map_err(|error| {
                    format!("cannot verify the retained managed policy manifest: {error}")
                })?
                .ok_or("stable managed policy has no retained manifest")?;
            (
                "enabled managed policy requires verified Windows startup recovery",
                Some((snapshot, manifest)),
            )
        }
        ManagedPolicyRecoveryState::RestorePrevious(_)
        | ManagedPolicyRecoveryState::ReconcileCommitted(_) => (
            "pending managed policy transition requires verified Windows recovery",
            None,
        ),
    };
    // Never combine rows observed before an external operation with a new
    // journal. Each read is independent and neither changes the filters.
    let unchanged = || -> Result<(), String> {
        if recovery_state()? != state {
            return Err("managed policy journal changed during startup readback".into());
        }
        if let Some((snapshot, expected)) = &retained {
            let current = journal.stable_manifest(snapshot).map_err(|error| {
                format!("cannot recheck the retained managed policy manifest: {error}")
            })?;
            if current.as_ref() != Some(expected) {
                return Err(
                    "retained managed policy manifest changed during startup readback".into(),
                );
            }
        }
        Ok(())
    };
    // Restore only from a finished generation. Pending transitions retain
    // their own authority and must never be treated as a finished policy.
    let repair = (|| -> Result<&'static str, String> {
        let Some((snapshot, manifest)) = &retained else {
            return Ok("pending transition left unchanged");
        };
        let blocks = crate::managed_batch_authority::startup_stable_blocks(manifest)?;
        if blocks.is_empty() {
            return Ok("no retained address blocks");
        }
        let owner = snapshot.effective_owner().ok_or("missing managed owner")?;
        match inspect(owner, manifest, &blocks)? {
            StartupBlockInventory::AlreadyHeld => {
                return Ok("retained address blocks already held behind the legacy boot guard");
            }
            // This read does not authorize a write. Revalidate the generation
            // under SQLite, then the whole inventory inside WFP.
            StartupBlockInventory::Missing => {}
        }
        journal
            .with_stable_restart_pin(snapshot, manifest, || restore(&blocks))
            .map_err(|error| format!("cannot pin managed startup policy: {error}"))??;
        Ok("retained address blocks verified behind the legacy boot guard")
    })();
    unchanged()?;
    let repair = repair
        .map(str::to_owned)
        .unwrap_or_else(|error| format!("address block restoration unconfirmed: {error}"));
    let observed = (|| -> Result<StartupBootGuardReadback, String> {
        let (manifest, proposed) = match &state {
            ManagedPolicyRecoveryState::Stable(_) => (
                &retained.as_ref().ok_or("missing retained Windows plan")?.1,
                true,
            ),
            ManagedPolicyRecoveryState::RestorePrevious(attempt) => (
                attempt
                    .manifest
                    .as_ref()
                    .ok_or("missing previous Windows plan")?,
                false,
            ),
            ManagedPolicyRecoveryState::ReconcileCommitted(attempt) => (
                attempt
                    .manifest
                    .as_ref()
                    .ok_or("missing committed Windows plan")?,
                true,
            ),
        };
        let first = check_paths(conn, manifest, proposed)?;
        unchanged()?;
        let filters = match &state {
            ManagedPolicyRecoveryState::Stable(_) => {
                crate::managed_batch_authority::startup_stable_static_filters(manifest, &first)
            }
            ManagedPolicyRecoveryState::RestorePrevious(attempt)
            | ManagedPolicyRecoveryState::ReconcileCommitted(attempt) => {
                crate::managed_batch_authority::startup_pending_readback_filters(attempt, &first)
            }
        }?;
        let before = readback(filters.clone())?;
        unchanged()?;
        let paths = check_paths(conn, manifest, proposed);
        unchanged()?;
        if readback(filters)? != before {
            return Err("Windows boot guard changed during session and route readback".into());
        }
        first.require_same(&paths?)?;
        Ok(before)
    })();
    unchanged()?;
    let detail = match observed {
        Ok(StartupBootGuardReadback::Absent) => "expected visible WFP static policy observed with no legacy boot guard. Restart protection is unconfirmed".into(),
        Ok(StartupBootGuardReadback::Complete) => "expected visible WFP static policy and exact legacy boot guard observed around session and machine route checks. Per-user packet enforcement and restart protection are unconfirmed".into(),
        Err(error) => format!("Windows managed protection could not be verified: {error}"),
    };
    Err(format!("{reason} ({repair}. {detail})"))
}

/// Build the production dependency bundle that `run_supervised_runtime`
/// needs. Both SCM mode and console mode call this with the same
/// artifacts; the only thing they differ on is the
/// `ServiceController` impl (SCM vs eprintln) which lives outside the
/// deps bundle.
///
/// Opens a second `Connection` to the state DB
/// (alongside the bootstrap-owned `SqliteStateStore`) and wraps it in
/// `Arc<Mutex<_>>` so production settings providers and the routing-
/// pause coordinator can share access. WAL mode allows multiple
/// connections; busy_timeout is 5000 ms (set by storage layer
/// invariants).
pub(crate) fn build_supervised_runtime_deps(
    artifacts: &BootstrapArtifacts,
    // The boot-time tracing-reload handle (`None` on a degraded boot with
    // no log writer). Threaded into
    // `ProductionServiceStability`'s writer below so a mid-session
    // "Verbose service logging" Save takes effect live, no service restart.
    verbosity_handle: Option<TracingVerbosityHandle>,
) -> Result<SupervisedRuntimeDeps, String> {
    use nrr_service_runtime::{bootstrap::phases, state::ServiceHealthSeverity};

    // A replacement database may predate a managed transition. Assess it
    // before ordinary startup can sweep the filters or routes it left behind.
    if artifacts.report.phases.iter().any(|entry| {
        entry.phase == phases::STORAGE_STATE && entry.severity == ServiceHealthSeverity::Degraded
    }) {
        return Err("state database was restored; managed policy history is uncertain".into());
    }
    tracing::info!(target: "nrr::boot", msg_key = "svc-boot-stage-entered", stage = "open-state-db", "boot stage entered");
    let settings_conn = artifacts
        .usable_state_db()
        .and_then(open_settings_connection);
    {
        let state = settings_conn.as_ref().and_then(|conn| conn.lock().ok());
        check_managed_policy_startup(state.as_deref())?;
    }

    nrr_platform_api::source_link::install_interface_pinner(Box::new(
        nrr_platform_windows::source_link::UnicastInterface,
    ));
    // Bound here, not inline at the IPC surface, so the housekeeping tick can
    // collect expired dry-run tokens: a dry-run needs no elevation, skips the
    // mutation queue and parks its payload here until confirmed or expired.
    let mutation_tokens = Arc::new(MutationTokenStore::new());
    // At boot the VPN usually comes up after the service: its absence is quiet
    // for a while, not an outage.
    nrr_service_runtime::startup_quiet::install(
        i64::try_from(nrr_service_runtime::conn_observation_consumer::now_unix_ms())
            .unwrap_or(i64::MAX),
    );
    // Before any rules read: every one judges protected programs by these.
    nrr_service_runtime::protected_rules::install(
        nrr_platform_api::protected_places::ProtectedPlacesSource::protected_places(
            &nrr_platform_windows::protected_places::WindowsProtectedPlaces,
        ),
    );
    nrr_service_runtime::platform_notices::install_source(
        nrr_platform_windows::dns_redirect::reported_slugs,
    );
    // ── Shared HealthAggregator ────────────────────────────────────────
    // Constructed once at the top of the function so that:
    //   * `IpcHandlerDeps.health` (read-side, accessed via the IPC
    //     `ServiceHealthGet` handler) and
    //   * `SupervisedRuntimeDeps.health` (write-side, accessed by
    //     `supervised_runtime` to record bootstrap / clear lifecycle
    //     override / seed component severities)
    // resolve to THE SAME `Arc<HealthAggregator>` — otherwise the GUI would see
    // `service-state=starting, components=[]` forever even after the
    // supervisor transitions to `Running`, because it would be reading a
    // different aggregator than the one the supervisor seeds.
    let health_agg = Arc::new(HealthAggregator::new());
    // ── Event bus ────────────────────────────────────────────────────
    // Shared across all settings writers so push events surface on the
    // existing `StatusUpdatesSubscribe` channel. The
    // `SnapshotInitialResponse` carries the initial snapshot that primes
    // the GUI; subsequent state changes ride this bus.
    let event_bus = Arc::new(EventBus::new());
    // Made before the threads below exist, so every one of them can hold a
    // lease on it.
    let task_liveness =
        Arc::new(TaskLiveness::new(Arc::clone(&health_agg)).with_event_bus(Arc::clone(&event_bus)));
    nrr_service_runtime::override_recheck::report_to(Arc::clone(&task_liveness));
    // A wedged resolver or pass otherwise leaves the OS resolving through a
    // listener that never answers, with the service "running". The redirect
    // goes first and needs none of the service's locks; the exit is a crash to
    // SCM, whose recovery starts the service again. The acceptor waits for a
    // client inside its tick, so the watchdog pokes the pipe once per look and
    // a tick that still does not end is the hang.
    let accept_watch = task_liveness.tick_watch(
        nrr_service_runtime::service_tasks::ServiceTaskKind::IpcAcceptLoop,
        "accept",
        nrr_service_runtime::task_liveness::ACCEPT_TICK_DEADLINE,
    );
    let self_poke = Arc::new(crate::named_pipe_server::SelfPoke::service_pipe());
    if let Err(e) = nrr_service_runtime::task_liveness::spawn_hang_watchdog(
        Arc::clone(&task_liveness),
        Some(Arc::new(move || self_poke.poke())),
        Arc::new(|_task: &str, _seen: std::time::Duration| {
            let _ = nrr_platform_windows::dns_redirect::sweep_orphan_dns_state(
                &nrr_platform_windows::dns_redirect::TransactedNrptStore,
                &nrr_platform_windows::dns_redirect::WindowsSearchList,
            );
            std::process::exit(HUNG_SERVICE_EXIT_CODE);
        }),
    ) {
        tracing::warn!(
            target: "nrr::supervisor",
            msg_key = "svc-hang-watchdog-spawn-failed",
            error = %e,
            "hang watchdog could not start; a wedged resolver or pass is reported in health only",
        );
    }

    // Drained by the resume watchdog; filled by whoever notices a binding worth
    // re-resolving (today the fail-closed posture heartbeat).
    let rebind_requests = Arc::new(nrr_service_runtime::power_resume::RebindRequests::new());

    // User-configurable FQDN cache refresh cadence (Settings →
    // service-stability). Read once at startup; it becomes the refresh FLOOR
    // (`FreshnessThresholds::fallback_ttl_secs`) of the cache store + lookup.
    // The storage read path already clamps to the SSOT range; default 5 min
    // when no row exists or the settings DB is unavailable.
    let cache_refresh_secs = settings_conn
        .as_ref()
        .and_then(|c| c.lock().ok())
        .and_then(|g| {
            nrr_storage::service_stability_config::ServiceStabilityConfigRepository::new(&g)
                .get_or_default()
                .ok()
        })
        .map(|r| r.cache_refresh_interval_secs)
        .unwrap_or(nrr_domain::decision_lookup::CACHE_REFRESH_DEFAULT_SECS);

    // ── FQDN cache store ─────────────────────────────────────────────
    // Shared by the per-SID orchestrator's `SqliteFqdnCacheLookup` and
    // the DNS refresh task. Both consumers serialise through the same
    // mutex; the cache DB's WAL mode keeps reads from blocking the
    // engine's lookup path.
    tracing::info!(target: "nrr::boot", msg_key = "svc-boot-stage-entered", stage = "open-cache-db", "boot stage entered");
    let cache_store = open_cache_store(&artifacts.topology.cache_db_path, cache_refresh_secs);

    // ── Autostart helper ───────────────────────────────────────────────
    tracing::info!(target: "nrr::boot", msg_key = "svc-boot-stage-entered", stage = "autostart-probe", "boot stage entered");
    let tray_path = resolve_tray_binary_path();
    let autostart_helper = Arc::new(AutostartHelper::new(ProductionAutostartRegistry));

    // No startup probe here. The service runs as LocalSystem, so its
    // `HKEY_CURRENT_USER` is the SYSTEM hive — a probe would persist a reading
    // that cannot be true for the interactive user. The launcher owns autostart
    // (it runs as that user) and answers `autostart.*` before the pipe hop; an
    // absent row states "the service does not know", which is the truth.

    // ── Routing-pause coordinator ───────────────────────────────────
    // Built LATER, after the per-SID orchestrator exists, so it can use
    // the REAL `OrchestratorPauseDispatcher` (immediate WFP
    // remove/reinstall) instead of a `NoopPauseDispatcher` that only
    // persists the flag. See below.
    let sid_registry = Arc::new(ActiveSidRegistry::new());
    // Open the rebuildable traffic DB + build the sampler over the
    // Windows octet-counter source. Function-scope so both the IPC
    // provider (reads) and the `traffic-sample-tick` (writes) share it.
    tracing::info!(target: "nrr::boot", msg_key = "svc-boot-stage-entered", stage = "open-traffic-db", "boot stage entered");
    let traffic_sampler = open_traffic_sampler(&artifacts.topology.traffic_db_path);
    // Active-probe liveness shared state + the ICMP probe. The tracker
    // starts DISABLED (window 0 = safe default; nothing is ever
    // fail-closed by the probe until the user opts in via the setting). Shared
    // with the coordinator (dead/alive reader), the fast probe tick (writer of
    // verdicts), and — later — the setting handler (window writer).
    let liveness_tracker =
        Arc::new(nrr_service_runtime::secondary_liveness::SecondaryLivenessTracker::new(0));
    let reachability_probe: Arc<dyn nrr_platform_windows::reachability::ReachabilityProbe> =
        Arc::new(nrr_platform_windows::reachability::WindowsIcmpProbe);
    // Seed the tracker window from the persisted config at boot, so a
    // previously-set liveness window is active from startup (not only
    // after the first GUI Set). Best-effort: any read failure leaves the tracker
    // disabled (window 0), which never fail-closes.
    if let Some(conn) = settings_conn.as_ref() {
        if let Ok(c) = conn.lock() {
            let repo =
                nrr_storage::service_stability_config::ServiceStabilityConfigRepository::new(&c);
            if let Ok(rec) = repo.get_or_default() {
                liveness_tracker.set_window_secs(rec.secondary_liveness_window_secs as u64);
            }
        }
    }

    // The shared DNS-resolver controller (Mode B live re-arm). Created
    // empty here (before the IPC writer that will drive it); the platform factory
    // + persisted boot mode are installed below, once the cache / routing-SID /
    // recompute-hook inputs are available. Sharing the SAME `Arc` with the
    // service-stability writer is what lets a GUI enforcement-mode toggle start/
    // stop the resolver WITHOUT a service restart.
    let dns_resolver_controller =
        Arc::new(nrr_service_runtime::dns_resolver_service::DnsResolverController::new());
    // The fake-IP TUN/relay controller. Built here so the
    // service-stability writer's live-apply hook (below) and the boot
    // reconcile (further down) share ONE instance, exactly like the
    // resolver controller above. Its Wintun-backed factory is installed later,
    // once the cache / rules / routing-SID inputs exist.
    let fake_ip_controller = Arc::new(nrr_service_runtime::fake_ip::FakeIpController::new());
    fake_ip_controller.set_liveness(Arc::clone(&task_liveness));

    // The shared allocator the DNS answerer, the direct-host answerer and the
    // packet relay all draw from, so a hostname's virtual address means the
    // same thing on both sides. Built ONCE here (not per resolver instance)
    // precisely because the resolver is rebuilt on every start — two allocators
    // would hand out addresses the relay could not resolve back. Constructed
    // this early so the diagnostics handlers (cache viewer + explain probe) can
    // share its read-only `binding_view()`; persistence + factories attach to
    // the same Arc further down.
    let (fake_ip_scope, fake_ip_pool) = fake_ip_policy();
    // The routing principal is only known once the route coordinator exists,
    // further down; the network owner reads it through this slot.
    let fake_ip_principal_slot: Arc<
        std::sync::OnceLock<nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn>,
    > = Arc::new(std::sync::OnceLock::new());
    let fake_ip_assembly = Arc::new(
        nrr_service_runtime::fake_ip::FakeIpAssembly::new(fake_ip_scope, fake_ip_pool)
            // The tunnel's own interior is off limits to virtual addresses: a
            // caller sent to our TUN for an address that only exists inside the
            // tunnel gets nothing. Read through the process cell because the
            // coordinator that learns these subnets is built further down.
            .with_secondary_subnets({
                let cell = nrr_service_runtime::secondary_subnets::global_secondary_subnets();
                std::sync::Arc::new(move || cell.current())
            })
            // The confirmed tunnel client's transport must not depend on its tunnel.
            .with_vpn_client_bypass(Arc::new(
                nrr_service_runtime::fake_ip::OwnerLookupVpnClientBypass::new(
                    Arc::new(nrr_platform_windows::flow_owner::WindowsFlowOwnerLookup::new()),
                    nrr_service_runtime::vpn_client_registry::global_confirmed_vpn_clients(),
                )
                .with_service_programs(Arc::new(
                    nrr_platform_windows::WindowsAppPathResolver::new(),
                )),
            ))
            // A service restart leaves the fake-IP addresses in place (they are
            // the hostname's stable identity) but rebuilds the userspace stack
            // empty — an application still holding a socket to one never gets
            // reset and sits on a dead connection instead of re-resolving.
            .with_stale_flow_reset(Arc::new(
                nrr_platform_windows::stale_flows::WindowsStaleFlowReset::new(),
            ))
            // A host whose real address sits in a network the user routes over
            // the additional link keeps its real answer. Empty cell, one miss.
            .with_network_owner(Arc::new(
                nrr_service_runtime::fake_ip::ActivePrincipalNetworks::new(
                    nrr_service_runtime::fake_ip::global_rule_networks(),
                    {
                        let slot = Arc::clone(&fake_ip_principal_slot);
                        Arc::new(move || slot.get().and_then(|active| active()))
                    },
                ),
            )),
    );

    // ── ActivationCoordinator stack ────────────────────────────────
    // Built only when settings_conn opened cleanly. The coordinator owns
    // the SQLite revisions table, the file-backed apply marker, the audit
    // emitter (which publishes `RevisionStatusChanged` push events on
    // terminal transitions), and a `NoopRulesApplyDispatcher` that swaps
    // for `ProductionRulesApplyDispatcher` once the orchestrator's
    // RoutePolicySource adapter lands.
    let id_generator = Arc::new(ProductionIdGenerator::new());

    // Recovery audit sink for safe-disable. Built once when
    // the audit writer is available; threaded into the
    // `ProductionMutationExecutor` so `safe_disable` can record
    // `SafeDisableExecuted` audit events.
    let recovery_audit_sink: Option<Arc<dyn RecoveryAuditSink>> =
        artifacts.audit_writer.as_ref().map(|w| {
            Arc::new(ProductionRecoveryAuditSink::new(
                Arc::clone(w),
                Arc::clone(&id_generator),
            )) as Arc<dyn RecoveryAuditSink>
        });

    // Raised by callers whose pass may not be skipped as unchanged: they bring
    // a fact no pass input sees, or they wait for the pass to land.
    let full_pass = nrr_service_runtime::pass_inputs::FullPassRequest::default();
    // Filled once the recompute hook exists: work that outlives its caller (a
    // seed past its wait, a background disk walk) calls back into the hook.
    let recompute_slot: Arc<std::sync::OnceLock<std::sync::Weak<dyn Fn() + Send + Sync>>> =
        Arc::new(std::sync::OnceLock::new());
    let recompute_later: Arc<dyn Fn() + Send + Sync> = {
        let slot = Arc::clone(&recompute_slot);
        let full_pass = full_pass.clone();
        Arc::new(move || {
            if let Some(hook) = slot.get().and_then(std::sync::Weak::upgrade) {
                full_pass.request();
                hook();
            }
        })
    };
    // A dropped connection names its program in the kernel's device spelling;
    // rules by path are written with drive letters.
    nrr_service_runtime::app_observation_lookup::global_app_observations().set_image_normalizer(
        Arc::new(|image: &str| {
            nrr_platform_windows::win32_path_from_nt_path_cached(image)
                .map(|path| path.to_string_lossy().into_owned())
        }),
    );
    // A finished disk walk changes what app rules resolve to, and nothing it
    // finds is stored anywhere a pass's inputs can see, so it is an input of
    // its own.
    let app_walk_generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let app_walk_found: Arc<dyn Fn() + Send + Sync> = {
        let generation = Arc::clone(&app_walk_generation);
        let later = Arc::clone(&recompute_later);
        Arc::new(move || {
            generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            later();
        })
    };

    // ── Per-SID apply orchestrator ──────────────────────────────────
    // Lives in `runtime_deps::per_sid_apply`; see that module for why it moved
    // and what crosses the boundary.
    let enforcement_writes =
        Arc::new(nrr_service_runtime::enforcement_write_gate::EnforcementWriteGate::default());
    let per_sid_apply::PerSidApplyStack {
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
        route_path:
            (
                per_sid_orchestrator,
                route_coordinator,
                rule_hostname_seeder,
                dns_observation_consumer,
                auto_rules_engine,
                app_destination_memory,
            ),
    } = per_sid_apply::build(per_sid_apply::PerSidApplyInputs {
        app_walk_found,
        artifacts,
        cache_refresh_secs,
        cache_store: cache_store.clone(),
        enforcement_writes: Arc::clone(&enforcement_writes),
        event_bus: Arc::clone(&event_bus),
        fake_ip_controller: Arc::clone(&fake_ip_controller),
        health_agg: Arc::clone(&health_agg),
        full_pass: full_pass.clone(),
        id_generator: Arc::clone(&id_generator),
        liveness_tracker: Arc::clone(&liveness_tracker),
        reachability_probe: Arc::clone(&reachability_probe),
        rebind_requests: Arc::clone(&rebind_requests),
        settings_conn: settings_conn.clone(),
        sid_registry: Arc::clone(&sid_registry),
    });

    block_notice_center
        .dns_compatibility()
        .attach_resolver(Arc::clone(&dns_resolver_controller));
    block_notice_center
        .dns_compatibility()
        .attach_system_dns(Arc::new(
            nrr_platform_api::dns_budget::BudgetedDnsResolver::new(Arc::new(
                WindowsDnsResolver::uncached_system_probe(),
            ))
            .with_budget(std::time::Duration::from_secs(3))
            .with_max_in_flight(1),
        ));
    block_notice_center
        .dns_compatibility()
        .attach_browser_settings(Arc::new(
            nrr_platform_windows::browser_dns_settings::WindowsBrowserDnsSettings,
        ));
    block_notice_center
        .dns_compatibility()
        .attach_program_normalizer(Arc::new(|program| {
            nrr_platform_windows::win32_path_from_nt_path_cached(program)
                .map(|path| path.to_string_lossy().to_lowercase())
        }));
    if let Some(coordinator) = route_coordinator.as_ref() {
        let coordinator = Arc::clone(coordinator);
        block_notice_center
            .dns_compatibility()
            .attach_secondary_status(Arc::new(move |sid| {
                Some(coordinator.resolve_egress_source_ips(sid).1.is_some())
            }));
    }

    // A full reset must empty what these hold in memory, or they write it back.
    if let Some(engine) = auto_rules_engine.as_ref() {
        nrr_service_runtime::principal_reset::register(
            &(engine.clone()
                as Arc<dyn nrr_service_runtime::principal_reset::PrincipalStateHolder>),
        );
    }
    nrr_service_runtime::principal_reset::register(
        &(block_notice_center.clone()
            as Arc<dyn nrr_service_runtime::principal_reset::PrincipalStateHolder>),
    );

    // ── DB-MAC tamper bootstrap ───────────────────────────────────────
    // Lives in `runtime_deps::storage_integrity`.
    let storage_integrity::StorageIntegrity {
        activation_coordinator,
        revision_watch,
        block_notice_rule_author,
    } = storage_integrity::build(storage_integrity::StorageIntegrityInputs {
        artifacts,
        settings_conn: settings_conn.clone(),
        cache_store: cache_store.clone(),
        enforcement_writes: Arc::clone(&enforcement_writes),
        event_bus: Arc::clone(&event_bus),
        health_agg: Arc::clone(&health_agg),
        sid_registry: Arc::clone(&sid_registry),
        id_generator: Arc::clone(&id_generator),
        per_sid_orchestrator: per_sid_orchestrator.clone(),
        route_coordinator: route_coordinator.clone(),
        auto_rules_engine: auto_rules_engine.clone(),
    });

    // ── Full IPC handler registration ─────────────────
    // Lives in `runtime_deps::ipc_surface`; the router and the named pipe
    // server that consume its registry stay here.
    let ipc_surface::IpcSurface {
        conn_trace_ndjson,
        conn_trace_ring,
        auto_probe_wiring,
        adapters_snapshot,
        registry,
    } = ipc_surface::build(ipc_surface::IpcSurfaceInputs {
        artifacts,
        activation_coordinator: activation_coordinator.clone(),
        api: Arc::clone(&api),
        app_enforcement: app_enforcement.clone(),
        auto_rules_engine: auto_rules_engine.clone(),
        autostart_helper: Arc::clone(&autostart_helper),
        block_all_posture: block_all_posture.clone(),
        block_notice_center: Arc::clone(&block_notice_center),
        block_notice_journal_store: block_notice_journal_store.clone(),
        block_notice_mute_store: block_notice_mute_store.clone(),
        block_notice_rule_author: block_notice_rule_author.clone(),
        cache_store: cache_store.clone(),
        dns_resolver_controller: Arc::clone(&dns_resolver_controller),
        event_bus: Arc::clone(&event_bus),
        fake_ip_assembly: Arc::clone(&fake_ip_assembly),
        fake_ip_controller: Arc::clone(&fake_ip_controller),
        fake_ip_replan: Arc::clone(&fake_ip_replan),
        health_agg: Arc::clone(&health_agg),
        liveness_tracker: Arc::clone(&liveness_tracker),
        main_route_verdicts: Arc::clone(&main_route_verdicts),
        mutation_tokens: Arc::clone(&mutation_tokens),
        pause_coordinator: pause_coordinator.clone(),
        per_sid_orchestrator: per_sid_orchestrator.clone(),
        recovery_audit_sink: recovery_audit_sink.clone(),
        route_coordinator: route_coordinator.clone(),
        settings_conn: settings_conn.clone(),
        shared_ip_exemptions: shared_ip_exemptions.clone(),
        sid_registry: Arc::clone(&sid_registry),
        traffic_sampler: traffic_sampler.clone(),
        tray_path: tray_path.clone(),
        verbosity_handle,
    });

    // The router refuses a privileged mutation whose audit record cannot be
    // written. With the no-op emitter that safeguard could never fire and the
    // trail was empty; wired to the real writer it does both jobs.
    let audit: Arc<dyn IpcAuditEmitter> = match artifacts.audit_writer.as_ref() {
        Some(writer) => Arc::new(
            nrr_service_runtime::production_ipc_audit::ProductionIpcAuditEmitter::new(Arc::clone(
                writer,
            )),
        ),
        None => Arc::new(NoopIpcAuditEmitter),
    };
    let router = Arc::new(
        IpcRouter::new(
            registry,
            Arc::clone(&audit),
            nrr_service_runtime::ipc::MUTATION_QUEUE_CAPACITY,
        )
        .with_managed_policy_storage(settings_conn.clone())
        .with_enforcement_write_gate(enforcement_writes),
    );
    // The pipe server MUST share the SAME
    // `ActiveSidRegistry` the route coordinator + WFP orchestrator read. With
    // the plain `::new` (active_sids = None) no connection ever called
    // `on_connect`, so `registry.active_sids()` was ALWAYS empty: routing
    // `recompute_active([])` cleared everything and WFP activations reported
    // `succeeded: 0`. Wiring the registry here is what makes a tray connection
    // mark its SID routing-active so enforcement actually targets the user.
    let ipc_server: Arc<dyn IpcServer> = Arc::new(
        WindowsNamedPipeServer::new_with_active_sid_registry(
            router,
            audit,
            Arc::clone(&sid_registry),
        )
        .with_event_bus(Arc::clone(&event_bus))
        .with_accept_watch(accept_watch),
    );

    // ── Adapter monitor ─────────────────────────────────────────────────
    // Shares the `Arc<dyn WindowsApiPort>` constructed above for the
    // per-SID orchestrator. One platform handle, two consumers.
    let source = WindowsApiAdapterSource::new(Arc::clone(&api));
    let adapter_monitor = Arc::new(AdapterMonitor::new(Arc::new(source), ADAPTER_DEBOUNCE_MS));

    // ── Operation results ───────────────────────────────────────────────
    let operation_results = Arc::new(OperationStatusStore::default());

    // ── DNS refresh orchestrator ─────────────────────────────────────
    // Production resolver + the shared cache mutex. Constructed only
    // when the cache opened — without a cache there's nothing to
    // refresh. The orchestrator is `Arc`-shared between the supervisor
    // task (constructed below by `spawn_optional_tasks`) and any
    // future manual-refresh IPC handler.
    let dns_refresh_orchestrator: Option<Arc<DnsRefreshOrchestrator>> =
        cache_store.as_ref().map(|cache_arc| {
            // Same hosts-bypass decorator as the seeder, so refreshed
            // rule hosts also skip a hosts/adblock loopback pin while the
            // active user's posture is ON (the default).
            let refresh_active_sid: nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn = {
                let reg = Arc::clone(&sid_registry);
                let coord = route_coordinator.clone();
                Arc::new(move || match coord.as_ref() {
                    Some(c) => c.effective_routing_sid(&reg.active_sids()),
                    None => reg.active_sids().first().cloned(),
                })
            };
            let refresh_served: nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn = {
                let reg = Arc::clone(&sid_registry);
                let coord = route_coordinator.clone();
                Arc::new(move || match coord.as_ref() {
                    Some(c) => c.served_sids(&reg.active_sids()),
                    None => reg.active_sids(),
                })
            };
            let refresh_egress = route_coordinator.as_ref().map(|coord| {
                build_dns_egress_policy(
                    coord,
                    Arc::clone(&refresh_active_sid),
                    settings_conn.as_ref().map(|conn| {
                        nrr_service_runtime::dns_stack::egress_rule_hosts_with_activation(
                            Arc::clone(conn),
                            Arc::clone(&refresh_active_sid),
                            Some(Arc::clone(&refresh_served)),
                            pause_coordinator.as_ref().map(|c| c.paused_view()),
                            activation_coordinator.as_deref(),
                        )
                    }),
                )
            });
            let resolver: Arc<dyn nrr_platform_windows::dns::DnsResolverPort> =
                build_hosts_bypass_resolver(
                    settings_conn.as_ref().map(Arc::clone),
                    Some(refresh_served),
                    refresh_egress,
                );
            let mut refresher = DnsRefreshOrchestrator::new(resolver, Arc::clone(cache_arc));
            // Only hosts a rule names, or that were used lately, are worth
            // re-resolving; the rest age out.
            if let (Some(conn), Some(coord)) = (settings_conn.as_ref(), route_coordinator.as_ref())
            {
                let rules: Arc<dyn nrr_service_runtime::per_sid_orchestrator::RulesProvider> =
                    Arc::new(ProductionRulesProvider::new(Arc::clone(conn)));
                let coord = Arc::clone(coord);
                let registry = Arc::clone(&sid_registry);
                let present: nrr_service_runtime::service_tasks::PresentPrincipalsFn =
                    Arc::new(move || coord.served_sids(&registry.active_sids()));
                refresher = refresher.with_use_gate(
                    nrr_service_runtime::dns_refresh::rule_named_hosts(rules, present),
                    nrr_service_runtime::dns_refresh::REFRESH_USED_WITHIN,
                );
            }
            Arc::new(refresher)
        });
    // Hand the refresher to the apply path (see `with_unresolved_hosts_sink`).
    // Before this point a rule naming an unresolved host simply waits for the
    // ordinary refresh, which is the old behaviour.
    if let Some(refresher) = dns_refresh_orchestrator.as_ref() {
        let _ = dns_resolve_now_slot.set(Arc::clone(refresher));
    }

    // ── Diagnostics cleanup wiring ──────────────────────────────────────
    let logs_dir: PathBuf = artifacts.topology.logs_dir.clone();
    // The operator's saved retention caps and accept-loop policy; the documented
    // defaults where the settings DB or a row is unavailable. Audit files live
    // in the same `logs_dir` (run_audit targets only `nrr_audit_*`).
    let nrr_service_runtime::boot_settings::BootSettings {
        stability: stability_config,
        log_retention,
        audit_retention,
    } = nrr_service_runtime::boot_settings::read_boot_settings(settings_conn.as_ref());
    let cleanup_scope = ManualCleanupScope {
        operational_logs: true,
        diagnostic_temp_data: false,
        exported_archives: false,
    };

    // Last-logged "leak-guard reconciled" `added` count per
    // SID. `reconcile_secondary_coverage` fires on every hook tick (DNS
    // warm-up, adapter up/down, the 30 s safety tick) and re-derives the same
    // non-zero `added` count in bursts while nothing actually changed — log
    // at INFO only when a SID's count differs from what was last logged,
    // DEBUG otherwise.
    let leak_guard_log_state: Arc<Mutex<std::collections::HashMap<String, usize>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));

    // Recompute the active user's routes after a DNS
    // refresh tick warms the FQDN cache (a previously-cold domain/zone rule
    // can now produce routes). Closes over the coordinator + registry.
    // Everything the recompute reads, as change numbers: a pass asked for by a
    // timer or an event that changed nothing then costs a few reads.
    let pass_inputs = {
        use nrr_platform_api::adapters::AdapterEventSource;
        use nrr_service_runtime::pass_inputs::{
            applying_revision, change_hashed, hashed, rule_overrides, table_writes,
            verify_verdicts, PassInputs, PLAN_BLIND_STATE_TABLES,
        };
        // The route table and the adapter list are read again only after the OS
        // says the network moved; a refused subscription leaves them read per call.
        let net_change = nrr_platform_api::net_change::NetChangeGeneration::new();
        let net_subscription =
            net_change.follow(&nrr_platform_windows::network_change::WindowsNetworkChangeObserver);
        // The OS notices fired while the machine slept.
        rebind_requests.set_wake_refresh({
            let generation = net_change.clone();
            let full_pass = full_pass.clone();
            Arc::new(move || {
                generation.bump();
                full_pass.request();
            })
        });
        let (routes_cached, routes_fresh) = change_hashed(net_change.clone(), {
            let api = Arc::clone(&api);
            move || api.get_ip_forward_table()
        });
        // The coordinator reads the adapter list through the same cache, so a
        // pass and its fingerprint share one enumeration.
        let adapter_links = match route_coordinator.as_ref() {
            Some(coord) => coord.adapter_cache(net_change),
            None => Arc::new(nrr_platform_api::net_change::ChangeCached::new(
                net_change,
                {
                    let adapters = WindowsApiAdapterSource::new(Arc::clone(&api));
                    move || adapters.enumerate_all().ok()
                },
            )),
        };
        let state_db = artifacts.topology.state_db_path.clone();
        let cache = cache_store.clone();
        let observations = nrr_service_runtime::app_observation_lookup::global_app_observations();
        let walks = Arc::clone(&app_walk_generation);
        let liveness = Arc::clone(&liveness_tracker);
        let vpn_clients = Arc::clone(&learned_vpn_client_apps);
        let fake_ip = Arc::clone(&fake_ip_controller);
        Arc::new(
            PassInputs::new()
                .with_full_pass_request(full_pass.clone())
                .with_source(
                    "vpn-clients",
                    hashed(move || {
                        let mut paths = vpn_clients.current();
                        paths.sort_unstable();
                        Ok::<_, std::convert::Infallible>(paths)
                    }),
                )
                .with_source(
                    "fake-ip",
                    Arc::new(move || Some(u64::from(fake_ip.is_running()))),
                )
                .with_source("state", table_writes(state_db, PLAN_BLIND_STATE_TABLES))
                .with_source("applying", applying_revision())
                .with_source("verdicts", verify_verdicts())
                .with_source("overrides", rule_overrides())
                .with_source(
                    "cache",
                    Arc::new(move || cache.as_ref()?.lock().ok()?.change_generation()),
                )
                .with_source("apps", Arc::new(move || Some(observations.generation())))
                .with_source(
                    "app-walks",
                    Arc::new(move || Some(walks.load(std::sync::atomic::Ordering::Relaxed))),
                )
                .with_cached_own_writes_source("routes", routes_cached, routes_fresh)
                // A dead-but-Up tunnel changes the plan without changing the
                // adapter, so each link's liveness verdict is read with it.
                .with_source(
                    "adapters",
                    hashed(move || {
                        // Owns the subscription: the feed lives as long as the source.
                        let _feed = &net_subscription;
                        let now = nrr_service_runtime::boot_clock::BootInstant::now();
                        adapter_links.get().ok_or(()).map(|links| {
                            links
                                .into_iter()
                                .map(|link| {
                                    let dead = liveness.is_dead(link.index, now);
                                    (link, dead)
                                })
                                .collect::<Vec<_>>()
                        })
                    }),
                ),
        )
    };

    let route_recompute_hook: Option<nrr_service_runtime::supervised_runtime::RouteRecomputeHook> =
        route_coordinator.as_ref().map(|coord| {
            let pass_inputs = Arc::clone(&pass_inputs);
            let coord = Arc::clone(coord);
            let registry = Arc::clone(&sid_registry);
            let dns_compatibility = block_notice_center.dns_compatibility();
            let leak_guard_log_state = Arc::clone(&leak_guard_log_state);
            // Names the tables behind a `state` move in the slow-pass line.
            let state_tables = nrr_service_runtime::pass_inputs::TableWriteDiff::new(
                artifacts.topology.state_db_path.clone(),
                nrr_service_runtime::pass_inputs::PLAN_BLIND_STATE_TABLES,
            );
            // This hook fires on the DNS warm-up
            // tick, the adapter-monitor tick (secondary up/down/reconnect) AND the 30 s
            // route-reconcile safety tick. It (a) grows the route table + the
            // kill-switch block set for freshly-observed secondary IPs (else a
            // new IP routes via the secondary adapter yet leaks out the primary the instant the
            // secondary drops), and (b) reconciles the leak-guard against the freshly-
            // resolved secondary LUID. `reconcile_secondary_coverage` is make-before-
            // break (adds new before deleting superseded — blocks never lift, so
            // window-free) and a no-op when nothing changed. It supersedes the
            // add-only `refresh_secondary_coverage` here because add-only cannot
            // reap the DEAD-LUID egress permit a secondary reconnect leaves:
            // the stale permit would otherwise keep blocking legit secondary traffic
            // until a policy recompile. The 30 s safety tick also catches a same-
            // ifindex LUID swap the availability monitor cannot see.
            let orch = per_sid_orchestrator.clone();
            // Seed rule hostnames BEFORE recompute: the /32 set gates both the
            // secondary route and the fail-closed block, and after boot a rule
            // host with no /32 leaked to the primary. The wait is bounded — a
            // seed that outlives it recomputes again when it lands.
            let seeder = rule_hostname_seeder.clone();
            let late_recompute = Arc::clone(&recompute_later);
            // Piggy-back the Mode-B resolver watchdog on this
            // periodic hook: if the resolver is enabled but its serve thread exited
            // unexpectedly, re-arm it.
            let dns_ctl = Arc::clone(&dns_resolver_controller);
            // The IPv6 route table, written to the log whenever it CHANGES.
            // This hook already fires on every adapter/network change, so it is
            // the cheapest honest place to notice one; the logger itself stays
            // silent while the table is stable.
            let v6_routes = Arc::new(nrr_service_runtime::ipv6_route_log::Ipv6RouteTableLog::new());
            let v6_api = Arc::clone(&api);
            Arc::new(move || {
                // A recompute that lands after the stop teardown stripped the
                // filters puts them back into a process that is about to exit —
                // and a non-dynamic WFP filter outlives the process.
                if nrr_service_runtime::teardown_in_progress() {
                    return;
                }
                dns_compatibility.refresh_system_dns_isolation();
                // What this pass costs, phase by phase. A 10 s median with
                // requests queueing behind it was measured as ONE number, which
                // says nothing about what to take off the periodic path.
                let mut timings = nrr_service_runtime::phase_timings::PhaseTimings::start();
                let tray_active = registry.active_sids();
                // Enforce for the effective routing
                // user even with NO tray connected (console-session user,
                // service-driven scope). The seeder and the WFP
                // orchestrator below must not only ever see tray-connected SIDs — a
                // tray-less boot (or a dead tray subscription) would otherwise
                // leave the WFP half completely unarmed while the route half
                // enforced normally.
                let active = coord.effective_enforcement_sids(&tray_active);
                let fingerprint = pass_inputs.fingerprint(&(&tray_active, &active));
                if fingerprint.is_some_and(|fp| pass_inputs.is_settled(fp)) {
                    dns_ctl.tick_observed().log_arming("settled-route-pass");
                    return;
                }
                // After the settled check: a table that moved unsettles the pass, so a skipped
                // call has nothing new to log and must not pay a table walk.
                v6_routes.log_if_changed(v6_api.as_ref(), "network-change");
                let mut moved = pass_inputs.moved();
                let network_changed =
                    nrr_service_runtime::pass_inputs::network_may_have_changed(&moved);
                if moved.split(',').any(|source| source == "state") {
                    moved = format!("{moved}:{}", state_tables.since_last());
                }
                // Settled only by a pass that went through without an error.
                let mut clean = true;
                if let Some(seeder) = seeder.as_ref() {
                    seeder.seed_within(
                        active.clone(),
                        nrr_service_runtime::rule_hostname_seeder::SEED_WAIT_BUDGET,
                        Arc::clone(&late_recompute),
                    );
                }
                timings.mark("seed");
                match coord.recompute_active_observed(&tray_active) {
                    Ok(report) => report.log_summary(),
                    Err(e) => {
                        clean = false;
                        tracing::error!(
                        target: "nrr::route-coordinator",
                        msg_key = "svc-boot-route-recompute-failed",
                        error = %e,
                        "route recompute after DNS warm-up failed",
                        );
                    }
                }
                timings.mark("routes");
                if let Some(orch) = orch.as_ref() {
                    // Membership is the orchestrator's one decider (served minus
                    // paused), read under its membership lock, so the pass, a
                    // tray exit and a pause cannot act on different views. A
                    // user gone from every session past the departure grace
                    // leaves with their routes AND their filters: with nobody
                    // served there is no route-table owner, so the service
                    // accounts' pins have no routes to pin to, and a block
                    // without its route is a dead end for system traffic, not
                    // protection. This tick fires at task spawn, on every
                    // adapter/network change, and every 30 s; a decider that
                    // cannot answer (pause-flag read error) touches nothing.
                    // A pass before the engine opened did nothing, so it
                    // settles nothing either.
                    if !orch.engine_open() {
                        clean = false;
                    }
                    let settled = match orch.settle() {
                        Ok(sids) => sids,
                        Err(e) => {
                            clean = false;
                            tracing::error!(
                                target: "nrr::per_sid_orchestrator",
                                msg_key = "svc-boot-enforcement-reconcile-failed",
                                error = %e,
                                "periodic enforcement reconcile failed",
                            );
                            orch.installed_sids()
                        }
                    };
                    timings.mark("filters");
                    for sid in &settled {
                        match orch.reconcile_secondary_coverage_with_source(sid) {
                            Ok(report) => {
                                report.log_observation("periodic-coverage");
                                let n = report.filters_added;
                                if n == 0 {
                                    continue;
                                }
                                let changed = {
                                    let mut g = leak_guard_log_state
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    g.insert(sid.clone(), n) != Some(n)
                                };
                                if changed {
                                    tracing::info!(
                                        target: "nrr::per_sid_orchestrator",
                                        msg_key = "svc-boot-leak-guard-reconciled",
                                        sid = %sid,
                                        added = n,
                                        "leak-guard reconciled (coverage grown / LUID-aware permit refresh)",
                                    );
                                } else {
                                    tracing::debug!(
                                        target: "nrr::per_sid_orchestrator",
                                        sid = %sid,
                                        added = n,
                                        "leak-guard reconciled (deduped; same coverage count as last log)",
                                    );
                                }
                            }
                            Err(e) => {
                                clean = false;
                                tracing::warn!(
                                    target: "nrr::per_sid_orchestrator",
                                    msg_key = "svc-boot-leak-guard-reconcile-failed",
                                    sid = %sid,
                                    error = %e,
                                    "leak-guard reconcile failed",
                                );
                            }
                        }
                    }
                }
                timings.mark("leak-guard");
                // A new link usually means a new resolver. Re-selection probes
                // each dead server up to a timeout, so it runs beside the pass;
                // an upstream it finds clears the re-arm backoff and re-ticks
                // the watchdog at once rather than on the next pass. A pass a
                // cache or an observation asked for has no new network to ask
                // about.
                if network_changed {
                    let dns_ctl = Arc::clone(&dns_ctl);
                    upstream_dns_pool().note_network_change_in_background(move |upstream| {
                        dns_ctl.note_upstream_present(upstream.is_some());
                        dns_ctl.tick_observed().log_arming("upstream-change");
                    });
                }
                // Mode-B resolver watchdog (see above): re-arm the
                // resolver if it is enabled but its serve thread has died.
                dns_ctl.tick_observed().log_arming("route-pass");
                timings.mark("dns-watchdog");
                report_recompute_cost(&timings, &moved);
                match fingerprint {
                    Some(fp) if clean => pass_inputs.settle(fp),
                    _ => pass_inputs.unsettle(),
                }
            }) as nrr_service_runtime::supervised_runtime::RouteRecomputeHook
        });
    let route_recompute_hook =
        route_recompute_hook.map(nrr_service_runtime::recompute_coalescer::coalesce);
    if let Some(hook) = route_recompute_hook.as_ref() {
        let _ = recompute_slot.set(Arc::downgrade(hook));
    }
    // The resolver waits on this one only for an exemption it just registered:
    // that must be installed, not judged unchanged. Every other request it
    // makes takes the plain hook, which skips a pass nothing moved for.
    let route_recompute_now = route_recompute_hook
        .clone()
        .map(|hook| nrr_service_runtime::pass_inputs::forcing(full_pass.clone(), hook));
    // Learnt addresses wait a short window and share one pass, unless a leak
    // guard is blocking: then the pass runs at once.
    let observation_recompute_hook: Option<
        nrr_service_runtime::supervised_runtime::RouteRecomputeHook,
    > =
        route_recompute_hook.clone().map(|hook| {
            let orch = per_sid_orchestrator.clone();
            nrr_service_runtime::recompute_window::gather(
                hook,
                Arc::new(move || {
                    nrr_service_runtime::recompute_window::window_for(orch.as_ref().is_some_and(
                        |orch| orch.any_block_all_armed() || orch.any_fail_closed_armed(),
                    ))
                }),
            )
        });

    // Fast liveness-probe hook: probes each active user's
    // bound secondary tunnel next-hop and feeds the result to the tracker (a
    // no-op when the feature is disabled). Driven by the ~5 s
    // `secondary-liveness-tick`. Closes over the coordinator + registry.
    let secondary_liveness_hook: Option<
        nrr_service_runtime::supervised_runtime::RouteRecomputeHook,
    > = route_coordinator.as_ref().map(|coord| {
        let coord = Arc::clone(coord);
        let registry = Arc::clone(&sid_registry);
        Arc::new(move || {
            // Probe for the effective routing user
            // too, not only tray-connected SIDs (same fallback as the
            // recompute hook above).
            let sids = coord.effective_enforcement_sids(&registry.active_sids());
            coord.probe_active_secondaries(&sids);
        }) as nrr_service_runtime::supervised_runtime::RouteRecomputeHook
    });

    let link_gone_hook: Option<nrr_service_runtime::supervised_runtime::LinkGoneHook> =
        route_coordinator.as_ref().map(|coord| {
            let coord = Arc::clone(coord);
            Arc::new(move |gone: &[u32]| coord.forget_links(gone))
                as nrr_service_runtime::supervised_runtime::LinkGoneHook
        });

    // External-address notice for the additional link, for the users who opted
    // in. The link comes from the SAME resolution the routing path uses, so the
    // notice can only ever describe a link the product itself considers usable.
    // The probe is `nrr-platform-api`'s source-bound STUN batch of one; it runs
    // on the announcer's own detached worker, never on the tick. Without the
    // state database nobody has opted in, so no task is spawned.
    let secondary_external_address: Option<
        nrr_service_runtime::secondary_external_address::ExternalAddressWiring,
    > = route_coordinator
        .as_ref()
        .zip(settings_conn.as_ref())
        .map(|(coord, conn)| {
            let mut announcer =
                nrr_service_runtime::secondary_external_address::ExternalAddressAnnouncer::new(
                    Arc::clone(&event_bus),
                    Arc::new(|source| {
                        nrr_platform_api::probe_external_ipv4_batch(&[source])
                            .first()
                            .and_then(|outcome| outcome.address())
                    }),
                );
            // The interfaces screens show what the check found, unasked.
            if let Some(rows) = adapters_snapshot.as_ref() {
                let rows = Arc::clone(rows);
                announcer = announcer.with_observed_sink(Arc::new(move |commit, address| {
                    rows.remember_observed_external(commit, address)
                }));
            }
            let announcer = Arc::new(announcer);
            let served: nrr_service_runtime::secondary_external_address::ServedSidsFn = {
                let coord = Arc::clone(coord);
                let registry = Arc::clone(&sid_registry);
                Arc::new(move || coord.served_sids(&registry.active_sids()))
            };
            let link_of: nrr_service_runtime::secondary_external_address::SecondaryLinkOfFn = {
                let coord = Arc::clone(coord);
                Arc::new(move |sid: &str| coord.resolve_secondary_link(sid))
            };
            nrr_service_runtime::secondary_external_address::ExternalAddressWiring {
                announcer,
                served,
                opted_in: nrr_service_runtime::secondary_external_address::stored_opt_in(
                    Arc::clone(conn),
                ),
                link_of,
            }
        });

    // The stop plan is read at stop time, never a boot snapshot: the reason
    // (service stop or machine shutdown) and the `routing_stop_policy` setting
    // both decide it. Built only when the full route path is available
    // (coordinator + orchestrator come as a bundle, so both are Some together,
    // and `settings_conn` is Some whenever the bundle is).
    //
    // Routes go first, filters last under a deadline: between the two a rule
    // host is blocked, never leaked. On a machine shutdown nothing is removed.
    let route_teardown_hook: Option<nrr_service_runtime::supervised_runtime::RouteRecomputeHook> =
        match (
            route_coordinator.as_ref(),
            per_sid_orchestrator.as_ref(),
            settings_conn.as_ref(),
        ) {
            (Some(coord), Some(orch), Some(conn)) => {
                let coord = Arc::clone(coord);
                let orch = Arc::clone(orch);
                let conn = Arc::clone(conn);
                Some(
                    Arc::new(move || {
                        use nrr_service_runtime::lifecycle_matrix::{
                            stop_plan, within_deadline, FilterTeardown, LifecycleInputs,
                            RouteTeardown, FILTER_TEARDOWN_DEADLINE,
                        };
                        // A wedged holder of either lock must not hold the stop.
                        const STOP_PLAN_READ_WAIT: std::time::Duration =
                            std::time::Duration::from_secs(2);
                        const ROUTE_PASS_WAIT: std::time::Duration =
                            std::time::Duration::from_secs(10);
                        let reason = nrr_service_runtime::lifecycle::teardown_reason();
                        let leak_guard_armed = super::offline_reset::leak_guard_armed_anywhere();
                        // Our filters do not outlive the reboot; this block
                        // holds signed-in people until the first pass after it.
                        if leak_guard_armed
                            && reason == nrr_service_runtime::lifecycle_matrix::StopReason::MachineShutdown
                        {
                            match nrr_platform_windows::boot_guard::install() {
                                Ok(()) => tracing::info!(
                                    target: "nrr::lifecycle",
                                    msg_key = "svc-boot-guard-installed",
                                    "leak protection is on: signed-in users stay blocked after the restart until the service's first pass",
                                ),
                                Err(e) => tracing::warn!(
                                    target: "nrr::lifecycle",
                                    msg_key = "svc-boot-guard-failed",
                                    error = %e,
                                    "the block for the restart could not be set; after it, sign-in may reach the network before the first pass",
                                ),
                            }
                        }
                        let plan = stop_plan(
                            reason,
                            LifecycleInputs {
                                leak_guard_armed,
                                keep_rule_routes_on_stop: read_routing_stop_persist(
                                    &conn,
                                    STOP_PLAN_READ_WAIT,
                                ),
                            },
                        );
                        if plan.routes == RouteTeardown::Keep
                            && plan.filters == FilterTeardown::Keep
                        {
                            tracing::info!(
                                target: "nrr::lifecycle",
                                msg_key = "svc-boot-teardown-kept-for-shutdown",
                                reason = ?reason,
                                "filters and routes stay in force through this stop: the machine is going down, or a new version takes over",
                            );
                            return;
                        }
                        // Who was connected at the moment the paths go away.
                        // Removing our routes changes the outgoing path for
                        // live sessions, and TCP does not survive that — so
                        // an application losing its connection right at the
                        // stop looks like our doing and cannot be told apart
                        // from a coincidence. This line is the evidence.
                        let connected =
                            nrr_platform_windows::stale_flows::established_connections_by_process(
                                8,
                            );
                        if !connected.is_empty() {
                            let summary = connected
                                .iter()
                                .map(|(name, n)| format!("{name} ({n})"))
                                .collect::<Vec<_>>()
                                .join(", ");
                            tracing::info!(
                                target: "nrr::lifecycle",
                                msg_key = "svc-boot-teardown-connections-live",
                                processes = %summary,
                                "connections live at teardown — removing our routes changes their path, and an established session does not survive that",
                            );
                        }
                        match plan.routes {
                            RouteTeardown::Keep => {}
                            // Keep the /32 rule-routes on the VPN, remove NRR's
                            // overlays.
                            RouteTeardown::KeepRuleRoutes => {
                                match coord.teardown_observed_within(ROUTE_PASS_WAIT, true) {
                                    Ok(report) => {
                                        report.log_summary();
                                        tracing::info!(
                                        target: "nrr::route-coordinator",
                                        msg_key = "svc-boot-teardown-persist-routes",
                                        removed_overlays = report.delta.removed as u64,
                                        "service stopping — retained secondary rule-routes; overlay removal completed",
                                        );
                                    }
                                    Err(e) => tracing::warn!(
                                        target: "nrr::route-coordinator",
                                        msg_key = "svc-boot-teardown-keep-secondary-failed",
                                        error = %e,
                                        "route keep-secondary teardown on shutdown failed",
                                    ),
                                }
                            }
                            RouteTeardown::RemoveAll => {
                                match coord.teardown_observed_within(ROUTE_PASS_WAIT, false) {
                                    Ok(report) => {
                                        report.log_summary();
                                        tracing::info!(
                                        target: "nrr::route-coordinator",
                                        msg_key = "svc-boot-teardown-full-restore",
                                        "service stopping — owned route teardown completed",
                                        );
                                    }
                                    Err(e) => tracing::warn!(
                                        target: "nrr::route-coordinator",
                                        msg_key = "svc-boot-teardown-full-failed",
                                        error = %e,
                                        "route teardown on shutdown failed",
                                    ),
                                }
                            }
                        }
                        if plan.filters != FilterTeardown::RemoveAll {
                            return;
                        }
                        // A lingering block with no service to lift it would be
                        // a lockout; a wedged engine that never answers would
                        // be a stop that never ends, so the wait is bounded.
                        let sweep = Arc::clone(&orch);
                        match within_deadline(
                            "wfp-filter-teardown",
                            FILTER_TEARDOWN_DEADLINE,
                            move || sweep.cleanup_wfp(),
                        ) {
                            Some(Ok(n)) => tracing::info!(
                                target: "nrr::route-coordinator",
                                msg_key = "svc-boot-wfp-filters-stripped",
                                stripped_filters = n as u64,
                                "service stopping — all NRR WFP filters stripped",
                            ),
                            Some(Err(e)) => tracing::warn!(
                                target: "nrr::route-coordinator",
                                msg_key = "svc-boot-wfp-strip-failed",
                                error = %e,
                                "WFP filter strip on shutdown failed",
                            ),
                            None => tracing::warn!(
                                target: "nrr::route-coordinator",
                                msg_key = "svc-boot-wfp-strip-deadline",
                                deadline_secs = FILTER_TEARDOWN_DEADLINE.as_secs(),
                                "WFP filter strip did not finish before the deadline — the stop goes on; the next start adopts or strips what is left",
                            ),
                        }
                    })
                        as nrr_service_runtime::supervised_runtime::RouteRecomputeHook,
                )
            }
            _ => None,
        };

    // The relay answers by name and a query names no user: the longest-served
    // one's rules decide.
    {
        let registry = Arc::clone(&sid_registry);
        let coord = route_coordinator.clone();
        let _ = fake_ip_principal_slot.set(Arc::new(move || match coord.as_ref() {
            Some(c) => c.effective_routing_sid(&registry.active_sids()),
            None => registry.active_sids().first().cloned(),
        }));
    }

    // The longest-served user. Per-user tasks (seeding, auto-rules) read
    // `present_principals` below; this one feeds what the machine does for ONE
    // user at a time: the DNS answers (a query carries no trace of who asked),
    // the fake-IP relay and the upstream resolver's preferred link. Defensive
    // registry-only fallback if the coordinator is absent.
    let active_routing_sid: Option<nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn> =
        rule_hostname_seeder.as_ref().map(|_| {
            let registry = Arc::clone(&sid_registry);
            let coord = route_coordinator.clone();
            Arc::new(move || match coord.as_ref() {
                Some(c) => c.effective_routing_sid(&registry.active_sids()),
                None => registry.active_sids().first().cloned(),
            }) as nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn
        });

    // "Is anyone signed in?" A connected tray proves a session; on a cold boot
    // none is running yet, so the sessions are what answer first — two remote
    // users with nobody at the console are as signed in as one.
    let signed_in: Arc<dyn Fn() -> bool + Send + Sync> = {
        let reg = Arc::clone(&sid_registry);
        Arc::new(move || {
            !reg.active_sids().is_empty()
                || !nrr_platform_windows::win32_ffi::console_session::interactive_user_sids()
                    .is_empty()
        })
    };
    // Machine-wide network work waits for that user: the resolver arm's
    // reason, one level wider (TUN bring-up, OS cache flush).
    let sign_in_gate = Arc::new(nrr_service_runtime::logon_rearm::SignInGate::new(
        Arc::clone(&signed_in),
    ));

    // Start the DNS-Client ETW observer that feeds the
    // observation consumer. Only when the route path is available. Failure
    // to start (no privilege, ETW unavailable) degrades gracefully: the
    // service runs, suffix/zone routing simply has no observation feed.
    let dns_observation_source: Option<
        Arc<dyn nrr_platform_windows::dns_observe::DnsObservationSource>,
    > =
        dns_observation_consumer.as_ref().and_then(|consumer| {
            match nrr_platform_windows::dns_observe::etw::EtwDnsObserver::start() {
                Ok(obs) => {
                    // BEFORE flushing, read the OS resolver cache and
                    // seed the rule-matching hosts into our FQDN cache. This
                    // recovers exactly the pre-boot resolutions the flush is
                    // about to discard (and that the observer would otherwise
                    // never see), so their zone/suffix permits compile on the
                    // first recompile instead of waiting for a fresh wire query.
                    // Order matters: seed reads the cache, THEN the flush clears
                    // it so future lookups are observable. Both wait for a
                    // signed-in user: the seed reads the ACTIVE user's rules
                    // (none before), and the flush is machine-wide churn that
                    // must not land in the logon phase. Best-effort.
                    let consumer = Arc::clone(consumer);
                    sign_in_gate.defer(
                        "dns-cache-seed-and-flush",
                        Arc::new(move || {
                            let seeded =
                                consumer.seed_from_os_cache(std::time::SystemTime::now());
                            if seeded.matched > 0 {
                                tracing::info!(
                                    target: "nrr::dns-observe",
                                    msg_key = "svc-boot-dns-cache-seed",
                                    matched = seeded.matched,
                                    "seed from OS resolver cache before flush",
                                );
                            }
                            // The observer only sees WIRE queries; anything the
                            // OS resolver cached before this service start would
                            // stay invisible until its TTL expires (its
                            // zone→primary permit never built). Flush once, so
                            // every next lookup re-queries observably.
                            use nrr_platform_windows::DnsCacheControlPort as _;
                            match nrr_platform_windows::WindowsDnsCacheControl::new()
                                .flush_resolver_cache()
                            {
                                Ok(()) => tracing::info!(
                                    target: "nrr::dns-observe",
                                    msg_key = "svc-boot-dns-cache-flushed",
                                    "flushed OS DNS resolver cache — names cached before the service started will re-query and become observable",
                                ),
                                Err(e) => tracing::warn!(
                                    target: "nrr::dns-observe",
                                    msg_key = "svc-boot-dns-cache-flush-failed",
                                    error = %e,
                                    "OS DNS resolver cache flush failed — names cached before the service started stay invisible until their TTL expires",
                                ),
                            }
                        }),
                    );
                    Some(Arc::new(obs)
                        as Arc<dyn nrr_platform_windows::dns_observe::DnsObservationSource>)
                }
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::dns-observe",
                        msg_key = "svc-boot-dns-etw-unavailable",
                        error = %e,
                        "DNS-Client ETW observer unavailable; suffix/zone routing will not \
                         observe new sub-hostnames",
                    );
                    health_agg.record_as(
                        "dns-observer",
                        nrr_service_runtime::health::HealthComponent::BackgroundTasks,
                        nrr_service_runtime::state::ServiceHealthSeverity::Degraded,
                        "DNS observation unavailable: domain rules will not follow new sub-hostnames",
                    );
                    None
                }
            }
        });

    // Connection-egress observer: captures outbound connections (process +
    // remote + egress interface); never installs routes or filters. The NDJSON
    // switch and the ring come from the IPC surface, whose settings writer
    // flips the switch live. Paired source+consumer (both Some or both None).
    // Wire FCrDNS reverse-learning only when the
    // DNS-observation consumer exists (it owns the rule-gated cache sink). The
    // conn-trace consumer's drop hook feeds this channel; the worker (below) drains
    // it and does the PTR + forward-confirm off the hot path.
    let (fcrdns_tx, fcrdns_rx) = std::sync::mpsc::sync_channel::<
        nrr_service_runtime::conn_observation_consumer::ReverseLearnJob,
    >(256);
    let fcrdns_hook = dns_observation_consumer.as_ref().map(|_| fcrdns_tx.clone());
    // Proactive VPN-client learning: best-effort write-through
    // of a newly-learned client path so the app-scoped exemption survives a
    // service restart. Absent state DB → the registry stays session-scoped.
    let vpn_client_app_persist: Option<VpnClientAppPersistFn> =
        settings_conn.as_ref().map(|conn| {
            let conn = Arc::clone(conn);
            Arc::new(move |path: &str| {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                if let Err(e) = nrr_storage::vpn_client_apps::VpnClientAppsRepository::new(&guard)
                    .upsert(path, now)
                {
                    tracing::warn!(
                        target: "nrr::vpn-learn",
                        msg_key = "svc-boot-vpn-client-app-persist-failed",
                        error = %e,
                        "failed to persist learned VPN client app — continuing",
                    );
                }
            }) as VpnClientAppPersistFn
        });
    let served_principals: nrr_service_runtime::fake_ip::ServedPrincipalsFn = {
        let registry = Arc::clone(&sid_registry);
        let coord = route_coordinator.clone();
        Arc::new(move || match coord.as_ref() {
            Some(c) => c.served_sids(&registry.active_sids()),
            None => registry.active_sids(),
        })
    };
    // Asked only for a connection whose owner could not be read.
    let several_served: nrr_service_runtime::conn_observation_consumer::SeveralServedFn = {
        let registry = Arc::clone(&sid_registry);
        let coord = route_coordinator.clone();
        Arc::new(move || {
            let active = registry.active_sids();
            match coord.as_ref() {
                Some(c) => c.served_sids(&active).len() > 1,
                None => active.len() > 1,
            }
        })
    };
    if let Some(ring) = conn_trace_ring.as_ref() {
        ring.attach_dns_compatibility(block_notice_center.dns_compatibility());
    }
    let (conn_observation_source, conn_observation_consumer, conn_observer_shutdown) =
        build_conn_trace_pair(
        &api,
        route_coordinator.as_ref(),
        active_routing_sid.as_ref(),
        conn_trace_ndjson,
        conn_trace_ring.clone(),
        ObservationSinks {
            reverse_dns_learner_tx: fcrdns_hook,
            app_destination_forget: settings_conn.as_ref().map(|conn| {
            let conn = Arc::clone(conn);
            Arc::new(move |owner: Option<&str>, app: &str, ip: std::net::IpAddr| {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                if let Err(e) =
                    nrr_storage::app_destinations::AppDestinationsRepository::new(&guard)
                        .forget(owner, app, ip)
                {
                    tracing::warn!(
                        target: "nrr::app-routing",
                        msg_key = "svc-boot-app-destination-forget-failed",
                        error = %e,
                        "failed to delete a withdrawn application destination — it will age out of the freshness window instead",
                    );
                }
            })
                    as nrr_service_runtime::conn_observation_consumer::AppDestinationForgetFn
            }),
            // Read fresh on every batch, so a rule the user just added or
            // removed changes what may own a pin without a restart. Every
            // served user's routed programs: any of them may own one.
            routed_apps: match (settings_conn.as_ref(), route_coordinator.as_ref()) {
                (Some(conn), Some(coord)) => {
                    let rules: Arc<dyn nrr_service_runtime::per_sid_orchestrator::RulesProvider> =
                        Arc::new(ProductionRulesProvider::new(Arc::clone(conn)));
                    let coord = Arc::clone(coord);
                    let registry = Arc::clone(&sid_registry);
                    Some(Arc::new(move || {
                        use nrr_service_runtime::app_destination_memory::routed_app_patterns;
                        let mut apps = std::collections::BTreeSet::new();
                        for sid in coord.served_sids(&registry.active_sids()) {
                            if let Some(snapshot) = rules.active_rules_for(&sid) {
                                apps.extend(routed_app_patterns(&snapshot.rule_book.secondary));
                            }
                        }
                        apps.into_iter().collect()
                    })
                        as nrr_service_runtime::conn_observation_consumer::RoutedAppsFn)
                }
                _ => None,
            },
            flow_reset_census: cache_store.as_ref().map(|store| {
                Arc::new(SqliteFqdnCacheLookup::new(
                    Arc::clone(store),
                    FreshnessThresholds::default_production(),
                )) as Arc<dyn FqdnCacheLookup>
            }),
            several_served: Arc::clone(&several_served),
        },
        VpnLearningDeps {
            killswitch_drop_registry: &killswitch_drop_registry,
            learned_vpn_client_apps: &learned_vpn_client_apps,
            vpn_client_app_persist,
            auto_rules_engine: auto_rules_engine.as_ref(),
            discovery_observation: match (auto_rules_engine.as_ref(), settings_conn.as_ref(), route_coordinator.as_ref()) {
                (Some(engine), Some(conn), Some(coord)) => Some(Arc::new(nrr_service_runtime::discovery_observation::DiscoveryObservationPipeline::new(
                    nrr_service_runtime::discovery_observation::DiscoveryObservationWiring {
                        engine: Arc::clone(engine),
                        rules: Arc::new(ProductionRulesProvider::new(Arc::clone(conn))),
                        names: nrr_service_runtime::observed_host_names::global_observed_host_names(),
                        egress: Arc::clone(coord) as Arc<dyn nrr_service_runtime::production_auto_rule_probe::EgressSources>,
                        probe: Arc::new(nrr_service_runtime::path_probe::SystemPathProbe),
                        cadence: nrr_service_runtime::service_tasks::stored_auto_probe_cadence(Arc::clone(conn)),
                        limits: nrr_service_runtime::discovery_observation::stored_probe_limits(Arc::clone(conn)),
                        primary_default: nrr_service_runtime::discovery_observation::stored_primary_default(Arc::clone(conn)),
                        passive_reset_available: false,
                        os_cache_available: true,
                    }
                ).with_https(nrr_service_runtime::site_check::https_head::RustlsHttpsHead::new(
                    Arc::new(nrr_service_runtime::path_probe::SystemPathProbe),
                ).map(|head| Arc::new(head) as Arc<dyn nrr_service_runtime::site_check::HttpsHead>)))),
                _ => None,
            },
            block_notice_center: &block_notice_center,
            block_all_posture: &block_all_posture,
        },
    );
    drop(fcrdns_tx); // the hook holds the only retained sender (if wired)
    if conn_observation_source.is_none() {
        health_agg.record_as(
            "conn-observer",
            nrr_service_runtime::health::HealthComponent::BackgroundTasks,
            nrr_service_runtime::state::ServiceHealthSeverity::Degraded,
            "connection observation unavailable: the trace and application-rule learning are off",
        );
    }
    if let Some(dns_consumer) = dns_observation_consumer.as_ref() {
        let companion = match (auto_rules_engine.as_ref(), active_routing_sid.as_ref()) {
            (Some(engine), Some(active_sid)) => Some(CompanionFromReverseDeps {
                engine,
                active_sid,
                several_served: Arc::clone(&several_served),
            }),
            _ => None,
        };
        // Reverse lookups name no rule host: the setting alone decides them.
        let fcrdns_egress = match (route_coordinator.as_ref(), active_routing_sid.as_ref()) {
            (Some(coord), Some(sid)) => Some(build_dns_egress_policy(
                coord,
                Arc::clone(sid),
                settings_conn.as_ref().map(|conn| {
                    nrr_service_runtime::dns_stack::egress_rule_hosts_with_activation(
                        Arc::clone(conn),
                        Arc::clone(sid),
                        Some(Arc::clone(&served_principals)),
                        pause_coordinator.as_ref().map(|c| c.paused_view()),
                        activation_coordinator.as_deref(),
                    )
                }),
            )),
            _ => None,
        };
        spawn_fcrdns_learner_worker(
            fcrdns_rx,
            Arc::clone(dns_consumer),
            companion,
            fcrdns_egress,
            Arc::clone(&task_liveness),
        );
    }

    // Clear any orphaned NRPT redirect a prior crashed Resolver session may
    // have left (a dead :53 would break ALL DNS) and a suffix list a killed
    // instance wrote (it outlives a reboot), regardless of the current mode;
    // then arm the local resolver iff the persisted mode is Resolver.
    let dns_sweep = nrr_platform_windows::dns_redirect::sweep_orphan_dns_state(
        &nrr_platform_windows::dns_redirect::TransactedNrptStore,
        &nrr_platform_windows::dns_redirect::WindowsSearchList,
    );
    match dns_sweep.nrpt_rules {
        Ok(removed) => tracing::info!(
            target: "nrr::dns-resolver",
            msg_key = "svc-boot-nrpt-sweep-finished",
            removed,
            "startup: orphaned NRPT redirect sweep finished",
        ),
        Err(e) => tracing::warn!(
            target: "nrr::dns-resolver",
            msg_key = "svc-boot-nrpt-cleanup-failed",
            error = %e,
            "Mode B: orphan NRPT cleanup at boot failed",
        ),
    }
    if let Err(e) = dns_sweep.search_list {
        tracing::warn!(
            target: "nrr::dns-resolver",
            msg_key = "svc-boot-search-list-release-failed",
            error = %e,
            "startup: could not take back a DNS suffix search list left by a previous run",
        );
    }
    nrr_platform_windows::dns_redirect::recover_local_doh_at_boot();
    // Install the platform resolver factory now that the cache / routing-SID /
    // recompute-hook inputs exist, and read the persisted boot mode. The factory
    // re-captures the current upstream DNS on each start (correct after a network
    // change). Missing inputs → no factory installed → the controller stays
    // reactive (fail-safe). Must read the boot mode BEFORE `settings_conn` is
    // moved into the deps below.
    // Any guard posture, not only a block of everything: the per-address guard
    // blocks rule destinations while the additional link is unresolved.
    let fail_closed_armed: Option<Arc<dyn Fn() -> bool + Send + Sync>> =
        per_sid_orchestrator.as_ref().map(|orch| {
            let orch = Arc::clone(orch);
            Arc::new(move || orch.any_fail_closed_armed()) as Arc<dyn Fn() -> bool + Send + Sync>
        });
    // One user's guard withholds only the hosts that user's rules name.
    let fail_closed_armed_for: Option<nrr_service_runtime::dns_stack::PrincipalFlag> =
        per_sid_orchestrator.as_ref().map(|orch| {
            let orch = Arc::clone(orch);
            Arc::new(move |sid: &str| orch.fail_closed_armed_for(sid))
                as nrr_service_runtime::dns_stack::PrincipalFlag
        });
    // A hostname's fake address is its stable identity across restarts: seed
    // the allocator from the persisted bindings and mirror every later change
    // back. Without this the in-memory allocator re-deals the same indices to
    // different hostnames each run, and anything that remembered the old pair
    // (a browser's DNS cache, a diagnostics page) watches addresses swap
    // owners. Best-effort: with no cache DB the allocator just starts empty.
    if let Some(cache) = cache_store.as_ref() {
        let stamp = fake_ip_pool.stamp();
        let persisted = {
            let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            match guard.load_fake_ip_bindings(&stamp) {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::fake-ip",
                        msg_key = "svc-boot-fakeip-bindings-load-failed",
                        error = %e,
                        "loading persisted fake-IP bindings failed — starting with an empty pool",
                    );
                    Vec::new()
                }
            }
        };
        let restored = persisted.len();
        let sink: nrr_platform_api::fake_ip::BindingChangeSink = {
            let cache = Arc::clone(cache);
            Arc::new(move |change| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                let result = match change {
                    nrr_platform_api::fake_ip::BindingChange::Bound { domain, index } => {
                        guard.record_fake_ip_binding(domain, *index, now_ms)
                    }
                    nrr_platform_api::fake_ip::BindingChange::Released { index } => {
                        guard.remove_fake_ip_binding(*index)
                    }
                };
                if let Err(e) = result {
                    tracing::debug!(
                        target: "nrr::fake-ip",
                        error = %e,
                        "persisting a fake-IP binding change failed (stability only, never routing)",
                    );
                }
            })
        };
        fake_ip_assembly.attach_binding_persistence(persisted, sink);
        if restored > 0 {
            tracing::info!(
                target: "nrr::fake-ip",
                msg_key = "svc-boot-fakeip-bindings-restored",
                restored,
                "restored persisted fake-IP bindings — hostnames keep their virtual addresses",
            );
        }
    }
    // The fail-open gate: the DNS side hands out a virtual address ONLY while the
    // relay stack is actually running. Driver missing / stack down → real path.
    let fake_ip_running: Arc<dyn Fn() -> bool + Send + Sync> = {
        let controller = Arc::clone(&fake_ip_controller);
        Arc::new(move || controller.is_running())
    };
    // Second gate, for SCOPE hosts only (the ones the relay carries over the
    // additional route). A running stack whose secondary is unresolved refuses
    // every such dial — "dialing would leak via the primary link" — so the
    // virtual address it handed out is a guaranteed reset. A cold boot hits
    // exactly that: the service arms while the VPN client is still starting,
    // and every rule host gets a fake address nothing can carry. The real
    // addresses were resolved and cached a moment earlier, so falling back to
    // them leaves enforcement to WFP, which blocks or pins them by policy
    // instead of resetting the client.
    //
    // Deliberately NOT folded into `fake_ip_running`: direct and collateral
    // fake-IP relay over the PRIMARY link and must keep working while the
    // additional route is down.
    let fake_ip_secondary_ready: Option<Arc<dyn Fn() -> bool + Send + Sync>> =
        match (route_coordinator.as_ref(), active_routing_sid.as_ref()) {
            (Some(coord), Some(sid)) => {
                let source = Arc::new(CoordinatorRelaySourceAddrs {
                    coordinator: Arc::clone(coord),
                    active_sid: Arc::clone(sid),
                    cache: Mutex::new(None),
                    owner_cache: Mutex::default(),
                });
                Some(Arc::new(move || source.current().1.is_some()))
            }
            _ => None,
        };
    // Pre-seed the fake-IP exclusion set with the previously learned VPN
    // servers, so the first VPN connect of THIS session goes direct instead of
    // paying one failed relay round to re-learn them.
    if let Some(conn) = settings_conn.as_ref() {
        let hosts = {
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            nrr_storage::fake_ip_heal_exclusions::FakeIpHealExclusionsRepository::new(&guard)
                .load()
                .unwrap_or_default()
        };
        if !hosts.is_empty() {
            let exclusions = fake_ip_assembly.runtime_exclusions();
            let mut seeded = 0usize;
            for host in &hosts {
                if exclusions.insert(host) {
                    seeded += 1;
                }
            }
            tracing::info!(
                target: "nrr::fake-ip",
                msg_key = "svc-boot-vpn-exclusions-seeded",
                seeded,
                total = hosts.len(),
                "pre-seeded VPN self-heal exclusions from persistence — known VPN servers resolve to their real addresses from the first query",
            );
        }
    }
    block_notice_center
        .dns_compatibility()
        .attach_shared_system_dns_users(Arc::clone(&served_principals));
    let fake_ip_armed = if let Some(stack_factory) = build_fake_ip_stack_factory(
        Arc::clone(&fake_ip_assembly),
        &api,
        cache_store.as_ref(),
        settings_conn.as_ref(),
        active_routing_sid.as_ref(),
        route_coordinator.as_ref(),
        auto_rules_engine.as_ref(),
        Arc::clone(&served_principals),
        Arc::clone(&task_liveness),
        pause_coordinator.as_ref().map(|c| c.paused_view()),
        block_notice_center.dns_compatibility(),
    ) {
        fake_ip_controller.set_factory(stack_factory);
        true
    } else {
        false
    };
    // Relay datapath watchdog: guards against the stack thread staying
    // alive while the TUN below it silently stops delivering packets —
    // under block-all the relay is the machine's only escape hatch. The
    // controller compares the shared answers/ingress pulse every tick and
    // rebuilds the stack when answers keep flowing with zero ingress; after a
    // rebuild this worker re-runs the same replan + OS-cache flush a boot
    // bring-up does, so the pool permit and client caches match the fresh
    // adapter.
    fake_ip_controller.set_health(fake_ip_assembly.health());
    // A host no served user's rules name any more gives its virtual address
    // back once idle, on the watchdog tick below rather than the packet loop.
    if let (Some(conn), Some(active)) = (settings_conn.as_ref(), active_routing_sid.as_ref()) {
        fake_ip_controller.set_binding_releaser(fake_ip_assembly.binding_releaser(
            nrr_service_runtime::fake_ip::binding_release::rule_host_keeper(
                Arc::new(ProductionRulesProvider::new(Arc::clone(conn))),
                Arc::clone(active),
                Arc::clone(&served_principals),
            ),
        ));
    }
    // Only when there is a stack to watch. `set_factory` is the single arming
    // path, so without it every tick is a no-op — and a recovery-BLOCKED boot
    // (settings/cache/WFP unopenable) would otherwise leave a thread outside
    // the supervisor holding a `replan()` closure for enforcement that was
    // never established.
    if fake_ip_armed {
        let controller = Arc::clone(&fake_ip_controller);
        let replan = Arc::clone(&fake_ip_replan);
        let liveness = Arc::clone(&task_liveness);
        let spawned = std::thread::Builder::new()
            .name("nrr-fakeip-watchdog".into())
            .spawn(move || {
                use nrr_platform_api::DnsCacheControlPort;
                use nrr_service_runtime::service_tasks::ServiceTaskKind;
                use nrr_service_runtime::task_liveness::{ThreadExit, Watch};
                // A tick is a mutex lock and a replan; a minute without one
                // means the loop is stuck behind a wedged stop.
                let lease = liveness.lease(
                    ServiceTaskKind::FakeIpWatchdog,
                    None,
                    Watch::Beats(std::time::Duration::from_secs(60)),
                );
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    lease.beat();
                    // `replan()` reinstalls filters, so a tick during teardown
                    // would undo the strip.
                    if controller.is_shut_down() || nrr_service_runtime::teardown_in_progress() {
                        lease.finish(ThreadExit::Stopped);
                        break;
                    }
                    let _tick = lease.work();
                    if controller.watchdog_tick() {
                        replan();
                        if let Err(e) = nrr_platform_windows::WindowsDnsCacheControl::new()
                            .flush_resolver_cache()
                        {
                            tracing::warn!(
                                target: "nrr::fake-ip",
                                msg_key = "svc-boot-fakeip-watchdog-flush-failed",
                                error = %e,
                                "OS DNS resolver cache flush after watchdog rebuild failed — stale answers persist until TTL",
                            );
                        }
                    }
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(
                target: "nrr::fake-ip",
                msg_key = "svc-boot-fakeip-watchdog-spawn-failed",
                error = %e,
                "could not spawn fake-IP datapath watchdog worker",
            );
        }
    }
    let dns_egress_policy = match (route_coordinator.as_ref(), active_routing_sid.as_ref()) {
        (Some(coord), Some(sid)) => Some(build_dns_egress_policy(
            coord,
            Arc::clone(sid),
            settings_conn.as_ref().map(|conn| {
                nrr_service_runtime::dns_stack::egress_rule_hosts_with_activation(
                    Arc::clone(conn),
                    Arc::clone(sid),
                    Some(Arc::clone(&served_principals)),
                    pause_coordinator.as_ref().map(|c| c.paused_view()),
                    activation_coordinator.as_deref(),
                )
            }),
        )),
        _ => None,
    };
    // Forwarded queries should leave over the link the policy routes traffic
    // over, not over whichever link happens to own the default route: only the
    // bound primary's resolver knows that network's internal names.
    if let (Some(coord), Some(sid)) = (route_coordinator.as_ref(), active_routing_sid.as_ref()) {
        let coord = Arc::clone(coord);
        let sid = Arc::clone(sid);
        let by_sid = Arc::clone(&sid);
        let by_coord = Arc::clone(&coord);
        upstream_dns_pool().set_preferred_interface(Arc::new(move || {
            coord.resolve_primary_interface_index(&sid()?)
        }));
        // A corporate tunnel's resolver answers for its own names only. The
        // routing pass publishes the tunnels; reselect runs on the query path,
        // so the machine is read here only before that first publication.
        let foreign = nrr_service_runtime::foreign_tunnels::global_foreign_tunnels();
        let published = Arc::clone(&foreign);
        upstream_dns_pool().set_published_excluded(Arc::new(move || published.interfaces()));
        upstream_dns_pool().set_excluded_interfaces(Arc::new(move || {
            foreign.interfaces().unwrap_or_else(|| {
                by_sid()
                    .map(|sid| by_coord.foreign_tunnel_interface_indexes(&sid))
                    .unwrap_or_default()
            })
        }));
    }
    // The Mode-B direct-answer steering is not gated on the
    // secondary being usable: that is precisely when the fail-closed posture
    // BLOCKS the shared addresses, so standing steering down handed direct
    // hosts a set of addresses that could only be dropped. See
    // `ActiveSecondaryOwnedIps`.
    // The resolver also waits for one of those signed in to bind a connection:
    // before that the service leaves name resolution as it found it.
    let resolver_may_arm: Arc<dyn Fn() -> bool + Send + Sync> = match settings_conn.as_ref() {
        Some(conn) => {
            let reg = Arc::clone(&sid_registry);
            nrr_service_runtime::routing_setup::resolver_may_arm(
                Arc::clone(&signed_in),
                Arc::new(move || {
                    let mut present = reg.active_sids();
                    for sid in
                        nrr_platform_windows::win32_ffi::console_session::interactive_user_sids()
                    {
                        if !present.contains(&sid) {
                            present.push(sid);
                        }
                    }
                    present
                }),
                Arc::clone(conn),
            )
        }
        None => Arc::clone(&signed_in),
    };
    if let Some(factory) = build_dns_resolver_factory(
        settings_conn.as_ref(),
        cache_store.as_ref(),
        active_routing_sid.as_ref(),
        route_recompute_hook.as_ref(),
        route_recompute_now.as_ref(),
        fail_closed_armed,
        fail_closed_armed_for,
        Some(Arc::clone(&served_principals)),
        Some(Arc::clone(&fake_ip_assembly)),
        Some(Arc::clone(&fake_ip_running)),
        fake_ip_secondary_ready,
        dns_egress_policy,
        auto_rules_engine.clone(),
        Some(Arc::clone(&resolver_may_arm)),
        route_coordinator.clone(),
        conn_trace_ring
            .as_ref()
            .map(|ring| Arc::clone(ring.outage_blocks())),
        Arc::clone(&task_liveness),
        pause_coordinator.as_ref().map(|c| c.paused_view()),
        Some(Arc::downgrade(&block_notice_center.dns_compatibility())),
    ) {
        dns_resolver_controller.set_factory_with_upstream_retry(factory);
        dns_resolver_controller.set_sign_in_probe(resolver_may_arm);
        // A binding is not a sign-in event: the watchdog tick asks again
        // while the arm waits, and only then.
        dns_resolver_controller.poll_for_sign_in();
    }
    // DNS-over-secondary — seed the shared live flag from storage at boot, so
    // the setting holds from the first query instead of only after the user
    // touches it (the class of bug the verbose-logging toggle had).
    if let Some(conn) = settings_conn.as_ref() {
        let enabled = read_dns_via_secondary(conn);
        nrr_service_runtime::dns_egress::global_dns_via_secondary()
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            target: "nrr::dns-resolver",
            msg_key = "svc-boot-dns-via-secondary-loaded",
            enabled,
            "DNS-over-secondary setting loaded at boot",
        );
        let fast = read_dns_fast_answers(conn);
        nrr_service_runtime::dns_resolver::global_dns_fast_answers()
            .store(fast, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            target: "nrr::dns-resolver",
            msg_key = "svc-boot-dns-fast-answers-loaded",
            enabled = fast,
            "fast-DNS-answers setting loaded at boot",
        );
        // Fake-IP UDP relay — same boot-seed contract as the two flags above,
        // so the pool permit's UDP handling is correct from the very first
        // per-SID compute instead of only after the user re-saves the toggle.
        let udp_relay = read_fake_ip_udp_relay(conn);
        nrr_service_runtime::fake_ip::global_udp_relay_enabled()
            .store(udp_relay, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            target: "nrr::fake-ip",
            msg_key = "svc-boot-fakeip-udp-relay-loaded",
            enabled = udp_relay,
            "fake-IP UDP relay setting loaded at boot",
        );
        // Fake-IP instant reset — same boot-seed contract as the flags above,
        // so the relay dial path is correct from the very first dial instead
        // of only after the user re-saves the toggle.
        let instant_rst = read_fake_ip_instant_rst(conn);
        nrr_service_runtime::fake_ip::global_instant_rst_enabled()
            .store(instant_rst, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            target: "nrr::fake-ip",
            msg_key = "svc-boot-fakeip-instant-rst-loaded",
            enabled = instant_rst,
            "fake-IP instant reset setting loaded at boot",
        );
    }
    let dns_resolver_boot_mode = settings_conn
        .as_ref()
        .map(read_enforcement_mode)
        .unwrap_or_default();
    // Boot-reconcile the fake-IP stack to the persisted state. Desired =
    // toggle ON *and* mode Resolver (fake answers ride the Mode-B resolver).
    // Bring-up waits for a signed-in user (creating an adapter is network
    // churn the logon phase must not carry) and then runs on its own thread so
    // a slow driver never delays the caller; the fail-open gate keeps traffic
    // on real addresses if it fails.
    if let Some(conn) = settings_conn.as_ref() {
        let toggle = read_fake_ip_enabled(conn);
        let desired = toggle
            && dns_resolver_boot_mode == nrr_domain::enforcement_mode::EnforcementMode::Resolver;
        // The master toggle decides whether every other fake-IP setting means
        // anything, so its boot value has to be visible on its own.
        tracing::info!(
            target: "nrr::fake-ip",
            msg_key = "svc-boot-fakeip-setting-loaded",
            enabled = toggle,
            mode = ?dns_resolver_boot_mode,
            bringing_up = desired,
            "fake-IP setting loaded at boot",
        );
        if desired {
            let controller = Arc::clone(&fake_ip_controller);
            let replan = Arc::clone(&fake_ip_replan);
            sign_in_gate.defer(
                "fake-ip-bring-up",
                Arc::new(move || {
                    let controller = Arc::clone(&controller);
                    let replan = Arc::clone(&replan);
                    std::thread::spawn(move || {
                use nrr_platform_api::DnsCacheControlPort;
                controller.apply(true);
                // The stack usually comes up after the first per-SID applies
                // have run; recompile so the session starts with the pool
                // permit in place instead of waiting for the next recompute.
                replan();
                // The observer-start flush runs before the driver finishes
                // loading, so real answers cached in that window would keep
                // clients off the pool until TTL. Flush again now that fake
                // answers are being served.
                if let Err(e) =
                    nrr_platform_windows::WindowsDnsCacheControl::new().flush_resolver_cache()
                {
                    tracing::warn!(
                        target: "nrr::fake-ip",
                        msg_key = "svc-boot-fakeip-bringup-flush-failed",
                        error = %e,
                        "OS DNS resolver cache flush after fake-IP boot bring-up failed — stale real answers persist until TTL",
                    );
                }
                    });
                }),
            );
        }
    }
    // The production OS network-change observer. Always
    // Windows here (windows-service crate); `run_supervised_runtime` subscribes
    // it and degrades to the 1s/30s polling fallback if OS registration fails.
    let network_change_observer: Arc<
        dyn nrr_platform_windows::network_change::NetworkChangeObserver,
    > = Arc::new(nrr_platform_windows::network_change::WindowsNetworkChangeObserver);

    // Assemble the traffic-counter sampling-tick deps: the sampler
    // plus resolvers for the active user's route roles and the current settings.
    // The counters are per adapter, machine-wide; one user's bindings only
    // name which adapter plays which role.
    let traffic_tick = match (traffic_sampler.as_ref(), settings_conn.as_ref()) {
        (Some(sampler), Some(state_conn)) => {
            let roles: nrr_service_runtime::TrafficRoleResolver = {
                let conn = Arc::clone(state_conn);
                let registry = Arc::clone(&sid_registry);
                let coord = route_coordinator.clone();
                Arc::new(move || {
                    // Served users, not tray connections: counting must not
                    // stop when no tray is open.
                    let tray_sids = registry.active_sids();
                    let sids = match coord.as_ref() {
                        Some(coord) => coord.served_sids(&tray_sids),
                        None => tray_sids,
                    };
                    let Some(sid) = sids.first() else {
                        return (None, None);
                    };
                    let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                    match nrr_storage::RouteBindingsRepository::new(&guard).load_for_sid(sid) {
                        Ok(policy) => (
                            policy.primary.map(|b| b.display_name),
                            policy.secondary.map(|b| b.display_name),
                        ),
                        Err(_) => (None, None),
                    }
                })
            };
            let settings: nrr_service_runtime::TrafficSettingsResolver = {
                let access =
                    nrr_service_runtime::production_traffic::ProductionTrafficSettings::new(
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
                sampler: Arc::clone(sampler),
                roles,
                settings,
                timezone: Arc::new(nrr_platform_windows::local_time::WindowsTimeZone),
            })
        }
        _ => None,
    };

    let dns_resolver_mode =
        nrr_service_runtime::dns_stack::persisted_enforcement_mode(settings_conn.clone());
    Ok(SupervisedRuntimeDeps {
        health: Arc::clone(&health_agg),
        liveness: Some(task_liveness),
        ipc_server,
        adapter_monitor,
        operation_results,
        mutation_tokens: Some(mutation_tokens),
        stability: stability_config,
        // Audit files share `logs_dir`; clone before `logs_dir` moves.
        audit_dir: logs_dir.clone(),
        audit_retention,
        logs_dir,
        log_retention,
        cleanup_scope,
        state_db_conn: settings_conn,
        // Windows enforces through `PerSidApplyOrchestrator`, which owns its own
        // trigger (activation, drift, adapter change) rather than a poll. Wiring
        // the neutral cycle beside it would give one machine two authorities on
        // what is applied, and the losing one would still be writing filters.
        principal_enforcement: None,
        startup_filter_pass: Some(Box::new(move || {
            if !super::offline_reset::leak_guard_armed_anywhere() {
                return Ok(());
            }
            per_sid_orchestrator
                .as_ref()
                .ok_or("startup protection requires the filter orchestrator")?
                .settle_at_start()
                .map_err(|error| error.to_string())
        })),
        traffic_tick,
        activation_coordinator,
        revision_watch,
        dns_refresh_orchestrator,
        route_recompute_hook,
        link_gone_hook,
        observation_recompute_hook,
        route_teardown_hook,
        rule_hostname_seeder,
        active_routing_sid,
        dns_observation_source,
        dns_observation_consumer,
        conn_observation_source,
        conn_observation_consumer,
        auto_rules_engine,
        auto_rule_probe: auto_probe_wiring,
        app_destination_memory,
        conn_history: conn_trace_ring
            .as_ref()
            .and_then(|ring| ring.history().cloned()),
        dns_resolver_controller: Some(dns_resolver_controller),
        dns_resolver_mode,
        // The SAME EventBus the IPC handlers publish
        // through, so the adapter monitor's `AdaptersChanged` push reaches every
        // subscribed GUI and the Interfaces page auto-refreshes on secondary up/down.
        event_bus: Some(Arc::clone(&event_bus)),
        network_change_observer: Some(network_change_observer),
        // Under SCM this is the OS wake notification; in console mode nothing
        // dispatches into it and the watchdog tick carries the recovery alone.
        power_event_observer: Some(Arc::new(crate::power_scm::ScmPowerEventObserver)),
        logon_session_observer: Some(Arc::new(crate::logon_scm::ScmLogonSessionObserver)),
        sign_in_gate: Some(sign_in_gate),
        fake_ip_shutdown: Some({
            let controller = Arc::clone(&fake_ip_controller);
            Arc::new(move || controller.shutdown())
        }),
        conn_observer_shutdown,
        dns_redirect_release: Some(Arc::new(|| {
            nrr_platform_windows::dns_redirect::sweep_orphan_dns_state(
                &nrr_platform_windows::dns_redirect::TransactedNrptStore,
                &nrr_platform_windows::dns_redirect::WindowsSearchList,
            )
            .is_clean()
        })),
        rebind_requests: Some(rebind_requests),
        secondary_liveness_hook,
        secondary_external_address,
        routing_pause_terms: pause_coordinator.as_ref().map(|coordinator| {
            Arc::new(nrr_service_runtime::routing_pause::RoutingPauseTerms::new(
                Arc::clone(coordinator),
                Some(Arc::clone(&event_bus)),
            ))
        }),
        // Windows learns application destinations and resolutions through the
        // observation CONSUMERS above (WFP net-events and ETW), which do more
        // than fold addresses into a store — attribution, traces, collateral
        // detection. These two ticks are the leaner path a platform without
        // those sources uses instead; running both would record every
        // destination twice.
        app_observation: None,
        // The consumers above see a connection when it opens; this keeps the
        // destinations of connections still open from ageing out under them.
        live_connection_refresh: Some(
            nrr_service_runtime::service_tasks::LiveConnectionRefreshWiring {
                source: Arc::new(
                    nrr_platform_windows::conn_observe::live::WindowsLiveConnections::new(),
                ),
                store: nrr_service_runtime::app_observation_lookup::global_app_observations(),
            },
        ),
        dns_observation: None,
        // Every served user — console and remote sessions, tray or no tray —
        // so the per-user tasks (rule-host seeding, auto-rules) cover each one.
        present_principals: route_coordinator.clone().map(|coord| {
            Arc::new(nrr_service_runtime::route_coordinator::ServedPrincipals {
                coord,
                registry: Arc::clone(&sid_registry),
            }) as Arc<dyn nrr_platform_api::active_principals::ActivePrincipalSource>
        }),
    })
}

#[cfg(test)]
mod managed_policy_startup_tests {
    use super::*;
    use nrr_domain::{managed_policy::ManagedPolicyConfiguration, user_principal::UserPrincipal};
    use nrr_storage::{
        managed_policy::ManagedPolicyRepository,
        managed_policy_transition::{
            BeginManagedPolicyTransition, ManagedPolicyTransitionRepository,
            ManagedTransitionManifest, ManagedTransitionSubject,
        },
        migration::SqliteMigrationRunner,
        repository::MigrationRunner,
    };

    fn check_managed_policy_startup_with_readback(
        conn: Option<&Connection>,
        readback: impl FnMut(
            Vec<nrr_platform_api::types::WfpFilterSpec>,
        ) -> Result<StartupBootGuardReadback, String>,
    ) -> Result<(), String> {
        super::check_managed_policy_startup_with_readback(
            conn,
            readback,
            super::super::managed_readback::check_without_network,
        )
    }

    fn migrated() -> Connection {
        let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
        runner.run_pending_migrations().expect("migrate");
        runner.into_connection()
    }

    fn enabled() -> (UserPrincipal, ManagedPolicyConfiguration) {
        let owner = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("owner SID");
        let config = ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("enabled");
        (owner, config)
    }

    const PREVIOUS_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 51);
    const PROPOSED_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 52);
    const PREVIOUS_V6: &str = "2001:db8::51";
    const PROPOSED_V6: &str = "2001:db8::52";

    fn pending_secondary_startup(committed: bool) -> (Connection, [UserPrincipal; 2]) {
        let owner = enabled().0;
        let member = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1002").expect("member SID");
        pending_secondary_for(committed, [owner, member])
    }

    fn pending_secondary_for(
        committed: bool,
        users: [UserPrincipal; 2],
    ) -> (Connection, [UserPrincipal; 2]) {
        use nrr_platform_api::enforcement::{
            managed_plan, DstMatch, EgressRef, EnforcementPlan, RouteIntent, RouteTableRef,
        };
        use nrr_service_runtime::enforcement_planner::plan_kill_switch_destinations;
        use nrr_service_runtime::killswitch_codegen::KillSwitchProtocols;
        use nrr_storage::route_bindings::{
            BindingSource, RouteBindingRecord, RouteBindingsRepository, RoutePolicyRecord,
        };

        let conn = migrated();
        let config =
            ManagedPolicyConfiguration::new(true, Some(users[0].clone())).expect("enabled");
        let previous = [PREVIOUS_V4.into(), PREVIOUS_V6.parse().expect("IPv6 host")];
        let proposed = [PROPOSED_V4.into(), PROPOSED_V6.parse().expect("IPv6 host")];
        let routes = [
            DstMatch::HostV4(PREVIOUS_V4),
            DstMatch::HostV4(PROPOSED_V4),
            DstMatch::HostV6(PREVIOUS_V6.parse().expect("IPv6 host")),
            DstMatch::HostV6(PROPOSED_V6.parse().expect("IPv6 host")),
        ]
        .map(|dst| RouteIntent {
            dst,
            egress: EgressRef::Secondary,
            metric: 1,
            table: RouteTableRef::Main,
        });
        let mut policy = RoutePolicyRecord::empty(BindingSource::UserAssigned);
        policy.secondary = Some(RouteBindingRecord {
            stable_id: "win-adapter:test-secondary".into(),
            display_name: "Secondary".into(),
            user_confirmed: true,
            known_stable_ids: Vec::new(),
        });
        let bindings = RouteBindingsRepository::new(&conn);
        let subjects = users
            .iter()
            .map(|principal| {
                bindings
                    .update_for_sid(principal.as_stored(), &policy, 1)
                    .expect("binding");
                let encode = |hosts: &[std::net::IpAddr]| {
                    managed_plan::encode(&EnforcementPlan {
                        principal: principal.clone(),
                        flows: plan_kill_switch_destinations(
                            principal.as_stored(),
                            hosts,
                            KillSwitchProtocols::from_bits(3),
                        ),
                        routes: routes.to_vec(),
                        policy_rules: Vec::new(),
                    })
                    .expect("plan")
                };
                ManagedTransitionSubject {
                    principal: principal.clone(),
                    previous_plan: encode(&previous),
                    proposed_plan: encode(&proposed),
                }
            })
            .collect();
        let manifest = ManagedTransitionManifest::new("neutral-enforcement-v1".into(), subjects)
            .expect("manifest");
        let initial = ManagedPolicyRepository::new(&conn)
            .get()
            .expect("initial policy");
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let BeginManagedPolicyTransition::Prepared(attempt) = journal
            .prepare_bound(&users[0], &initial, &config, &manifest, [7; 32], 1)
            .expect("prepare")
        else {
            panic!("missing prepared attempt")
        };
        assert!(journal.mark_guarded(attempt.id, 2).expect("guarded"));
        assert!(journal.begin_apply(attempt.id, 3).expect("applying"));
        assert!(journal.mark_verified(attempt.id, 4).expect("verified"));
        if committed {
            assert!(journal.commit(attempt.id, 5).expect("commit"));
        }
        (conn, users)
    }

    #[test]
    fn managed_restart_repairs_only_retained_blocks_before_vpn_or_logon() {
        use nrr_platform_api::types::{WfpAction, WfpLayerKey};
        use nrr_storage::managed_policy_transition::ManagedPolicyRecoveryState;
        let (conn, users) = pending_secondary_startup(true);
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let ManagedPolicyRecoveryState::ReconcileCommitted(attempt) =
            journal.recovery_state().expect("committed")
        else {
            panic!("missing committed policy")
        };
        assert!(journal.finish(attempt.id).expect("retain"));
        let original = journal.recovery_state().expect("stable");
        let restored = std::cell::RefCell::new(Vec::new());
        let error = super::check_managed_policy_startup_with_repair(
            Some(&conn),
            |_| panic!("no route evidence"),
            |_, _, _| Err("VPN and logon not yet available".into()),
            |owner, manifest, _| {
                assert_eq!(owner, &users[0]);
                assert_eq!(manifest.subjects().len(), users.len());
                Ok(StartupBlockInventory::Missing)
            },
            |blocks| {
                restored.borrow_mut().extend_from_slice(blocks);
                Ok(())
            },
        )
        .expect_err("blocks alone cannot authorize ordinary service startup");
        assert!(error.contains("VPN and logon not yet available"), "{error}");
        let blocks = restored.into_inner();
        assert_eq!(blocks.len(), 4, "must hold IPv4 and IPv6 for both users");
        for user in users {
            for layer in [WfpLayerKey::AleAuthConnectV4, WfpLayerKey::AleAuthConnectV6] {
                let row = blocks
                    .iter()
                    .find(|row| {
                        row.layer == layer && row.user_sid.as_deref() == Some(user.as_stored())
                    })
                    .expect("subject and family");
                assert_eq!(row.action, WfpAction::Block);
                assert!(row.local_interface_luid.is_none());
                if layer == WfpLayerKey::AleAuthConnectV4 {
                    assert!(row.covers_v4(PROPOSED_V4) && !row.covers_v4(PREVIOUS_V4));
                } else {
                    assert!(
                        row.covers_v6(PROPOSED_V6.parse().expect("v6"))
                            && !row.covers_v6(PREVIOUS_V6.parse().expect("old v6"))
                    );
                }
            }
        }
        assert_eq!(journal.recovery_state().expect("stable"), original);
    }

    #[test]
    fn managed_restart_already_held_or_unreadable_inventory_never_enters_a_writer() {
        use nrr_storage::managed_policy_transition::ManagedPolicyRecoveryState;
        let (conn, _) = pending_secondary_startup(true);
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let ManagedPolicyRecoveryState::ReconcileCommitted(attempt) =
            journal.recovery_state().expect("committed")
        else {
            panic!("missing committed policy")
        };
        assert!(journal.finish(attempt.id).expect("retain"));
        let original = journal.recovery_state().expect("stable");
        for observed in [
            Err("BFE unavailable".to_owned()),
            Ok(StartupBlockInventory::AlreadyHeld),
        ] {
            let unavailable = observed.is_err();
            let checked = std::cell::Cell::new(false);
            let error = super::check_managed_policy_startup_with_repair(
                Some(&conn),
                |_| panic!("no paths to confirm"),
                |_, _, _| Err("no user session".into()),
                |_, _, blocks| {
                    assert!(
                        conn.is_autocommit(),
                        "BFE preflight must not hold the SQLite writer"
                    );
                    assert_eq!(blocks.len(), 4);
                    checked.set(true);
                    observed
                },
                |_| panic!("a failed read or an intact guard must never enter the WFP writer"),
            )
            .expect_err("neither observation can authorize ordinary startup");
            assert!(checked.get());
            assert!(
                error.contains(if unavailable {
                    "BFE unavailable"
                } else {
                    "already held"
                }),
                "{error}"
            );
            assert_eq!(journal.recovery_state().expect("no transition"), original);
        }
    }

    #[test]
    fn managed_restart_cannot_repair_an_unstable_or_inactive_plan() {
        for conn in [
            migrated(),
            pending_secondary_startup(true).0,
            pending_secondary_startup(false).0,
        ] {
            let state = ManagedPolicyTransitionRepository::new(&conn)
                .recovery_state()
                .expect("state");
            let result = super::check_managed_policy_startup_with_repair(
                Some(&conn),
                |_| panic!("no routes"),
                |_, _, _| Err("no routes".into()),
                |_, _, _| panic!("no stable-policy identities"),
                |_| panic!("stable-policy repair must not touch these filters"),
            );
            assert_eq!(
                result.is_ok(),
                matches!(
                    state,
                    nrr_storage::managed_policy_transition::ManagedPolicyRecoveryState::Stable(_)
                )
            );
        }
    }

    #[test]
    fn managed_pending_startup_reads_secondary_pairs_for_the_durable_phase() {
        use nrr_platform_api::types::{WfpAction, WfpLayerKey};

        for committed in [false, true] {
            let (conn, users) = pending_secondary_startup(committed);
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            let pending = journal.recovery_state().expect("pending");
            let (expected_v4, excluded_v4, expected_v6, excluded_v6) = if committed {
                (PROPOSED_V4, PREVIOUS_V4, PROPOSED_V6, PREVIOUS_V6)
            } else {
                (PREVIOUS_V4, PROPOSED_V4, PREVIOUS_V6, PROPOSED_V6)
            };
            let mut inventories = 0;
            let mut path_reads = 0;
            let error = super::check_managed_policy_startup_with_readback(
                Some(&conn),
                |filters| {
                    inventories += 1;
                    assert_eq!(filters.len(), 8);
                    for user in &users {
                        for layer in [WfpLayerKey::AleAuthConnectV4, WfpLayerKey::AleAuthConnectV6]
                        {
                            let pair: Vec<_> = filters
                                .iter()
                                .filter(|row| {
                                    row.user_sid.as_deref() == Some(user.as_stored())
                                        && row.layer == layer
                                })
                                .collect();
                            assert_eq!(pair.len(), 2);
                            assert!(pair.iter().any(|row| row.action == WfpAction::Permit
                                && row.local_interface_luid == Some(72)));
                            assert!(pair.iter().any(|row| row.action == WfpAction::Block
                                && row.local_interface_luid.is_none()));
                            assert!(pair.iter().all(|row| {
                                if layer == WfpLayerKey::AleAuthConnectV4 {
                                    row.covers_v4(expected_v4) && !row.covers_v4(excluded_v4)
                                } else {
                                    row.covers_v6(expected_v6.parse().expect("expected IPv6"))
                                        && !row
                                            .covers_v6(excluded_v6.parse().expect("excluded IPv6"))
                                }
                            }));
                        }
                    }
                    Ok(StartupBootGuardReadback::Complete)
                },
                |conn, manifest, proposed| {
                    path_reads += 1;
                    assert_eq!(
                        proposed, committed,
                        "read only the routes of the durable phase"
                    );
                    super::super::managed_readback::paths_for_startup_test(
                        conn, manifest, proposed, 72,
                    )
                },
            )
            .expect_err("startup still requires independent restart evidence");
            assert!(
                error.contains("exact legacy boot guard observed"),
                "{error}"
            );
            assert_eq!(inventories, 2);
            assert_eq!(path_reads, 2);
            assert_eq!(journal.recovery_state().expect("unchanged"), pending);
        }
    }

    #[test]
    fn managed_pending_startup_does_not_confirm_a_changed_secondary_path() {
        let (conn, _) = pending_secondary_startup(true);
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let pending = journal.recovery_state().expect("pending");
        let mut read = 0;
        let error = super::check_managed_policy_startup_with_readback(
            Some(&conn),
            |_| Ok(StartupBootGuardReadback::Complete),
            |conn, manifest, proposed| {
                read += 1;
                super::super::managed_readback::paths_for_startup_test(
                    conn,
                    manifest,
                    proposed,
                    71 + read,
                )
            },
        )
        .expect_err("startup still requires independent restart evidence");
        assert!(
            error.contains("Windows managed sessions, bindings or routes changed"),
            "{error}"
        );
        assert_eq!(read, 2);
        assert_eq!(journal.recovery_state().expect("unchanged"), pending);
    }

    #[test]
    fn managed_policy_startup_refuses_enabled_state() {
        let conn = migrated();
        let repo = ManagedPolicyRepository::new(&conn);
        let initial = repo.get().expect("initial policy");
        assert!(check_managed_policy_startup(Some(&conn)).is_ok());
        assert!(repo
            .compare_and_set(&initial, &enabled().1, 1)
            .expect("enable"));
        let error = check_managed_policy_startup_with_readback(Some(&conn), |_| {
            panic!("a stable pointer alone cannot supply an expected WFP set")
        })
        .expect_err("startup must refuse enabled state without a retained manifest");
        assert!(
            error.contains("stable managed policy has no retained manifest"),
            "{error}"
        );
        assert!(repo.get().expect("persisted policy").enabled());
    }

    #[test]
    fn managed_policy_startup_refuses_pending_even_while_pointer_disabled() {
        let conn = migrated();
        let repo = ManagedPolicyRepository::new(&conn);
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let initial = repo.get().expect("initial policy");
        let (owner, config) = enabled();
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
                .prepare_bound(&owner, &initial, &config, &manifest, [7; 32], 1)
                .expect("prepare"),
            BeginManagedPolicyTransition::Prepared(_)
        ));
        let pending = journal.recovery_state().expect("pending transition");
        let error = check_managed_policy_startup(Some(&conn))
            .expect_err("startup must refuse the unverifiable WFP recovery target");
        assert!(
            error.contains("unsupported managed manifest format"),
            "{error}"
        );
        assert_eq!(repo.get().expect("persisted policy"), initial);
        assert_eq!(
            journal.recovery_state().expect("persisted transition"),
            pending
        );
    }

    #[test]
    fn managed_policy_startup_reads_durable_target_and_refuses_even_on_a_match() {
        use nrr_platform_api::enforcement::{
            managed_plan, AppScope, Coverage, DstMatch, EgressConstraint, EnforcementPlan,
            FlowMatch, FlowRule, Precedence, PrecedenceClass, PrincipalScope, Verdict,
        };

        let conn = migrated();
        let repo = ManagedPolicyRepository::new(&conn);
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let initial = repo.get().expect("initial policy");
        let (owner, config) = enabled();
        let previous = EnforcementPlan {
            principal: owner.clone(),
            flows: Vec::new(),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let mut proposed = previous.clone();
        proposed.flows.push(FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::HardBlock,
                ordinal: 1,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4([192, 0, 2, 55].into()),
                dst_port: None,
                protocol: None,
            },
            principal: PrincipalScope::User(owner.clone()),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::ConnectOnly,
            observed_by_program: false,
        });
        let manifest = ManagedTransitionManifest::new(
            "neutral-enforcement-v1".into(),
            vec![ManagedTransitionSubject {
                principal: owner.clone(),
                previous_plan: managed_plan::encode(&previous).expect("previous plan"),
                proposed_plan: managed_plan::encode(&proposed).expect("proposed plan"),
            }],
        )
        .expect("manifest");
        let BeginManagedPolicyTransition::Prepared(attempt) = journal
            .prepare_bound(&owner, &initial, &config, &manifest, [7; 32], 1)
            .expect("prepare")
        else {
            panic!("missing prepared attempt")
        };
        assert!(journal.mark_guarded(attempt.id, 2).expect("guarded"));
        assert!(journal.begin_apply(attempt.id, 3).expect("applying"));
        assert!(journal.mark_verified(attempt.id, 4).expect("verified"));

        let uncommitted = journal.recovery_state().expect("uncommitted");
        let error = check_managed_policy_startup_with_readback(Some(&conn), |filters| {
            assert!(filters.is_empty(), "the previous policy is still durable");
            Ok(StartupBootGuardReadback::Absent)
        })
        .expect_err("matching WFP rows cannot authorize startup");
        assert!(error.contains("expected visible WFP static policy observed"));
        assert_eq!(journal.recovery_state().expect("unchanged"), uncommitted);

        assert!(journal.commit(attempt.id, 5).expect("commit"));
        let committed = journal.recovery_state().expect("committed");
        let error = check_managed_policy_startup_with_readback(Some(&conn), |filters| {
            assert_eq!(filters.len(), 1, "the proposed policy is now durable");
            assert_eq!(filters[0].user_sid.as_deref(), Some(owner.as_stored()));
            Ok(StartupBootGuardReadback::Absent)
        })
        .expect_err("matching WFP rows cannot authorize startup");
        assert!(error.contains("expected visible WFP static policy observed"));
        assert_eq!(journal.recovery_state().expect("unchanged"), committed);

        let error = check_managed_policy_startup_with_readback(Some(&conn), |_| {
            assert!(journal.finish(attempt.id).expect("external reconciliation"));
            Ok(StartupBootGuardReadback::Absent)
        })
        .expect_err("stale readback cannot authorize startup");
        assert!(error.contains("journal changed during startup readback"));

        let stable = repo.get().expect("stable enabled policy");
        let error = check_managed_policy_startup_with_readback(Some(&conn), |filters| {
            assert_eq!(filters.len(), 1, "the committed plan must survive finish");
            assert_eq!(filters[0].user_sid.as_deref(), Some(owner.as_stored()));
            Ok(StartupBootGuardReadback::Complete)
        })
        .expect_err("a retained plan and matching WFP rows cannot authorize startup");
        assert!(error.contains("exact legacy boot guard observed"));
        assert_eq!(repo.get().expect("unchanged policy"), stable);

        let reads = std::cell::Cell::new(0);
        let error = check_managed_policy_startup_with_readback(Some(&conn), |_| {
            reads.set(reads.get() + 1);
            Ok(if reads.get() == 1 {
                StartupBootGuardReadback::Complete
            } else {
                StartupBootGuardReadback::Absent
            })
        })
        .expect_err("a disappearing boot guard cannot authorize startup");
        assert!(error.contains("boot guard changed"), "{error}");
        assert_eq!(
            journal.recovery_state().expect("still stable"),
            nrr_storage::managed_policy_transition::ManagedPolicyRecoveryState::Stable(
                stable.clone()
            )
        );

        let error = check_managed_policy_startup_with_readback(Some(&conn), |_| {
            let disabled = ManagedPolicyConfiguration::default();
            assert!(matches!(
                journal
                    .prepare_bound(&owner, &stable, &disabled, &manifest, [7; 32], 6)
                    .expect("concurrent transition"),
                BeginManagedPolicyTransition::Prepared(_)
            ));
            Ok(StartupBootGuardReadback::Complete)
        })
        .expect_err("a transition that starts during stable readback invalidates the snapshot");
        assert!(error.contains("journal changed during startup readback"));
    }

    #[test]
    fn managed_policy_startup_refuses_unknown_state() {
        assert!(check_managed_policy_startup(None).is_err());
        let conn = Connection::open_in_memory().expect("missing schema fixture");
        assert!(check_managed_policy_startup(Some(&conn)).is_err());
    }
}
