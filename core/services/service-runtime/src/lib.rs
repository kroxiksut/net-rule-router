//! # `nrr-service-runtime` — Windows background service orchestration layer
//!
//! Trust boundary: everything the running service does *except*
//! the SCM/console entrypoint glue lives here, behind narrow trait
//! interfaces that are easy to fake in tests.
//!
//! ## Allowed dependency direction
//!
//! - `nrr-service-runtime` → `nrr-domain`, `nrr-application`,
//!   `nrr-storage`, `nrr-diagnostics`, `nrr-platform-windows`,
//!   `nrr-shared`.
//!
//! ## Forbidden dependency direction
//!
//! - `nrr-service-runtime` MUST NOT depend on, or transitively re-export
//!   from: `nrr-ui-support`, `nrr-mock-backend`, `nrr-desktop-gui`,
//!   `nrr-desktop-tray`, `nrr-launcher`, `nrr-qt-host`, or any QML/C++
//!   bridge artefact.
//! - The reverse direction is also forbidden: GUI/tray crates MUST NOT
//!   depend on `nrr-service-runtime`. They communicate with the running
//!   service exclusively over the IPC contracts in `nrr-shared`.
//!
//! ## Direct-call vs IPC-only surfaces
//!
//! | Domain/application function | Service direct call | GUI/tray access |
//! |---|---|---|
//! | `nrr-domain::match_sample`        | yes (rule matching behind the explain probe) | no — GUI asks over IPC and receives the answer |
//! | `nrr-storage::*` open/migrate     | yes (service owns the storage profile) | no — GUI receives `StorageHealth` snapshots only |
//! | `nrr-diagnostics::*` audit/log    | yes (service owns the writers) | no — GUI receives paginated entries / archive handles |
//! | `nrr-platform-windows` apply      | yes (privileged mutation) | no — GUI requests via `ApplyController` IPC |
//! | `nrr-application::ipc_*`          | yes (server side) | yes (DTO/contract layer only) |
//!
//! ## Service-owned state
//!
//! - **Active revision** — `ActiveRevisionState`, written only by the
//!   service through its `PolicyManager`.
//! - **Pending/candidate orchestration** — proposed revisions, review
//!   confirmation tokens, dry-run summaries. GUI initiates, service
//!   validates and audits.
//! - **Applied policy state** — what has actually been pushed to Windows
//!   routing/WFP (the platform layer owns the privileged side; this
//!   crate records that an apply attempt happened).
//! - **Integrity metadata** — content hashes, LKG pointer, recovery
//!   markers; never exposed as raw paths to GUI.
//! - **Audit sinks** — NDJSON audit and operational log writers.
//! - **Privileged mutation boundary** — single-writer queue inside the
//!   service; GUI/tray submit requests, service serialises them.
//!
//! ## Compile-time guardrails
//!
//! `tests/dependency_boundary.rs` reads this crate's `Cargo.toml` at
//! compile time and rejects any dependency line that references a
//! forbidden crate name. CI fails on `cargo test -p nrr-service-runtime`
//! before the regression can land. See that file for the canonical
//! deny-list.

pub mod activation_coordinator;
pub mod active_sid_registry;
pub mod address_ownership;
pub mod alert_audience;
pub mod any_zone_sites;
pub mod app_destination_memory;
pub mod app_enforcement_status;
pub mod app_main_link_reach;
pub mod app_observation_lookup;
pub mod app_path_coverage;
pub mod app_path_rules;
pub mod apply_health;
mod applying_revision_overlay;
pub mod auto_rules;
pub mod block_notice_center;
pub mod block_notice_journal_store;
pub mod block_notice_mute_store;
pub mod boot_clock;
pub mod boot_integrity;
pub mod boot_settings;
pub mod bootstrap;
pub mod bounded_set;
pub mod browser_history_seeder;
pub mod catch_all_exemptions;
pub mod channel_status;
pub mod confirmed_client_app_resolver;
pub mod conn_history;
pub mod conn_observation_consumer;
pub mod conn_trace_names;
pub mod connection_slot;
pub mod crash_recovery;
pub mod crash_series;
pub mod discovery_observation;
mod dns_address_sanity;
pub mod dns_compatibility;
pub mod dns_egress;
pub mod dns_listener;
pub mod dns_observation_consumer;
pub mod dns_refresh;
pub mod dns_resolver;
pub mod dns_resolver_ports;
pub mod dns_resolver_service;
pub mod dns_stack;
pub mod dns_tamper_summary;
mod dns_tcp_io;
pub mod dns_upstream;
mod dns_upstream_sockets;
pub mod dns_wire;
pub mod doh_lockdown_policy;
pub mod doh_seed;
pub mod enforced_addresses;
pub mod enforcement_planner;
pub mod enforcement_write_gate;
pub mod fake_ip;
pub mod fcrdns_learner;
pub mod flow_reset_log;
pub mod foreign_tunnels;
pub mod fqdn_cache_lookup;
pub mod health;
pub mod hosts_bypass;
pub mod initiator_evidence;
pub mod integrity_review;
#[cfg(feature = "ip-insight-prototype")]
pub mod ip_insight_coordinator;
pub mod ipc;
pub mod ipc_handlers;
pub mod ipc_inbound;
pub mod ipc_push;
pub mod ipv6_disposition;
pub mod ipv6_route_log;
pub mod kept_direct;
pub mod killswitch_codegen;
pub mod killswitch_drop_registry;
mod last_pass_inputs;
pub mod lifecycle;
pub mod lifecycle_journal;
pub mod lifecycle_matrix;
pub mod local_dns_namespaces;
pub mod local_dns_suffixes;
pub mod local_namespace_fallback;
pub mod local_network_source;
pub mod logon_rearm;
pub mod machine_reading;
pub mod machine_scoped;
pub mod main_route_verdicts;
pub mod managed_capture_adapter;
pub mod managed_external_inputs;
pub mod managed_guard_scope;
mod managed_policy_authority;
pub mod managed_policy_capture;
pub mod managed_policy_manifest;
pub mod managed_policy_request_decision;
pub mod managed_policy_transition;
pub mod managers;
pub mod navigation_registry;
mod net_filter;
pub mod network_rearm;
pub mod network_rule_screen;
pub mod observed_host_names;
pub mod outage_blocks;
pub mod override_grants;
pub mod override_recheck;
pub mod own_flow_resets;
pub mod own_resolver_watch;
pub mod panic_reports;
pub mod pass_inputs;
pub mod path_probe;
pub mod per_sid_orchestrator;
pub mod persistent_app_resolver;
pub mod phase_timings;
pub mod placeholder_waitlist;
pub mod plan_flow_reset;
pub mod platform_notices;
pub mod policy_loader;
pub mod power_resume;
pub mod primary_stall_registry;
pub mod principal_enforcement;
pub mod principal_reset;
pub mod production_auto_rule_probe;
pub mod production_coordinator;
pub mod production_diagnostics;
pub mod production_handlers_misc;
pub mod production_ipc_audit;
pub mod production_local_dns_suffixes;
pub mod production_local_networks;
pub mod production_merge_preview;
pub mod production_mutation_executor;
pub mod production_per_sid_audit;
pub mod production_policy_manager;
pub mod production_preset_exporter;
pub mod production_principal_plan;
pub mod production_routing_pause_audit;
pub mod production_rules_provider;
pub mod production_security_alerts;
pub mod production_settings;
pub mod production_settings_exporter;
pub mod production_traffic;
pub mod protected_rules;
pub mod provisioning;
pub mod recent_rule_addresses;
pub mod recent_rule_changes;
pub mod recompute_coalescer;
pub mod recompute_window;
pub mod recovery_audit;
pub mod revision_signing;
pub mod revision_watch;
pub mod route_apply;
pub mod route_codegen;
pub mod route_coordinator;
pub mod route_reconciler;
pub mod route_table_owner;
pub mod routed_host_flow_refresh;
pub mod routing_pause;
pub mod routing_setup;
pub mod rule_book_facts;
pub mod rule_conflicts;
mod rule_host_index;
pub mod rule_hostname_seeder;
pub mod rules_anchor;
pub mod rules_book_notice;
pub mod runtime_loop;
pub mod script_launches;
pub mod secondary_address_owners;
pub mod secondary_external_address;
pub mod secondary_ip_policy;
pub mod secondary_liveness;
pub mod secondary_subnets;
pub mod service_lifecycle;
pub mod service_stability;
pub mod service_tasks;
pub mod short_name_completions;
pub mod short_name_suffixes;
pub mod site_check;
pub mod site_notice;
pub mod standing_volume;
pub mod startup_quiet;
pub mod state;
pub(crate) mod state_lock;
pub mod supervised_runtime;
pub mod tamper_bootstrap;
pub mod task_liveness;
pub mod timed_window;
pub mod tls_hello;
pub mod traffic_sampler;
pub mod tunnel_server_memory;
pub mod verbose_logging;
pub mod verbosity_control;
mod verify_overlay;
pub mod vpn_client_registry;
pub mod vpn_client_trust;
pub mod vpn_gateway_confirm;
mod wfp_bands;
pub mod wfp_codegen;
pub mod wfp_filter_ledger;

pub use runtime_loop::{
    CountingFailureSink, OperationPriority, ServiceSupervisor, ServiceTask, ShutdownReport,
    TaskClass, TaskFailureSink, TaskId, TaskOutcome,
};

pub use service_tasks::{
    build_adapter_monitor_task, build_diagnostics_audit_cleanup_task,
    build_diagnostics_cleanup_task, build_dns_observe_task, build_health_aggregator_task,
    build_ipc_accept_task_bundle, build_operation_results_gc_task, build_revisions_retention_task,
    build_rule_hostname_seed_task, build_traffic_sample_task, IpcAcceptTaskBundle,
    TrafficRoleResolver, TrafficSettingsResolver, TrafficTickDeps, ADAPTER_MONITOR_INTERVAL,
    DIAGNOSTICS_CLEANUP_INTERVAL, HEALTH_AGGREGATOR_INTERVAL, IPC_SHUTDOWN_WATCHER_INTERVAL,
    OPERATION_RESULTS_GC_INTERVAL, RECOVERABLE_DEFAULT_MAX_RESTARTS, TASK_ID_ADAPTER_MONITOR,
    TASK_ID_DIAGNOSTICS_AUDIT_CLEANUP, TASK_ID_DIAGNOSTICS_CLEANUP, TASK_ID_HEALTH_AGGREGATOR,
    TASK_ID_IPC_ACCEPT_LOOP, TASK_ID_IPC_SHUTDOWN_WATCHER, TASK_ID_OPERATION_RESULTS_GC,
    TASK_ID_TRAFFIC_SAMPLE, TRAFFIC_SAMPLE_INTERVAL,
};

pub use supervised_runtime::{run_supervised_runtime, SupervisedRuntimeDeps};

pub use panic_reports::install_throttled_panic_reports;

pub use activation_coordinator::{
    ActivationAuditEmitter, ActivationAuditEvent, ActivationCoordinator, ActivationOutcome,
    ApplyFailurePolicy, CandidateSubmission, Clock, ConfirmationToken, DispatchFailure,
    DryRunSummary, IdGenerator, InMemoryMarkerStore, NoopActivationAudit, PolicyError,
    PreFlightCategory, PreFlightWarning, RollbackTarget, RulesApplyDispatcher,
    SidActionPlanSummary,
};
pub use active_sid_registry::{ActiveSidEntry, ActiveSidRegistry};
pub use per_sid_orchestrator::{
    wire_orchestrator_to_registry, ActiveRulesSnapshot, NoopPerSidApplyAudit, NoopRulesProvider,
    OrchestratorError, OrchestratorRoutePolicyApplyTrigger, PerSidApplyAudit, PerSidApplyAuditKind,
    PerSidApplyAuditRecord, PerSidApplyOrchestrator, PerSidBehaviorMode, PerSidBinding,
    PerSidFilterSet, PerSidPolicySnapshot, RoutePolicySource, RulesProvider,
};
pub use routing_pause::{
    NoopRoutingPauseAudit, PauseDispatcher, PauseError, RoutingPauseAudit, RoutingPauseAuditEvent,
    RoutingPauseCoordinator,
};

pub use health::{HealthAggregator, HealthComponent, HealthComponentSnapshot, ServiceSnapshot};

pub use ipc::{
    CallerProcess, CheckedIpcHandler, HandlerOutcome, IpcAuditEmitter, IpcError, IpcErrorCode,
    IpcHandler, IpcHandlerRegistry, IpcOperationClass, IpcRequestContext, IpcRequestEnvelope,
    IpcResponseEnvelope, IpcRouter, MutationQueue, NoopAuditEmitter as NoopIpcAuditEmitter,
    PrecheckCoverage, Prechecked, IPC_MAX_MESSAGE_BYTES, IPC_PROTOCOL_VERSION,
};
pub use ipc_handlers::{
    register_production_handlers, service_binary_version, set_service_binary_version,
    AdaptersSnapshotProvider, ApplyFailurePolicyGetHandler, ApplyFailurePolicyProvider,
    ApplyFailurePolicySetHandler, ApplyFailurePolicyWriter, AuditListHandler, AutostartGetHandler,
    AutostartProvider, ConsumeError, ContractNegotiateHandler, DiagnosticsExportArchiveHandler,
    EventBus, EventEntry, ExplainGetHandler, InterfacesRefreshHandler, IpcHandlerDeps,
    LogRetentionConfigGetHandler, LogRetentionConfigProvider, LogRetentionConfigSetHandler,
    LogRetentionConfigWriter, LogsListHandler, MigrationCompletionRecord,
    MigrationCompletionWriter, MigrationMarkCompleteHandler, MigrationStatusGetHandler,
    MigrationStatusProvider, MutationExecutor, MutationOutcome, MutationSubmitHandler,
    MutationTokenStore, OperationError, OperationRecord, OperationState, OperationStatusHandler,
    OperationStatusStore, ProductImpactDisableTemporaryHandler, PushWaker,
    RetentionSettingsGetHandler, RetentionSettingsProvider, RetentionSettingsSetHandler,
    RetentionSettingsWriter, RollbackHandler, RoutePolicyProvider, RoutePolicyUpdateHandler,
    RoutePolicyWriteError, RoutePolicyWriter, RoutingPauseGetHandler, RoutingPauseProvider,
    RoutingPauseToggleHandler, RoutingPauseWriter, RulesListHandler, RulesSnapshotProvider,
    SecurityAlertsHandler, ServiceHealthHandler, ServiceStabilityConfigGetHandler,
    ServiceStabilityConfigProvider, ServiceStabilityConfigSetHandler, ServiceStabilityConfigWriter,
    SettingsWriteError, SnapshotDiagnosticsHandler, SnapshotInitialHandler,
    SnapshotInterfacesHandler, StatusUpdatesPollHandler, StatusUpdatesSubscribeHandler,
    StorageUsageGetHandler, StorageUsageProvider, StoredMutation, SubscribeOutcome,
    SubscriberState, TrafficStatsGetHandler, TrafficStatsProvider, TrafficStatsSetHandler,
    TrafficStatsWriter, UnimplementedHandler, DEFAULT_MUTATION_TOKEN_TTL,
    DEFAULT_OPERATION_RETENTION, EVENT_BUFFER_CAPACITY, MIN_SUPPORTED_CLIENT_VERSION,
    STATUS_UPDATES_POLL_DEPRECATION_MESSAGE,
};
// Re-export IPC contract types from nrr-shared that acceptance tests need.
pub use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};

pub use policy_loader::{
    NoopAuditEmitter, PolicyLoadResult, PolicyLoader, RecoveryAuditEmitter, RecoveryAuditEvent,
};

pub use bootstrap::{
    bootstrap as run_bootstrap, BootstrapArtifacts, BootstrapConfig, BootstrapStepStatus,
    RetryPolicy,
};

// Re-export the operational tracing-subscriber installer from
// `nrr-diagnostics` so the SCM/console entrypoints in `nrr-windows-service`
// can wire it without taking a direct dependency on the diagnostics crate.
pub use nrr_diagnostics::{
    install_ndjson_tracing, install_ndjson_tracing_with_console,
    install_ndjson_tracing_with_console_and_verbose, install_ndjson_tracing_with_verbose,
    TracingInstallOutcome, TracingVerbosityHandle,
};

// Production settings impls.
pub use production_settings::{
    FakeIpApplyRequest, NoopPauseDispatcher, OrchestratorPauseDispatcher,
    ProductionApplyFailurePolicy, ProductionAutostart, ProductionLogRetentionConfig,
    ProductionRetentionSettings, ProductionRoutingPause, ProductionServiceStability,
    ProductionStorageUsage, SystemClock,
};

// Live tracing-verbosity control seam (policy side).
// `TracingVerbosityHandle` (re-exported above from `nrr-diagnostics`) is the
// mechanism-side impl production wiring passes through this trait.
pub use verbosity_control::VerbosityControl;

// Production ActivationCoordinator stack.
pub use production_coordinator::{
    run_crash_recovery_on_startup, CrashRecoveryOutcome, NoopRulesApplyDispatcher,
    ProductionActivationAuditEmitter, ProductionApplyMarkerStore, ProductionIdGenerator,
    ProductionRecoveryAuditSink, ProductionRulesApplyDispatcher,
};
pub use production_diagnostics::ProductionDiagnosticsFacade;
pub use production_handlers_misc::{
    AdapterAddressRecorder, MonitoredAdaptersSnapshotProvider, NoopMutationExecutor,
    ProductionFailClosedProbe, ProductionMigrationCompletionWriter,
    ProductionMigrationStatusProvider, ProductionRoutePolicyProvider, ProductionRoutePolicySource,
    ProductionRoutePolicyWriter, ProductionRulesSnapshotProvider,
};
pub use production_mutation_executor::ProductionMutationExecutor;
pub use production_per_sid_audit::ProductionPerSidApplyAudit;
pub use production_policy_manager::CoordinatorPolicyManager;
pub use production_security_alerts::ProductionSecurityAlertsRepository;

pub use crash_recovery::{
    decide_recovery, execute_safe_disable, ApplyAttemptMarker, ApplyMarkerStore, ApplyPhase,
    DegradedMode, DegradedModeStatus, NoopRecoveryAuditSink, RecoveryAuditRecord,
    RecoveryAuditSink, RecoveryDecision, RecoveryExecutionResult, SafeDisableOutcome,
    SafeDisableRequest, StartupRecoveryCoordinator, StartupRecoveryState,
};
pub use lifecycle::{
    begin_teardown, clear_teardown, teardown_in_progress, ServiceController, StopToken,
    EVENT_SOURCE_NAME, SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME, STOP_TIMEOUT,
};
pub use managers::{
    AcceptError, AcceptErrorCategory, AcceptOutcome, ApplyController, ApplyOutcome,
    BootstrapPhaseStatus, BootstrapReport, DiagnosticsManager, HealthReporter, IpcAcceptor,
    IpcBindError, IpcServer, PolicyManager, ServiceManagers, StorageManager,
};
pub use service_lifecycle::{
    InstallConfig, InstallOutcome, RecoveryPolicy, ServiceStartMode, UninstallConfig,
    UninstallOutcome,
};
// Re-export the neutral cross-OS principal type so the transport
// (nrr-windows-service) and integration tests can name the `IpcRequestContext`
// identity without taking a direct `nrr-domain` dependency.
pub use nrr_domain::user_principal::UserPrincipal;
pub use state::{
    ActiveRevisionState, ServiceHealthSeverity, ServicePolicyState, ServiceRuntimeState,
};

/// What stage a given runtime dimension is at, as one short slug. Printed by
/// the service binary's `status` verb.
///
/// Slugs: `ready` — the production implementation is what runs; `partial` — it
/// runs, but a named piece of it is still missing. `scaffold` is deliberately
/// absent from the current values: every dimension below has a real
/// implementation, and a banner that says otherwise misreports the service to
/// whoever is diagnosing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRuntimeOrchestrationSnapshot {
    pub scm_lifecycle: &'static str,
    pub bootstrap: &'static str,
    pub policy_load: &'static str,
    pub ipc_server: &'static str,
    pub health_readiness: &'static str,
    pub recovery: &'static str,
    pub privileged_operations: &'static str,
    pub install_update_hooks: &'static str,
}

/// Maturity of each runtime dimension, as the `status` verb reports it.
///
/// The two `partial` entries name what is missing rather than rounding up:
/// health is read on request but never pushed, and
/// the update hook stops after draining and backing up the state database —
/// replacing the binary is the installer's half.
pub const fn service_runtime_orchestration_snapshot() -> ServiceRuntimeOrchestrationSnapshot {
    ServiceRuntimeOrchestrationSnapshot {
        scm_lifecycle: "ready",
        bootstrap: "ready",
        policy_load: "ready",
        ipc_server: "ready",
        health_readiness: "partial",
        recovery: "ready",
        privileged_operations: "ready",
        install_update_hooks: "partial",
    }
}

/// When this process started, as Unix milliseconds.
///
/// Captured on the first call and never again, so every later caller — the
/// diagnostics card, an archive, a log line — reports the same moment. The
/// service asks for it during bootstrap, long before anything can read it, so
/// "first call" is in practice "service start".
pub fn process_started_at_ms() -> u64 {
    static STARTED_AT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *STARTED_AT.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    })
}

#[cfg(test)]
mod tests {
    use super::service_runtime_orchestration_snapshot;

    /// Assert the SHAPE, not a fixed value: every dimension must be one of
    /// the known slugs, and none may say `scaffold` — a dimension that
    /// regresses to a stub has to say so deliberately, not slip past a
    /// stale exact-match assertion.
    #[test]
    fn every_runtime_dimension_reports_a_known_non_scaffold_stage() {
        let snapshot = service_runtime_orchestration_snapshot();
        let dimensions = [
            ("scm_lifecycle", snapshot.scm_lifecycle),
            ("bootstrap", snapshot.bootstrap),
            ("policy_load", snapshot.policy_load),
            ("ipc_server", snapshot.ipc_server),
            ("health_readiness", snapshot.health_readiness),
            ("recovery", snapshot.recovery),
            ("privileged_operations", snapshot.privileged_operations),
            ("install_update_hooks", snapshot.install_update_hooks),
        ];
        for (name, stage) in dimensions {
            assert!(
                matches!(stage, "ready" | "partial"),
                "{name} reports an unknown stage `{stage}`",
            );
        }
    }
}
