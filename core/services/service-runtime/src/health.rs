//! Service health / state aggregator and observable snapshot.
//!
//! The `HealthAggregator` collects per-component severities (storage,
//! policy, diagnostics, IPC, apply, adapter availability) and rolls
//! them up into a single `ServiceRuntimeState` plus a public
//! `ServiceSnapshot` DTO that the IPC layer hands back to
//! the GUI/tray on `service.health.get` and `snapshot.initial.get`.
//!
//! ## What this module is *not*
//!
//! - It is **not** the source of truth for policy mutation. Decisions
//!   about whether to apply a candidate revision live in the policy
//!   layer and apply controller. The health
//!   aggregator only *observes* state.
//! - It does **not** perform I/O. Components push their statuses via
//!   `record_*` methods; the aggregator stores them and computes the
//!   roll-up on read.
//!
//! ## Snapshot freshness
//!
//! Each component carries `updated_at` (epoch seconds). The aggregator
//! also tracks `snapshot_refreshed_at` for cache-driven reads, hooked to
//! the runtime loop's tick. For the GUI
//! polling path the snapshot is recomputed on every `service.health.get`
//! since composition is in-memory and cheap (O(N) over <10 components).
//!
//! ## Severity aggregation
//!
//! `worst_severity = max(component.severity for component in components)`
//! using the `Ord` impl on `ServiceHealthSeverity`:
//! `Ok < Warning < Degraded < Blocking < Unknown`. The state machine
//! mapping:
//!
//! | Worst severity | `ServiceRuntimeState`           |
//! |----------------|--------------------------------|
//! | Ok / Warning   | `Running`                      |
//! | Degraded       | `Degraded`                     |
//! | Blocking       | `RecoveryRequired`             |
//! | Unknown        | `Starting` (still bootstrapping)|
//!
//! Caller can override with `mark_starting()` / `mark_stopping()` /
//! `mark_disabled()` so SCM lifecycle transitions take precedence over
//! the component-derived state.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::managers::{BootstrapReport, HealthReporter};
use crate::policy_loader::{PolicyLoadResult, NO_ACTIVE_BASELINE_AT_STARTUP};
use crate::state::{
    ActiveRevisionState, ServiceHealthSeverity, ServicePolicyState, ServiceRuntimeState,
};

// ── Component identity ───────────────────────────────────────────────────────

/// Stable slugs for the components the aggregator tracks. New
/// components (e.g. a runtime-loop watchdog or apply controller)
/// should add a new variant here so the
/// snapshot keeps a fixed shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum HealthComponent {
    /// `nrr-storage` state DB + cache DB.
    Storage,
    /// Active revision / LKG state machine.
    Policy,
    /// `nrr-diagnostics` audit writer + log writer.
    Diagnostics,
    /// IPC server. Down-state means GUI cannot reach the
    /// service at all; mutation operations are blocked.
    Ipc,
    /// Apply controller. Down-state means policy cannot
    /// be pushed to Windows routing.
    Apply,
    /// Adapter availability / external connectivity.
    Adapters,
    /// Optional supervised tasks (observers, learning, housekeeping). Degraded
    /// while one is between a failure and its restart; the message names it.
    BackgroundTasks,
    /// Stored-revision integrity checking. Reported only when it could not run.
    Integrity,
}

impl HealthComponent {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Policy => "policy",
            Self::Diagnostics => "diagnostics",
            Self::Ipc => "ipc",
            Self::Apply => "apply",
            Self::Adapters => "adapters",
            Self::BackgroundTasks => "background-tasks",
            Self::Integrity => "integrity",
        }
    }
}

// ── Snapshot DTOs ────────────────────────────────────────────────────────────

/// Single component's status as published in the snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthComponentSnapshot {
    pub component: HealthComponent,
    pub severity: ServiceHealthSeverity,
    /// Operator-grade English message describing the current state.
    pub message: String,
    /// Epoch-seconds timestamp for the last `record_*` call. Lets the
    /// GUI surface a "stale" badge when no update arrived in a
    /// configurable window.
    pub updated_at_epoch_secs: u64,
}

/// Read-only top-level snapshot returned through the IPC
/// `service.health.get` operation. Pinned to a flat shape so the wire
/// DTO stays predictable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSnapshot {
    /// Aggregated runtime state. Honours SCM-lifecycle overrides
    /// (`Starting`, `Stopping`, `Disabled`) when set explicitly.
    pub state: ServiceRuntimeState,
    /// Worst severity across all known components. Drives the GUI's
    /// "service is healthy / degraded / needs attention" indicator.
    pub worst_severity: ServiceHealthSeverity,
    /// Per-component breakdown. Sorted by component slug for stable
    /// comparison across snapshots.
    pub components: Vec<HealthComponentSnapshot>,
    /// Currently-loaded revision summary, when available. Mirrors the
    /// last `record_policy` outcome.
    pub current_revision: Option<ActiveRevisionState>,
    /// Logical state of the policy state machine.
    pub policy_state: ServicePolicyState,
    /// Timestamp when the aggregator last recomputed the snapshot
    /// (i.e. the moment `snapshot()` was called). Used by GUI to draw
    /// a "last updated" tooltip; combined with per-component
    /// `updated_at_epoch_secs` for freshness display.
    pub snapshot_refreshed_at_epoch_secs: u64,
    /// `true` when the GUI should show a "snapshot may be stale"
    /// banner — set when at least one component's `updated_at` is
    /// older than `stale_after_secs`.
    pub stale: bool,
}

// ── Aggregator ───────────────────────────────────────────────────────────────

/// In-memory health aggregator. Cheap to clone — internally guarded by
/// a `Mutex` so it can be shared across the bootstrap thread, IPC
/// handlers, and the runtime loop without external synchronisation.
pub struct HealthAggregator {
    inner: Mutex<HealthAggregatorInner>,
    /// Wall clock in epoch seconds; a test steps its own so staleness never
    /// rests on how a guest's clock catches up.
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

struct HealthAggregatorInner {
    /// Per-component status, keyed by slug-ordered component id for
    /// stable iteration.
    components: BTreeMap<HealthComponent, HealthComponentSnapshot>,
    /// What a named writer says about a component, beside the unnamed slot
    /// above. The snapshot shows the worst voice per component, so a writer
    /// that clears its own verdict cannot erase somebody else's.
    sourced: BTreeMap<(HealthComponent, &'static str), HealthComponentSnapshot>,
    /// Optional SCM-lifecycle override (Starting / Stopping / Disabled).
    /// When `Some`, takes precedence over the component-derived state.
    lifecycle_override: Option<ServiceRuntimeState>,
    /// Current policy state. Independently tracked so a `NoState` /
    /// `RecoveryRequired` outcome remains visible to the GUI even when
    /// no Policy component severity has been recorded yet.
    policy_state: ServicePolicyState,
    current_revision: Option<ActiveRevisionState>,
    /// How long a component status can sit untouched before the snapshot
    /// flips its `stale` flag.
    stale_after_secs: u64,
}

impl HealthAggregator {
    /// `stale_after_secs` defaults to 30s, matching the typical GUI
    /// poll cadence. Override via `with_stale_threshold` for tests.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HealthAggregatorInner {
                components: BTreeMap::new(),
                sourced: BTreeMap::new(),
                lifecycle_override: Some(ServiceRuntimeState::Starting),
                policy_state: ServicePolicyState::NoState,
                current_revision: None,
                stale_after_secs: 30,
            }),
            clock: Box::new(epoch_secs),
        }
    }

    pub fn with_stale_threshold(self, secs: u64) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.stale_after_secs = secs;
        }
        self
    }

    #[cfg(test)]
    fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    // ── Lifecycle overrides ──────────────────────────────────────────────

    pub fn mark_starting(&self) {
        self.set_lifecycle_override(Some(ServiceRuntimeState::Starting));
    }
    /// Clears the override so component severities drive the state.
    pub fn clear_lifecycle_override(&self) {
        self.set_lifecycle_override(None);
    }
    pub fn mark_stopping(&self) {
        self.set_lifecycle_override(Some(ServiceRuntimeState::Stopping));
    }
    pub fn mark_stopped(&self) {
        self.set_lifecycle_override(Some(ServiceRuntimeState::Stopped));
    }
    pub fn mark_disabled(&self) {
        self.set_lifecycle_override(Some(ServiceRuntimeState::Disabled));
    }

    fn set_lifecycle_override(&self, value: Option<ServiceRuntimeState>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.lifecycle_override = value;
        }
    }

    // ── Component recording ─────────────────────────────────────────────

    pub fn record(
        &self,
        component: HealthComponent,
        severity: ServiceHealthSeverity,
        message: impl Into<String>,
    ) {
        let now = (self.clock)();
        if let Ok(mut inner) = self.inner.lock() {
            inner.components.insert(
                component,
                HealthComponentSnapshot {
                    component,
                    severity,
                    message: message.into(),
                    updated_at_epoch_secs: now,
                },
            );
        }
    }

    /// What `source` says about `component`, kept apart from every other
    /// writer. Use it where a verdict comes and goes (a task down, then back)
    /// and another writer may hold its own verdict on the same component.
    pub fn record_as(
        &self,
        source: &'static str,
        component: HealthComponent,
        severity: ServiceHealthSeverity,
        message: impl Into<String>,
    ) {
        let now = (self.clock)();
        if let Ok(mut inner) = self.inner.lock() {
            inner.sourced.insert(
                (component, source),
                HealthComponentSnapshot {
                    component,
                    severity,
                    message: message.into(),
                    updated_at_epoch_secs: now,
                },
            );
        }
    }

    /// When `component`'s own writer last recorded it, whatever named voices
    /// say: the snapshot may show a louder voice with its own, older stamp.
    pub fn recorded_at(&self, component: HealthComponent) -> Option<u64> {
        let inner = self.inner.lock().ok()?;
        inner
            .components
            .get(&component)
            .map(|c| c.updated_at_epoch_secs)
    }

    /// `source` has nothing to say about `component` any more.
    pub fn clear_as(&self, source: &'static str, component: HealthComponent) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sourced.remove(&(component, source));
        }
    }

    /// Seed a component that has not reported yet. The seed exists to move a
    /// component off `Unknown` (which the derived state maps to `Starting`), so
    /// it must never overwrite something already said — a `Blocking` recorded
    /// while a task came up, or a bootstrap `Degraded`, is a verdict, and
    /// `Diagnostics` in particular is written once and never again.
    pub fn record_initial(
        &self,
        component: HealthComponent,
        severity: ServiceHealthSeverity,
        message: impl Into<String>,
    ) {
        let now = (self.clock)();
        if let Ok(mut inner) = self.inner.lock() {
            inner
                .components
                .entry(component)
                .or_insert_with(|| HealthComponentSnapshot {
                    component,
                    severity,
                    message: message.into(),
                    updated_at_epoch_secs: now,
                });
        }
    }

    /// Record a complete bootstrap report. Maps each phase severity to
    /// its component (storage/policy/diagnostics) and records the
    /// worst severity per component so the GUI's storage card reflects
    /// e.g. cache rebuild + state-DB OK as `Warning`.
    pub fn record_bootstrap(&self, report: &BootstrapReport) {
        let mut storage = ServiceHealthSeverity::Ok;
        let mut diagnostics = ServiceHealthSeverity::Ok;
        let mut policy = ServiceHealthSeverity::Ok;
        let mut crash_recovery = ServiceHealthSeverity::Ok;
        let mut protection_interruption = ServiceHealthSeverity::Ok;
        let mut storage_msg = String::new();
        let mut diagnostics_msg = String::new();
        let mut policy_msg = String::new();
        let mut crash_recovery_msg = String::new();
        let mut protection_interruption_msg = String::new();
        for phase in &report.phases {
            let (bucket, msg_bucket) = match phase.phase {
                "topology" | "directory-acl" | "storage-open-state" | "storage-open-cache"
                | "migrations-state" | "migrations-cache" => (&mut storage, &mut storage_msg),
                "diagnostics-init-audit" | "diagnostics-init-logs" => {
                    (&mut diagnostics, &mut diagnostics_msg)
                }
                "integrity-verify" => (&mut policy, &mut policy_msg),
                "crash-recovery" => (&mut crash_recovery, &mut crash_recovery_msg),
                crate::bootstrap::phases::PROTECTION_INTERRUPTION => (
                    &mut protection_interruption,
                    &mut protection_interruption_msg,
                ),
                _ => continue,
            };
            if phase.severity > *bucket {
                *bucket = phase.severity;
                *msg_bucket = format!("{}: {}", phase.phase, phase.message);
            }
        }
        self.record(
            HealthComponent::Storage,
            storage,
            default_msg(&storage_msg, "storage healthy"),
        );
        self.record(
            HealthComponent::Diagnostics,
            diagnostics,
            default_msg(&diagnostics_msg, "diagnostics healthy"),
        );
        self.record(
            HealthComponent::Policy,
            policy,
            default_msg(&policy_msg, "policy phase healthy"),
        );
        // Loading the policy must not erase an independent recovery verdict.
        self.record_as(
            "bootstrap-crash-recovery",
            HealthComponent::Policy,
            crash_recovery,
            default_msg(&crash_recovery_msg, "policy phase healthy"),
        );
        self.record_as(
            "bootstrap-protection-interruption",
            HealthComponent::Policy,
            protection_interruption,
            default_msg(&protection_interruption_msg, "policy phase healthy"),
        );
    }

    /// Record the policy-loader outcome. Updates `policy_state` and
    /// `current_revision` regardless of the policy component severity
    /// (`NoState` is not a Blocking error, so the policy component
    /// stays at Ok — but the policy_state still flips to NoState).
    pub fn record_policy(&self, outcome: &PolicyLoadResult) {
        let now = (self.clock)();
        if let Ok(mut inner) = self.inner.lock() {
            inner.policy_state = outcome.to_policy_state();
            inner.current_revision = outcome.current_revision().cloned();
            let (severity, msg) = match outcome {
                PolicyLoadResult::ActiveLoaded(s) => (
                    ServiceHealthSeverity::Ok,
                    format!("active revision loaded: {}", s.revision_id),
                ),
                PolicyLoadResult::IntegrityFailureReported(details) => (
                    ServiceHealthSeverity::Warning,
                    format!("integrity failure reported: {details}"),
                ),
                PolicyLoadResult::NoActiveRevision => (
                    ServiceHealthSeverity::Ok,
                    NO_ACTIVE_BASELINE_AT_STARTUP.to_string(),
                ),
                PolicyLoadResult::RecoveryRequired(msg) => (
                    ServiceHealthSeverity::Blocking,
                    format!("recovery required: {msg}"),
                ),
                PolicyLoadResult::StorageError(msg) => (
                    ServiceHealthSeverity::Blocking,
                    format!("policy storage error: {msg}"),
                ),
            };
            inner.components.insert(
                HealthComponent::Policy,
                HealthComponentSnapshot {
                    component: HealthComponent::Policy,
                    severity,
                    message: msg,
                    updated_at_epoch_secs: now,
                },
            );
        }
    }

    // ── Snapshot ─────────────────────────────────────────────────────────

    /// Build a fresh snapshot from the current component table. Cheap
    /// — O(N) over component count.
    pub fn snapshot(&self) -> ServiceSnapshot {
        let now = (self.clock)();
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return self.poisoned_snapshot(now),
        };
        let mut by_component: BTreeMap<HealthComponent, HealthComponentSnapshot> =
            inner.components.clone();
        // A named voice shows only when it is worse than what is already said:
        // on a tie the unnamed slot keeps its message and timestamp.
        for ((component, _), voice) in &inner.sourced {
            match by_component.get(component) {
                Some(current) if current.severity >= voice.severity => {}
                _ => {
                    by_component.insert(*component, voice.clone());
                }
            }
        }
        let components: Vec<HealthComponentSnapshot> = by_component.into_values().collect();
        let worst = components
            .iter()
            .map(|c| c.severity)
            .max()
            .unwrap_or(ServiceHealthSeverity::Unknown);
        let derived_state = match worst {
            ServiceHealthSeverity::Ok | ServiceHealthSeverity::Warning => {
                ServiceRuntimeState::Running
            }
            ServiceHealthSeverity::Degraded => ServiceRuntimeState::Degraded,
            ServiceHealthSeverity::Blocking => ServiceRuntimeState::RecoveryRequired,
            ServiceHealthSeverity::Unknown => ServiceRuntimeState::Starting,
        };
        let state = inner.lifecycle_override.unwrap_or(derived_state);
        let stale = components
            .iter()
            .any(|c| c.updated_at_epoch_secs + inner.stale_after_secs < now);
        ServiceSnapshot {
            state,
            worst_severity: worst,
            components,
            current_revision: inner.current_revision.clone(),
            policy_state: inner.policy_state,
            snapshot_refreshed_at_epoch_secs: now,
            stale,
        }
    }

    fn poisoned_snapshot(&self, now: u64) -> ServiceSnapshot {
        ServiceSnapshot {
            state: ServiceRuntimeState::RecoveryRequired,
            worst_severity: ServiceHealthSeverity::Blocking,
            components: Vec::new(),
            current_revision: None,
            policy_state: ServicePolicyState::RecoveryRequired,
            snapshot_refreshed_at_epoch_secs: now,
            stale: true,
        }
    }
}

impl Default for HealthAggregator {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthReporter for HealthAggregator {
    fn current_state(&self) -> ServiceRuntimeState {
        self.snapshot().state
    }
    fn worst_severity(&self) -> ServiceHealthSeverity {
        self.snapshot().worst_severity
    }
    fn components(&self) -> Vec<(&'static str, ServiceHealthSeverity, String)> {
        self.snapshot()
            .components
            .into_iter()
            .map(|c| (c.component.slug(), c.severity, c.message))
            .collect()
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn default_msg(real: &str, fallback: &'static str) -> String {
    if real.is_empty() {
        fallback.to_string()
    } else {
        real.to_string()
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managers::BootstrapPhaseStatus;

    fn phase(slug: &'static str, severity: ServiceHealthSeverity) -> BootstrapPhaseStatus {
        BootstrapPhaseStatus {
            phase: slug,
            severity,
            message: "test".into(),
        }
    }

    #[test]
    fn fresh_aggregator_reports_starting_state() {
        let agg = HealthAggregator::new();
        let snap = agg.snapshot();
        assert_eq!(snap.state, ServiceRuntimeState::Starting);
        // Worst severity is Unknown because no component has reported
        // anything yet.
        assert_eq!(snap.worst_severity, ServiceHealthSeverity::Unknown);
    }

    #[test]
    fn a_seed_fills_a_gap_but_never_overwrites_a_verdict() {
        // Startup seeded `Ok "task spawned"` unconditionally, so a bootstrap
        // `Degraded` on Diagnostics — the one component nothing writes again —
        // was lost for the lifetime of the service.
        let agg = HealthAggregator::new();
        agg.record(
            HealthComponent::Diagnostics,
            ServiceHealthSeverity::Degraded,
            "log directory not writable",
        );
        agg.record_initial(
            HealthComponent::Diagnostics,
            ServiceHealthSeverity::Ok,
            "task spawned",
        );
        agg.record_initial(
            HealthComponent::Ipc,
            ServiceHealthSeverity::Ok,
            "task spawned",
        );
        let snap = agg.snapshot();
        let diagnostics = snap
            .components
            .iter()
            .find(|c| c.component == HealthComponent::Diagnostics)
            .expect("diagnostics component");
        assert_eq!(diagnostics.severity, ServiceHealthSeverity::Degraded);
        assert_eq!(diagnostics.message, "log directory not writable");
        let ipc = snap
            .components
            .iter()
            .find(|c| c.component == HealthComponent::Ipc)
            .expect("ipc component");
        assert_eq!(ipc.severity, ServiceHealthSeverity::Ok, "a gap is filled");
    }

    #[test]
    fn worst_severity_is_max_across_components() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        agg.record(
            HealthComponent::Diagnostics,
            ServiceHealthSeverity::Warning,
            "ok-warn",
        );
        agg.record(
            HealthComponent::Ipc,
            ServiceHealthSeverity::Degraded,
            "ipc degraded",
        );
        let snap = agg.snapshot();
        assert_eq!(snap.worst_severity, ServiceHealthSeverity::Degraded);
        assert_eq!(snap.state, ServiceRuntimeState::Degraded);
    }

    #[test]
    fn blocking_severity_maps_to_recovery_required() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record(
            HealthComponent::Storage,
            ServiceHealthSeverity::Blocking,
            "state DB unavailable",
        );
        let snap = agg.snapshot();
        assert_eq!(snap.state, ServiceRuntimeState::RecoveryRequired);
    }

    #[test]
    fn lifecycle_override_takes_precedence() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        // No override -> Running.
        assert_eq!(agg.snapshot().state, ServiceRuntimeState::Running);
        // Stopping override should win even though components are Ok.
        agg.mark_stopping();
        assert_eq!(agg.snapshot().state, ServiceRuntimeState::Stopping);
        // Stopped override holds.
        agg.mark_stopped();
        assert_eq!(agg.snapshot().state, ServiceRuntimeState::Stopped);
    }

    #[test]
    fn record_bootstrap_buckets_phases_into_components() {
        let agg = HealthAggregator::new();
        let report = BootstrapReport {
            phases: vec![
                phase("topology", ServiceHealthSeverity::Ok),
                phase("storage-open-state", ServiceHealthSeverity::Ok),
                phase("storage-open-cache", ServiceHealthSeverity::Warning),
                phase("diagnostics-init-audit", ServiceHealthSeverity::Ok),
                phase("diagnostics-init-logs", ServiceHealthSeverity::Degraded),
                phase("integrity-verify", ServiceHealthSeverity::Ok),
            ],
            worst_severity: ServiceHealthSeverity::Degraded,
            blocking: false,
        };
        agg.record_bootstrap(&report);
        agg.clear_lifecycle_override();
        let snap = agg.snapshot();
        let by: BTreeMap<HealthComponent, ServiceHealthSeverity> = snap
            .components
            .iter()
            .map(|c| (c.component, c.severity))
            .collect();
        assert_eq!(
            by[&HealthComponent::Storage],
            ServiceHealthSeverity::Warning
        );
        assert_eq!(
            by[&HealthComponent::Diagnostics],
            ServiceHealthSeverity::Degraded
        );
        assert_eq!(by[&HealthComponent::Policy], ServiceHealthSeverity::Ok);
        // Storage Warning + Diagnostics Degraded → Degraded overall.
        assert_eq!(snap.state, ServiceRuntimeState::Degraded);
    }

    #[test]
    fn loading_policy_does_not_erase_pending_or_blocking_crash_recovery() {
        let loaded = PolicyLoadResult::ActiveLoaded(crate::state::ActiveRevisionState {
            revision_id: "committed".into(),
            provenance: "gui-edit".into(),
            rule_count: 1,
            behavior_mode: "prefer-primary".into(),
            content_hash_hex: "verified-hash".into(),
            activated_at_iso: "2026-01-01T00:00:00Z".into(),
        });
        for severity in [
            ServiceHealthSeverity::Warning,
            ServiceHealthSeverity::Blocking,
        ] {
            for outcome in [&PolicyLoadResult::NoActiveRevision, &loaded] {
                let agg = HealthAggregator::new();
                let report = BootstrapReport {
                    phases: vec![phase("crash-recovery", severity)],
                    worst_severity: severity,
                    blocking: severity == ServiceHealthSeverity::Blocking,
                };
                agg.record_bootstrap(&report);
                agg.record_policy(outcome);
                let snapshot = agg.snapshot();
                let policy = snapshot
                    .components
                    .iter()
                    .find(|component| component.component == HealthComponent::Policy)
                    .expect("policy component");
                assert_eq!(policy.severity, severity);
                assert!(policy.message.contains("crash-recovery"));

                agg.record_policy(&PolicyLoadResult::StorageError(
                    "unreadable policy DB".into(),
                ));
                let snapshot = agg.snapshot();
                let policy = snapshot
                    .components
                    .iter()
                    .find(|component| component.component == HealthComponent::Policy)
                    .expect("policy component");
                assert_eq!(policy.severity, ServiceHealthSeverity::Blocking);
                assert!(policy.message.contains("unreadable policy DB"));
            }
        }
    }

    #[test]
    fn clearing_the_apply_marker_warning_keeps_an_independent_protection_interruption() {
        let agg = HealthAggregator::new();
        let mut report = BootstrapReport::default();
        report.warn(
            crate::bootstrap::phases::CRASH_RECOVERY,
            "pending apply marker",
        );
        report.warn(
            crate::bootstrap::phases::PROTECTION_INTERRUPTION,
            "unexpected service stop",
        );
        agg.record_bootstrap(&report);
        agg.record_policy(&PolicyLoadResult::NoActiveRevision);
        agg.clear_as("bootstrap-crash-recovery", HealthComponent::Policy);
        let snapshot = agg.snapshot();
        let policy = snapshot
            .components
            .iter()
            .find(|component| component.component == HealthComponent::Policy)
            .expect("policy component");
        assert_eq!(policy.severity, ServiceHealthSeverity::Warning);
        assert!(policy.message.contains("unexpected service stop"));

        agg.record_as(
            "independent-integrity",
            HealthComponent::Policy,
            ServiceHealthSeverity::Blocking,
            "integrity failure",
        );
        agg.clear_as("bootstrap-protection-interruption", HealthComponent::Policy);
        let snapshot = agg.snapshot();
        let policy = snapshot
            .components
            .iter()
            .find(|component| component.component == HealthComponent::Policy)
            .expect("policy component");
        assert_eq!(policy.severity, ServiceHealthSeverity::Blocking);
        assert_eq!(policy.message, "integrity failure");
        agg.clear_as("independent-integrity", HealthComponent::Policy);
        let snapshot = agg.snapshot();
        let policy = snapshot
            .components
            .iter()
            .find(|component| component.component == HealthComponent::Policy)
            .expect("policy component");
        assert_eq!(policy.severity, ServiceHealthSeverity::Ok);
    }

    #[test]
    fn record_policy_no_active_keeps_policy_state_no_state() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record_policy(&PolicyLoadResult::NoActiveRevision);
        let snap = agg.snapshot();
        assert_eq!(snap.policy_state, ServicePolicyState::NoState);
        assert!(snap.current_revision.is_none());
    }

    #[test]
    fn record_policy_integrity_report_warns_without_blocking() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record_policy(&PolicyLoadResult::IntegrityFailureReported(
            "active revision signature mismatch".into(),
        ));
        let snap = agg.snapshot();
        assert_eq!(snap.policy_state, ServicePolicyState::ActiveInvalid);
        assert_ne!(snap.state, ServiceRuntimeState::RecoveryRequired);
        assert!(snap.current_revision.is_none());
        let policy = snap
            .components
            .iter()
            .find(|c| c.component == HealthComponent::Policy)
            .unwrap();
        assert_eq!(policy.severity, ServiceHealthSeverity::Warning);
    }

    #[test]
    fn record_policy_recovery_required_blocks() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record_policy(&PolicyLoadResult::RecoveryRequired("no LKG".into()));
        let snap = agg.snapshot();
        assert_eq!(snap.state, ServiceRuntimeState::RecoveryRequired);
        assert_eq!(snap.policy_state, ServicePolicyState::RecoveryRequired);
    }

    /// A component silent past the threshold is flagged, and one heard within
    /// it is not, whatever the machine's own clock does meanwhile: a guest
    /// whose clock stands still and then jumps failed the sleep-based test.
    #[test]
    fn stale_marker_flips_when_component_is_old() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let now = Arc::new(AtomicU64::new(1_000));
        let clock = Arc::clone(&now);
        let agg = HealthAggregator::new().with_clock(move || clock.load(Ordering::SeqCst));
        agg.clear_lifecycle_override();
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        now.store(1_030, Ordering::SeqCst);
        assert!(!agg.snapshot().stale, "at the threshold it is still fresh");
        now.store(1_031, Ordering::SeqCst);
        let snap = agg.snapshot();
        assert!(
            snap.stale,
            "expected stale=true for old component: {snap:?}"
        );
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        assert!(!agg.snapshot().stale, "a fresh record clears it");
    }

    #[test]
    fn snapshot_components_are_sorted_for_stable_diffs() {
        let agg = HealthAggregator::new();
        agg.record(HealthComponent::Ipc, ServiceHealthSeverity::Ok, "ok");
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        agg.record(HealthComponent::Adapters, ServiceHealthSeverity::Ok, "ok");
        let snap = agg.snapshot();
        let order: Vec<HealthComponent> = snap.components.iter().map(|c| c.component).collect();
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(order, sorted);
    }

    #[test]
    fn audit_unavailable_blocks_overall_severity_to_blocking() {
        // Diagnostics Blocking → snapshot reports RecoveryRequired even
        // when storage and policy are both Ok: the IPC layer refuses
        // mutating ops when the snapshot reports Blocking.
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        agg.record(HealthComponent::Policy, ServiceHealthSeverity::Ok, "ok");
        agg.record(
            HealthComponent::Diagnostics,
            ServiceHealthSeverity::Blocking,
            "audit dir unwritable",
        );
        let snap = agg.snapshot();
        assert_eq!(snap.worst_severity, ServiceHealthSeverity::Blocking);
        assert_eq!(snap.state, ServiceRuntimeState::RecoveryRequired);
    }

    /// The watchdog reads the adapter monitor's own beat: a louder named
    /// voice that went quiet a minute ago is not the monitor going quiet.
    #[test]
    fn the_writers_own_stamp_is_read_past_a_louder_voice() {
        let agg = HealthAggregator::new();
        agg.record(HealthComponent::Adapters, ServiceHealthSeverity::Ok, "tick");
        agg.record_as(
            "dns-upstream",
            HealthComponent::Adapters,
            ServiceHealthSeverity::Degraded,
            "upstream",
        );
        let own = agg
            .recorded_at(HealthComponent::Adapters)
            .expect("recorded");
        agg.inner
            .lock()
            .expect("not poisoned")
            .sourced
            .get_mut(&(HealthComponent::Adapters, "dns-upstream"))
            .expect("voice")
            .updated_at_epoch_secs = own - 60;
        let shown = agg
            .snapshot()
            .components
            .iter()
            .find(|c| c.component == HealthComponent::Adapters)
            .map(|c| c.updated_at_epoch_secs)
            .expect("shown");
        assert_eq!(shown, own - 60);
        assert_eq!(agg.recorded_at(HealthComponent::Apply), None);
    }

    #[test]
    fn snapshot_is_pure_observation_not_mutation() {
        // snapshot() must not mutate state.
        let agg = HealthAggregator::new();
        agg.record(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        let s1 = agg.snapshot();
        let s2 = agg.snapshot();
        // Components / severities / policy_state stable across calls;
        // only `snapshot_refreshed_at_epoch_secs` may differ.
        assert_eq!(s1.components, s2.components);
        assert_eq!(s1.policy_state, s2.policy_state);
        assert_eq!(s1.worst_severity, s2.worst_severity);
    }

    fn severity_of(agg: &HealthAggregator, component: HealthComponent) -> ServiceHealthSeverity {
        agg.snapshot()
            .components
            .into_iter()
            .find(|c| c.component == component)
            .map(|c| c.severity)
            .expect("component present")
    }

    #[test]
    fn a_named_voice_degrades_a_component_and_clearing_it_restores_the_unnamed_verdict() {
        let agg = HealthAggregator::new();
        agg.record(HealthComponent::Apply, ServiceHealthSeverity::Ok, "applied");
        agg.record_as(
            "liveness",
            HealthComponent::Apply,
            ServiceHealthSeverity::Degraded,
            "resolver gone",
        );
        assert_eq!(
            severity_of(&agg, HealthComponent::Apply),
            ServiceHealthSeverity::Degraded
        );
        agg.clear_as("liveness", HealthComponent::Apply);
        assert_eq!(
            severity_of(&agg, HealthComponent::Apply),
            ServiceHealthSeverity::Ok
        );
    }

    #[test]
    fn a_named_voice_clearing_itself_cannot_erase_another_writers_verdict() {
        let agg = HealthAggregator::new();
        agg.record(
            HealthComponent::Apply,
            ServiceHealthSeverity::Degraded,
            "no filtering session",
        );
        agg.record_as(
            "apply-pass",
            HealthComponent::Apply,
            ServiceHealthSeverity::Degraded,
            "pass failed",
        );
        agg.clear_as("apply-pass", HealthComponent::Apply);
        let apply = agg
            .snapshot()
            .components
            .into_iter()
            .find(|c| c.component == HealthComponent::Apply)
            .expect("apply present");
        assert_eq!(apply.severity, ServiceHealthSeverity::Degraded);
        assert_eq!(apply.message, "no filtering session");
    }

    #[test]
    fn a_named_voice_alone_creates_the_component() {
        let agg = HealthAggregator::new();
        agg.clear_lifecycle_override();
        agg.record_as(
            "liveness",
            HealthComponent::BackgroundTasks,
            ServiceHealthSeverity::Degraded,
            "fcrdns gone",
        );
        let snap = agg.snapshot();
        assert_eq!(snap.worst_severity, ServiceHealthSeverity::Degraded);
        assert_eq!(snap.state, ServiceRuntimeState::Degraded);
    }
}
