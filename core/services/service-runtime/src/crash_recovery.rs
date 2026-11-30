//! Startup crash recovery, degraded modes, and safe-disable.
//!
//! ## Apply attempt markers
//!
//! Every policy apply is bracketed by a persisted [`ApplyAttemptMarker`]
//! that records the current [`ApplyPhase`]. If the service crashes mid-apply
//! the marker survives and the next startup can report the incomplete
//! operation without mistaking its phase for verified database or OS state.
//!
//! Marker persistence is abstracted behind [`ApplyMarkerStore`] so
//! production can wire a real file-backed store (`ProductionApplyMarkerStore`)
//! while tests use an in-memory fake.
//!
//! ## Recovery matrix
//!
//! [`RecoveryDecision`] is derived from [`StartupRecoveryState`] by
//! [`decide_recovery`]. The marker cannot select a rollback target: the active
//! pointer may have committed before the process died while clearing the marker.
//!
//! | Phase on startup | Audit available | Decision |
//! |---|---|---|
//! | no marker, or an unclean stop without one | any | `ProceedNormal` |
//! | any phase except FailedRequiresManualAction | yes | `AwaitReconciliation` |
//! | FailedRequiresManualAction | any | `RequireManualAction` |
//! | any marker | no | `RequireManualAction` (audit must succeed) |
//! | marker unreadable or storage unavailable at assessment | any | `RequireManualAction` |
//!
//! This early hook retains the marker and reports pending reconciliation. It
//! cannot verify or restore policy; normal startup enforcement must still run.
//! Retirement after verified reconciliation is not wired here. The marker is
//! single-slot, so a later apply may replace it with its own attempt.
//! Nothing in production writes `FailedRequiresManualAction` today; the phase
//! is read and honoured so a tool or a later release can set it.
//!
//! ## Safe disable
//!
//! [`SafeDisableRequest`] maps to a privileged
//! `IpcOperationClass::SafeDisable` IPC call. The recovery coordinator
//! validates the preconditions (audit available, apply layer reachable) and
//! emits an audit event before executing. If audit fails, the disable is
//! aborted — we never silently change routing state without a durable record.
//!
//! ## Degraded modes
//!
//! [`DegradedModeStatus`] aggregates which subsystems are unavailable and
//! derives per-operation allowances. The runtime loop reads this before
//! accepting IPC requests so that mutating operations are rejected when
//! the service is in an unsafe state.

// ── Apply attempt marker ──────────────────────────────────────────────────────

/// Phase of an in-progress policy apply attempt.
///
/// Written to the persisted marker before each state transition so that a
/// crash mid-apply can be diagnosed and the correct remediation taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyPhase {
    /// Resources being allocated and pre-conditions being verified.
    /// Rollback: nothing applied yet — safe to abort silently.
    Preparing,
    /// WFP/route changes being pushed to the platform layer.
    /// Rollback: full rollback required; system may be partially changed.
    Applying,
    /// Apply complete; verifying that the platform state matches the intended
    /// revision.
    /// Rollback: rollback only if verification fails.
    Verifying,
    /// Apply and verification succeeded.  Marker can be cleared.
    Applied,
    /// Verification failed; rollback has been requested but not yet started.
    RollbackRequired,
    /// Rollback is in progress.
    RollingBack,
    /// Rollback completed.  Verification of the rollback result pending.
    RollbackDone,
    /// Non-recoverable failure.  Manual operator action required.
    FailedRequiresManualAction,
}

impl ApplyPhase {
    /// Returns `true` if this phase indicates an incomplete apply that needs
    /// intervention (rollback, verify, or manual action).
    pub fn is_incomplete(&self) -> bool {
        !matches!(self, ApplyPhase::Applied)
    }

    /// Returns `true` if the phase calls for an automatic rollback attempt.
    pub fn needs_rollback(&self) -> bool {
        matches!(
            self,
            ApplyPhase::Applying | ApplyPhase::RollbackRequired | ApplyPhase::RollingBack
        )
    }

    /// Returns `true` if the phase requires verifying the actual platform
    /// state (not just trusting the marker).
    pub fn needs_verification(&self) -> bool {
        matches!(
            self,
            ApplyPhase::Verifying | ApplyPhase::Applied | ApplyPhase::RollbackDone
        )
    }
}

/// Persisted marker for an in-progress policy apply/rollback attempt.
///
/// Written atomically before each phase transition. If the service crashes,
/// the marker survives and [`StartupRecoveryCoordinator::assess`] reads it
/// on the next boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyAttemptMarker {
    /// UUID-like string identifying this specific apply attempt.
    pub attempt_id: String,
    /// The revision being applied (or being rolled back from).
    pub active_revision_id: String,
    /// Current phase at the time of the last write.
    pub phase: ApplyPhase,
    /// Wall-clock seconds when the attempt started.
    pub started_at_epoch_secs: u64,
    /// Wall-clock seconds of the most recent phase transition.
    pub last_step_at_epoch_secs: u64,
    /// What rollback target to use if recovery is needed.
    pub intended_rollback_to: Option<String>,
    /// IPC correlation ID that triggered this apply.
    pub correlation_id: String,
}

// ── Marker persistence abstraction ───────────────────────────────────────────

/// Abstraction over the persistent store for apply-attempt markers.
///
/// Production implements this against a file (`ProductionApplyMarkerStore`).
/// Tests inject a fake.
pub trait ApplyMarkerStore: Send + Sync {
    /// Read the most recent marker. Only a missing marker returns `Ok(None)`.
    fn read(&self) -> std::io::Result<Option<ApplyAttemptMarker>>;
    /// Persist `marker`, replacing any existing marker atomically.
    fn write(&self, marker: &ApplyAttemptMarker) -> Result<(), String>;
    /// Remove the marker (apply fully complete or manually cleared).
    fn clear(&self) -> Result<(), String>;
}

// ── Recovery audit sink ───────────────────────────────────────────────────────

/// Events emitted to the audit trail during the recovery flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryAuditRecord {
    RecoveryStarted {
        attempt_id: String,
        phase_found: String,
    },
    RollbackInitiated {
        attempt_id: String,
        target_revision: Option<String>,
    },
    RollbackCompleted {
        attempt_id: String,
    },
    /// A rollback was deferred; this record proves no rollback or marker clear.
    RollbackDeferred {
        attempt_id: String,
        reason: String,
    },
    VerificationPassed {
        attempt_id: String,
    },
    ManualActionRequired {
        attempt_id: String,
        reason: String,
    },
    SafeDisableExecuted {
        correlation_id: String,
        reason: String,
    },
    MarkerCleared {
        attempt_id: String,
    },
}

/// Write-only audit sink for recovery events. Must persist durably
/// *before* returning `Ok`. On `Err`, the recovery sequence aborts the
/// operation (never mutates state without an audit record).
pub trait RecoveryAuditSink: Send + Sync {
    fn emit(&self, record: RecoveryAuditRecord) -> Result<(), String>;
}

/// Swallows all events. Safe only in tests that do not care about audit.
pub struct NoopRecoveryAuditSink;

impl RecoveryAuditSink for NoopRecoveryAuditSink {
    fn emit(&self, _: RecoveryAuditRecord) -> Result<(), String> {
        Ok(())
    }
}

// ── Startup recovery state ────────────────────────────────────────────────────

/// What the startup recovery assessment found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupRecoveryState {
    /// No marker found and no sign of an unclean shutdown. Proceed normally.
    Clean,
    /// A marker exists for an in-progress apply or rollback. Recovery needed.
    PreviousApplyIncomplete { marker: ApplyAttemptMarker },
    /// Service was stopped without writing a clean-shutdown marker (power
    /// loss or hard kill). Marker is absent but shutdown was unclean.
    PreviousShutdownUnclean { last_known_epoch_secs: u64 },
    /// The marker is unreadable or storage is unavailable at assessment time.
    RecoveryRequired { reason: String },
    /// A previous recovery attempt left a
    /// `FailedRequiresManualAction` marker.
    ManualActionRequired { reason: String },
}

// ── Recovery decision ─────────────────────────────────────────────────────────

/// What the recovery sequence should do, derived by [`decide_recovery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryDecision {
    /// No action needed; start up normally.
    ProceedNormal,
    /// Preserve the marker until persisted policy and enforcement are verified.
    AwaitReconciliation { marker: ApplyAttemptMarker },
    /// Cannot recover automatically. Leave the service in
    /// `ManualActionRequired` state and surface the reason through
    /// health/GUI.
    RequireManualAction { reason: String },
}

/// Derive the recovery decision from the assessed startup state and the
/// availability of the audit sink.
///
/// No marker phase proves whether the database commit or OS apply completed.
/// In particular, Applying may survive a successful commit if clearing failed.
///
/// This is a pure function — no I/O, fully testable.
pub fn decide_recovery(state: &StartupRecoveryState, audit_available: bool) -> RecoveryDecision {
    match state {
        StartupRecoveryState::Clean => RecoveryDecision::ProceedNormal,

        StartupRecoveryState::PreviousShutdownUnclean { .. } => {
            // Unclean shutdown without a marker: the apply layer was not
            // mid-apply, so we can proceed after a health check that
            // verifies the actual routing state.
            RecoveryDecision::ProceedNormal
        }

        StartupRecoveryState::RecoveryRequired { reason } => {
            RecoveryDecision::RequireManualAction {
                reason: reason.clone(),
            }
        }

        StartupRecoveryState::ManualActionRequired { reason } => {
            RecoveryDecision::RequireManualAction {
                reason: reason.clone(),
            }
        }

        StartupRecoveryState::PreviousApplyIncomplete { marker } => {
            // Audit must be available for any mutating recovery action.
            if !audit_available {
                return RecoveryDecision::RequireManualAction {
                    reason: format!(
                        "cannot recover from phase {:?}: audit sink unavailable; \
                         manual operator action required",
                        marker.phase
                    ),
                };
            }

            match &marker.phase {
                // Non-recoverable — escalate.
                ApplyPhase::FailedRequiresManualAction => RecoveryDecision::RequireManualAction {
                    reason: format!(
                        "apply attempt {} left a FailedRequiresManualAction marker",
                        marker.attempt_id
                    ),
                },

                ApplyPhase::Preparing
                | ApplyPhase::Applying
                | ApplyPhase::Verifying
                | ApplyPhase::Applied
                | ApplyPhase::RollbackRequired
                | ApplyPhase::RollingBack
                | ApplyPhase::RollbackDone => RecoveryDecision::AwaitReconciliation {
                    marker: marker.clone(),
                },
            }
        }
    }
}

// ── Recovery execution result ─────────────────────────────────────────────────

/// Outcome of executing a [`RecoveryDecision`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryExecutionResult {
    /// Recovery completed; service can proceed to normal startup.
    Recovered,
    /// The marker is retained; no database or OS reconciliation was proved.
    ReconciliationPending,
    /// Manual action is required; service enters `ManualActionRequired`.
    ManualActionRequired { reason: String },
    /// Audit write failed; recovery aborted to preserve the audit chain.
    AuditWriteFailed { detail: String },
}

// ── Startup recovery coordinator ──────────────────────────────────────────────

/// Drives the startup recovery flow for one service boot.
///
/// Stateless after construction — each `assess`/`execute` call reads the
/// current state of the marker store.
pub struct StartupRecoveryCoordinator<M, A>
where
    M: ApplyMarkerStore,
    A: RecoveryAuditSink,
{
    marker_store: M,
    audit_sink: A,
}

impl<M, A> StartupRecoveryCoordinator<M, A>
where
    M: ApplyMarkerStore,
    A: RecoveryAuditSink,
{
    pub fn new(marker_store: M, audit_sink: A) -> Self {
        Self {
            marker_store,
            audit_sink,
        }
    }

    /// Read the persisted marker and classify the startup situation.
    pub fn assess(&self) -> StartupRecoveryState {
        match self.marker_store.read() {
            Ok(None) => StartupRecoveryState::Clean,
            Err(error) => StartupRecoveryState::RecoveryRequired {
                reason: format!("cannot read apply marker: {error}"),
            },
            Ok(Some(marker)) => match &marker.phase {
                ApplyPhase::FailedRequiresManualAction => {
                    StartupRecoveryState::ManualActionRequired {
                        reason: format!(
                            "apply attempt {} left a FailedRequiresManualAction marker",
                            marker.attempt_id
                        ),
                    }
                }
                _ => StartupRecoveryState::PreviousApplyIncomplete { marker },
            },
        }
    }

    /// Execute the given decision. Returns the outcome without panicking —
    /// the caller must handle every variant.
    pub fn execute(&self, decision: RecoveryDecision) -> RecoveryExecutionResult {
        match decision {
            RecoveryDecision::ProceedNormal => RecoveryExecutionResult::Recovered,

            RecoveryDecision::RequireManualAction { reason } => {
                // Best effort: when the audit is the reason, this fails too, and
                // the start is blocked either way.
                let attempt_id = match self.marker_store.read() {
                    Ok(Some(marker)) => marker.attempt_id,
                    Ok(None) => "none".to_owned(),
                    Err(_) => "unknown".to_owned(),
                };
                let _ = self
                    .audit_sink
                    .emit(RecoveryAuditRecord::ManualActionRequired {
                        attempt_id,
                        reason: reason.clone(),
                    });
                RecoveryExecutionResult::ManualActionRequired { reason }
            }

            RecoveryDecision::AwaitReconciliation { marker } => {
                if let Err(e) = self.audit_sink.emit(RecoveryAuditRecord::RecoveryStarted {
                    attempt_id: marker.attempt_id,
                    phase_found: format!("{:?}", marker.phase),
                }) {
                    return RecoveryExecutionResult::AuditWriteFailed { detail: e };
                }
                RecoveryExecutionResult::ReconciliationPending
            }
        }
    }
}

// ── Safe disable ──────────────────────────────────────────────────────────────

/// A request to enter "safe disable" mode — suspending all product routing
/// impact and restoring the system's default routing behaviour.
///
/// Only accepted via `IpcOperationClass::SafeDisable` with a confirmation
/// token. The coordinator validates preconditions and emits an audit event
/// before applying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeDisableRequest {
    /// IPC correlation ID.
    pub correlation_id: String,
    /// Human-readable reason (stored in the audit record).
    pub reason: String,
    /// Confirmation token issued by the IPC dry-run flow.
    pub confirm_token: String,
}

/// Outcome of a safe-disable attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafeDisableOutcome {
    /// Product impact suspended; routing restored to system default.
    Disabled { disabled_at_epoch_secs: u64 },
    /// Service was already in safe-disable mode.
    AlreadyDisabled,
    /// Audit write failed; disable aborted to preserve the audit chain.
    AuditWriteFailed { detail: String },
    /// Apply layer is unavailable; cannot restore routing safely.
    ApplyLayerUnavailable,
    /// Missing or invalid confirmation token.
    ConfirmationRequired,
}

/// Gate a safe-disable request: check the confirmation token, refuse when the
/// caller reports no reachable apply layer, and record the intent in the audit
/// trail. Suspending enforcement itself is the caller's job — `Disabled` means
/// "cleared to proceed", not "enforcement is down" — so the audit line is
/// written before anything is torn down and never after a silent failure.
pub fn execute_safe_disable(
    request: &SafeDisableRequest,
    expected_token: &str,
    apply_available: bool,
    audit_sink: &dyn RecoveryAuditSink,
    now_secs: u64,
) -> SafeDisableOutcome {
    if request.confirm_token != expected_token {
        return SafeDisableOutcome::ConfirmationRequired;
    }
    if !apply_available {
        return SafeDisableOutcome::ApplyLayerUnavailable;
    }
    if let Err(e) = audit_sink.emit(RecoveryAuditRecord::SafeDisableExecuted {
        correlation_id: request.correlation_id.clone(),
        reason: request.reason.clone(),
    }) {
        return SafeDisableOutcome::AuditWriteFailed { detail: e };
    }
    SafeDisableOutcome::Disabled {
        disabled_at_epoch_secs: now_secs,
    }
}

// ── Degraded mode status ──────────────────────────────────────────────────────

/// One active degradation dimension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DegradedMode {
    StorageDegraded { detail: String },
    AuditUnavailable { detail: String },
    PolicyRecoveryRequired { detail: String },
    ApplyLayerUnavailable { detail: String },
    IpcDegraded { detail: String },
}

/// Aggregated degraded-mode status for the running service.
///
/// The runtime loop reads this before dispatching IPC requests.
#[derive(Clone, Debug, Default)]
pub struct DegradedModeStatus {
    pub active_modes: Vec<DegradedMode>,
}

impl DegradedModeStatus {
    pub fn is_healthy(&self) -> bool {
        self.active_modes.is_empty()
    }

    /// Read-only status queries are allowed in most degraded states.
    /// Only `IpcDegraded` blocks even reads.
    pub fn allows_read_only_ipc(&self) -> bool {
        !self
            .active_modes
            .iter()
            .any(|m| matches!(m, DegradedMode::IpcDegraded { .. }))
    }

    /// Mutating apply operations require storage, audit, and apply layer.
    pub fn allows_apply_operations(&self) -> bool {
        !self.active_modes.iter().any(|m| {
            matches!(
                m,
                DegradedMode::StorageDegraded { .. }
                    | DegradedMode::AuditUnavailable { .. }
                    | DegradedMode::ApplyLayerUnavailable { .. }
                    | DegradedMode::PolicyRecoveryRequired { .. }
            )
        })
    }

    /// Audit writes require the audit subsystem specifically.
    pub fn allows_audit_write(&self) -> bool {
        !self
            .active_modes
            .iter()
            .any(|m| matches!(m, DegradedMode::AuditUnavailable { .. }))
    }

    pub fn add(&mut self, mode: DegradedMode) {
        self.active_modes.push(mode);
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // ── Test scaffolding ──────────────────────────────────────────────────

    struct FakeMarkerStore {
        marker: Mutex<Option<ApplyAttemptMarker>>,
    }

    impl FakeMarkerStore {
        fn empty() -> Self {
            Self {
                marker: Mutex::new(None),
            }
        }
        fn with(marker: ApplyAttemptMarker) -> Self {
            Self {
                marker: Mutex::new(Some(marker)),
            }
        }
    }

    impl ApplyMarkerStore for FakeMarkerStore {
        fn read(&self) -> std::io::Result<Option<ApplyAttemptMarker>> {
            Ok(self.marker.lock().unwrap().clone())
        }
        fn write(&self, m: &ApplyAttemptMarker) -> Result<(), String> {
            *self.marker.lock().unwrap() = Some(m.clone());
            Ok(())
        }
        fn clear(&self) -> Result<(), String> {
            *self.marker.lock().unwrap() = None;
            Ok(())
        }
    }

    #[allow(dead_code)]
    struct FailingMarkerStore;

    /// A marker that is there to read and cannot be removed.
    struct StuckMarkerStore(ApplyAttemptMarker);

    impl ApplyMarkerStore for StuckMarkerStore {
        fn read(&self) -> std::io::Result<Option<ApplyAttemptMarker>> {
            Ok(Some(self.0.clone()))
        }
        fn write(&self, _: &ApplyAttemptMarker) -> Result<(), String> {
            Err("read-only".into())
        }
        fn clear(&self) -> Result<(), String> {
            Err("access denied".into())
        }
    }

    impl ApplyMarkerStore for FailingMarkerStore {
        fn read(&self) -> std::io::Result<Option<ApplyAttemptMarker>> {
            Ok(None)
        }
        fn write(&self, _: &ApplyAttemptMarker) -> Result<(), String> {
            Err("disk full".into())
        }
        fn clear(&self) -> Result<(), String> {
            Err("disk full".into())
        }
    }

    struct RecordingAuditSink {
        events: Mutex<Vec<RecoveryAuditRecord>>,
        fail: bool,
    }

    impl RecordingAuditSink {
        fn ok() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                fail: false,
            }
        }
        fn failing() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                fail: true,
            }
        }
        fn count(&self) -> usize {
            self.events.lock().unwrap().len()
        }
        fn records(&self) -> Vec<RecoveryAuditRecord> {
            self.events.lock().unwrap().clone()
        }
    }

    impl RecoveryAuditSink for RecordingAuditSink {
        fn emit(&self, record: RecoveryAuditRecord) -> Result<(), String> {
            if self.fail {
                return Err("audit write failed".into());
            }
            self.events.lock().unwrap().push(record);
            Ok(())
        }
    }

    fn marker(phase: ApplyPhase) -> ApplyAttemptMarker {
        ApplyAttemptMarker {
            attempt_id: "att-001".to_string(),
            active_revision_id: "rev-aaa".to_string(),
            phase,
            started_at_epoch_secs: 1000,
            last_step_at_epoch_secs: 1001,
            intended_rollback_to: Some("rev-lkg".to_string()),
            correlation_id: "corr-001".to_string(),
        }
    }

    fn coord<S: ApplyMarkerStore>(
        store: S,
        audit: RecordingAuditSink,
    ) -> StartupRecoveryCoordinator<S, RecordingAuditSink> {
        StartupRecoveryCoordinator::new(store, audit)
    }

    // ── Cases ─────────────────────────────────────────────────────────────

    #[test]
    fn clean_startup_proceeds_normal() {
        let c = coord(FakeMarkerStore::empty(), RecordingAuditSink::ok());
        assert_eq!(c.assess(), StartupRecoveryState::Clean);
        let decision = decide_recovery(&StartupRecoveryState::Clean, true);
        assert_eq!(decision, RecoveryDecision::ProceedNormal);
        assert_eq!(c.execute(decision), RecoveryExecutionResult::Recovered);
    }

    #[test]
    fn a_marker_without_verified_commit_state_is_retained_not_reported_as_recovered() {
        for phase in [
            ApplyPhase::Preparing,
            ApplyPhase::Applying,
            ApplyPhase::Verifying,
            ApplyPhase::Applied,
            ApplyPhase::RollbackRequired,
            ApplyPhase::RollingBack,
            ApplyPhase::RollbackDone,
        ] {
            let pending = marker(phase);
            let c = coord(
                FakeMarkerStore::with(pending.clone()),
                RecordingAuditSink::ok(),
            );
            let result = c.execute(decide_recovery(&c.assess(), true));
            assert_eq!(
                c.marker_store.read().expect("read marker"),
                Some(pending),
                "a phase alone cannot distinguish a crash before commit from a crash after commit"
            );
            assert!(
                matches!(result, RecoveryExecutionResult::ReconciliationPending),
                "no database or OS verification has run: {result:?}"
            );
            assert!(!c.audit_sink.records().iter().any(|record| matches!(
                record,
                RecoveryAuditRecord::RollbackInitiated { .. }
                    | RecoveryAuditRecord::VerificationPassed { .. }
                    | RecoveryAuditRecord::RollbackCompleted { .. }
                    | RecoveryAuditRecord::MarkerCleared { .. }
            )));
        }
    }

    #[test]
    fn reconciliation_is_audited_without_claiming_policy_recovery() {
        let c = coord(
            FakeMarkerStore::with(marker(ApplyPhase::Applying)),
            RecordingAuditSink::ok(),
        );
        let decision = decide_recovery(&c.assess(), true);
        let _ = c.execute(decision);

        let records = c.audit_sink.records();
        assert!(
            records.iter().any(
                |r| matches!(r, RecoveryAuditRecord::RecoveryStarted { attempt_id, phase_found }
                    if attempt_id == "att-001" && phase_found == "Applying")
            ),
            "the pending attempt and its phase must remain identifiable",
        );
        assert!(
            !records
                .iter()
                .any(|r| matches!(r, RecoveryAuditRecord::RollbackCompleted { .. })),
            "nothing rolled back, so nothing may claim it completed: {records:?}",
        );
    }

    #[test]
    fn a_read_only_marker_is_retained_while_reconciliation_is_pending() {
        for phase in [
            ApplyPhase::Applying,
            ApplyPhase::Applied,
            ApplyPhase::Verifying,
        ] {
            let pending = marker(phase);
            let c = coord(StuckMarkerStore(pending.clone()), RecordingAuditSink::ok());
            assert_eq!(
                c.execute(decide_recovery(&c.assess(), true)),
                RecoveryExecutionResult::ReconciliationPending
            );
            assert_eq!(c.marker_store.read().expect("read marker"), Some(pending));
        }
    }

    #[test]
    fn audit_unavailable_blocks_recovery_and_requires_manual_action() {
        let state = StartupRecoveryState::PreviousApplyIncomplete {
            marker: marker(ApplyPhase::Applying),
        };
        let decision = decide_recovery(&state, false /* audit unavailable */);
        assert!(
            matches!(decision, RecoveryDecision::RequireManualAction { .. }),
            "audit unavailable must block any mutating recovery"
        );
    }

    #[test]
    fn a_first_apply_can_await_reconciliation_without_a_rollback_target() {
        let mut first = marker(ApplyPhase::Applying);
        first.intended_rollback_to = None;
        let c = coord(
            FakeMarkerStore::with(first.clone()),
            RecordingAuditSink::ok(),
        );
        let decision = decide_recovery(&c.assess(), true);
        assert_eq!(
            c.execute(decision),
            RecoveryExecutionResult::ReconciliationPending
        );
        assert_eq!(
            c.marker_store.read().expect("read marker"),
            Some(first),
            "the absence of a previous revision does not prove reconciliation"
        );
    }

    #[test]
    fn failed_marker_always_requires_manual_action() {
        let c = coord(
            FakeMarkerStore::with(marker(ApplyPhase::FailedRequiresManualAction)),
            RecordingAuditSink::ok(),
        );
        let state = c.assess();
        assert!(matches!(
            state,
            StartupRecoveryState::ManualActionRequired { .. }
        ));
        let decision = decide_recovery(&state, true);
        assert!(matches!(
            decision,
            RecoveryDecision::RequireManualAction { .. }
        ));
    }

    #[test]
    fn a_decision_to_hold_the_start_leaves_a_record_naming_the_attempt() {
        let c = coord(
            FakeMarkerStore::with(marker(ApplyPhase::FailedRequiresManualAction)),
            RecordingAuditSink::ok(),
        );
        let decision = decide_recovery(&c.assess(), true);
        let result = c.execute(decision);
        assert!(matches!(
            result,
            RecoveryExecutionResult::ManualActionRequired { .. }
        ));
        assert!(
            c.audit_sink.records().iter().any(|r| matches!(
                r,
                RecoveryAuditRecord::ManualActionRequired { attempt_id, .. } if attempt_id == "att-001"
            )),
            "a blocked start without a trail entry cannot be explained afterwards",
        );
    }

    #[test]
    fn audit_failure_keeps_marker_when_reconciliation_is_pending() {
        let c = StartupRecoveryCoordinator::new(
            FakeMarkerStore::with(marker(ApplyPhase::Applying)),
            RecordingAuditSink::failing(),
        );
        let state = c.assess();
        let decision = decide_recovery(&state, true);
        let result = c.execute(decision);
        assert!(
            matches!(result, RecoveryExecutionResult::AuditWriteFailed { .. }),
            "audit failure must retain pending recovery: {result:?}"
        );
        // Marker MUST NOT be cleared when the audit write fails.
        assert!(
            c.marker_store.read().expect("read marker").is_some(),
            "marker must remain when audit write fails"
        );
    }

    #[test]
    fn applied_phase_is_not_incomplete() {
        assert!(!ApplyPhase::Applied.is_incomplete());
        for phase in [
            ApplyPhase::Preparing,
            ApplyPhase::Applying,
            ApplyPhase::Verifying,
            ApplyPhase::RollbackRequired,
            ApplyPhase::RollingBack,
            ApplyPhase::RollbackDone,
            ApplyPhase::FailedRequiresManualAction,
        ] {
            assert!(phase.is_incomplete(), "{phase:?} should be incomplete");
        }
    }

    #[test]
    fn safe_disable_requires_confirmation_token() {
        let req = SafeDisableRequest {
            correlation_id: "req-1".into(),
            reason: "user request".into(),
            confirm_token: "wrong-token".into(),
        };
        let result = execute_safe_disable(&req, "correct-token", true, &NoopRecoveryAuditSink, 0);
        assert_eq!(result, SafeDisableOutcome::ConfirmationRequired);
    }

    #[test]
    fn safe_disable_emits_audit_event_and_succeeds() {
        let audit = RecordingAuditSink::ok();
        let req = SafeDisableRequest {
            correlation_id: "req-2".into(),
            reason: "test disable".into(),
            confirm_token: "tok".into(),
        };
        let result = execute_safe_disable(&req, "tok", true, &audit, 5000);
        assert_eq!(
            result,
            SafeDisableOutcome::Disabled {
                disabled_at_epoch_secs: 5000
            }
        );
        assert_eq!(audit.count(), 1, "one audit event emitted");
    }

    #[test]
    fn safe_disable_aborts_when_apply_layer_unavailable() {
        let req = SafeDisableRequest {
            correlation_id: "req-3".into(),
            reason: "test".into(),
            confirm_token: "tok".into(),
        };
        let result = execute_safe_disable(
            &req,
            "tok",
            false, /* unavailable */
            &NoopRecoveryAuditSink,
            0,
        );
        assert_eq!(result, SafeDisableOutcome::ApplyLayerUnavailable);
    }

    #[test]
    fn safe_disable_aborts_when_audit_write_fails() {
        let audit = RecordingAuditSink::failing();
        let req = SafeDisableRequest {
            correlation_id: "req-4".into(),
            reason: "test".into(),
            confirm_token: "tok".into(),
        };
        let result = execute_safe_disable(&req, "tok", true, &audit, 0);
        assert!(matches!(
            result,
            SafeDisableOutcome::AuditWriteFailed { .. }
        ));
    }

    #[test]
    fn degraded_mode_restricts_operations_correctly() {
        let mut status = DegradedModeStatus::default();
        assert!(status.is_healthy());
        assert!(status.allows_apply_operations());
        assert!(status.allows_read_only_ipc());

        status.add(DegradedMode::AuditUnavailable {
            detail: "log dir missing".into(),
        });
        assert!(
            !status.allows_apply_operations(),
            "audit unavailable blocks apply"
        );
        assert!(status.allows_read_only_ipc(), "read-only still allowed");
        assert!(!status.allows_audit_write());

        status.add(DegradedMode::IpcDegraded {
            detail: "pipe broken".into(),
        });
        assert!(
            !status.allows_read_only_ipc(),
            "IpcDegraded blocks reads too"
        );
    }
}
