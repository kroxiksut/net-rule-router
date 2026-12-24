//! production implementations for the
//! [`ActivationCoordinator`] dependency traits.
//!
//! Four trait impls land here:
//!
//! - [`ProductionIdGenerator`] — generates revision IDs / confirmation
//!   tokens / attempt IDs without pulling in the `uuid` crate (workspace
//!   policy). Format mirrors the audit event-id pattern:
//!   `<prefix>-<nanos:020>-<counter:08x>`.
//! - [`ProductionActivationAuditEmitter`] — wraps an `Arc<AuditWriter>`
//!   and maps each `ActivationAuditEvent` variant to the closest
//!   `AuditEventKind` + `ReasonCode`. The emitter swallows write errors
//!   via `tracing::error` rather than panic — the coordinator's flow
//!   does not branch on audit success today, but a future revision may
//!   tighten this once the audit-before-act invariant is extended to
//!   activation events.
//! - [`ProductionApplyMarkerStore`] — file-backed marker persistence
//!   (`%ProgramData%\NetRuleRouter\apply_marker.json`). Atomic write via
//!   `.tmp` + rename; matches the `app-shutdown.flag` pattern.
//!   Deliberately not a SQLite column to avoid a schema migration ahead
//!   of the integration tests.
//! - [`ProductionRulesApplyDispatcher`] — wraps a
//!   `PerSidApplyOrchestrator` and forwards `apply_for_sid` /
//!   `revert_for_sid` / `dry_run_for_sid` / `pre_flight_for_sid`. The
//!   orchestrator's existing per-SID APIs already produce the action
//!   plan / install / remove primitives the coordinator needs.

use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nrr_diagnostics::audit::writer::{AuditEventInput, AuditWriter};
use nrr_diagnostics::audit::{ActorKind, AuditEventKind, AuditEventResult};
use nrr_diagnostics::reason::review::APPROVED as REVIEW_APPROVED;
use nrr_diagnostics::reason::{apply as apply_reason, import, integrity, ReasonCode};
use nrr_diagnostics::sink::AuditSink;
use nrr_domain::revision::RevisionId;
use nrr_domain::rules_revision::RulesRevisionSource;
use serde_json::json;

use crate::activation_coordinator::{
    ActivationAuditEmitter, ActivationAuditEvent, ApplyDispatchContext, ApplyDispatchReceipt,
    ApplyDispatchReport, DispatchFailure, IdGenerator, ObservedApplyDispatch, PreFlightCategory,
    PreFlightWarning, RevisionRejectReason, RulesApplyDispatcher, ScopedDispatchReceipt,
    SidActionPlanSummary,
};
use crate::crash_recovery::{
    decide_recovery, ApplyAttemptMarker, ApplyMarkerStore, ApplyPhase, RecoveryAuditRecord,
    RecoveryAuditSink, RecoveryExecutionResult, StartupRecoveryCoordinator,
};

// ── Helpers ──────────────────────────────────────────────────────────────────

fn nanos_since_epoch() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn millis_since_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The audit payload of an event about `principal`'s rules. A user's event
/// names them under `sid`, the one field the audit reader scopes by; the
/// baseline is everyone's and names nobody.
/// [`payload_about`] naming the request that wrote it, when its id may go in
/// the trail.
fn payload_from(principal: &str, correlation_id: &str, mut payload: serde_json::Value) -> String {
    if let (Some(id), Some(map)) = (
        crate::production_ipc_audit::audit_correlation_id(correlation_id),
        payload.as_object_mut(),
    ) {
        map.insert("correlation_id".into(), id.into());
    }
    payload_about(principal, payload)
}

fn payload_about(principal: &str, mut payload: serde_json::Value) -> String {
    if let Some(map) = payload.as_object_mut() {
        if principal == nrr_storage::BASELINE_PRINCIPAL {
            map.insert("baseline".into(), serde_json::Value::Bool(true));
        } else {
            map.insert(
                "sid".into(),
                serde_json::Value::String(principal.to_owned()),
            );
        }
    }
    payload.to_string()
}

// ── ProductionIdGenerator ────────────────────────────────────────────────────

/// Generates revision/token/attempt ids without depending on the `uuid`
/// crate. Format: `<prefix>-<nanos:020>-<counter:08x>`. Collisions
/// require two ids generated within the same nanosecond on the same
/// counter — the `AtomicU64` saturates after `u64::MAX` ids, far beyond
/// any realistic service uptime.
pub struct ProductionIdGenerator {
    counter: AtomicU64,
}

impl ProductionIdGenerator {
    pub fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
        }
    }

    /// exposed `pub(crate)` so the new
    /// [`crate::production_per_sid_audit::ProductionPerSidApplyAudit`]
    /// sink can mint event ids consistently with the other audit
    /// emitters. Still private to the workspace; external callers
    /// should use whichever sink wraps it.
    pub(crate) fn next_suffix(&self) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        format!("{:020}-{:08x}", nanos_since_epoch(), n)
    }
}

impl Default for ProductionIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

/// 128 bits of randomness, hex-encoded.
///
/// A failed draw falls back to the clock-plus-counter suffix: worse, but a
/// mutation that cannot be confirmed at all is a worse outcome than a token
/// that is merely hard to guess, and the fallback is still single-use,
/// principal-scoped and short-lived.
fn random_token_suffix() -> String {
    let mut bytes = [0u8; 16];
    match getrandom::fill(&mut bytes) {
        Ok(()) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        Err(_) => format!("{:020}", nanos_since_epoch()),
    }
}

// Counter is `Mutex`-guarded; `lock().expect(...)` propagates poisoning — deliberate.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl IdGenerator for ProductionIdGenerator {
    fn new_revision_id(&self) -> RevisionId {
        // RevisionId carries a "rev-" prefix internally; from_prefixed_string
        // expects the full slug. We build it explicitly.
        let raw = format!("rev-{}", self.next_suffix());
        RevisionId::from_prefixed_string(raw)
            .expect("ProductionIdGenerator produces well-formed rev-* ids")
    }

    /// The confirmation token IS the authority for the confirm phase: whoever
    /// presents it commits the staged mutation. Built from the CSPRNG rather
    /// than the shared counter-plus-clock suffix, which was guessable from any
    /// observed id. Revision and attempt ids keep that suffix on purpose - they
    /// name things, they do not authorise anything.
    fn new_token(&self) -> String {
        format!("tok-{}", random_token_suffix())
    }

    fn new_attempt_id(&self) -> String {
        format!("att-{}", self.next_suffix())
    }
}

// ── ProductionActivationAuditEmitter ─────────────────────────────────────────

/// Maps `ActivationAuditEvent` variants to the audit NDJSON.
///
/// Mapping rationale:
/// - `RevisionActivated` → `RevisionActivated` (`apply.completed`)
/// - `RevisionRejected` → `ReviewRejected` with `result = Failure` and the
///   `apply.failed` reason: the revision was refused, not activated
/// - `RolledBack` / `RollbackRequested` → `RollbackStarted` /
///   `RollbackCompleted` with apply.rollback_* reason codes
/// - `ActivationStarted` → `RevisionActivated` with `apply.started`
///   reason and `result = Success` (the start is a successful event;
///   apply outcome lands in `RevisionActivated`/`RevisionRejected`)
/// - `RevisionSubmitted` from a preset import → `ImportCreated`
///   (`import.candidate_created`): the import is what made the candidate
/// - any other `RevisionSubmitted` / `DryRunRequested` / `TokenIssued` /
///   `TokenConsumed` → `ReviewApproved` (closest fit)
/// - `PreFlight*` → `RevisionActivated` with `apply.verification_failed`
///   reason on failure
/// - `ActiveIntegrityRejected` → `UntrustedRevisionRejected` with
///   `integrity.untrusted_revision_rejected`
pub struct ProductionActivationAuditEmitter {
    writer: Arc<AuditWriter>,
    ids: Arc<ProductionIdGenerator>,
    /// Optional `EventBus` so terminal revision transitions
    /// (`RevisionActivated` / `RevisionRejected` / `RolledBack`) publish
    /// a `RevisionStatusChanged` push event alongside writing the audit
    /// NDJSON line. `None` skips the publish.
    event_bus: Option<Arc<crate::ipc_handlers::event_bus::EventBus>>,
}

impl ProductionActivationAuditEmitter {
    pub fn new(writer: Arc<AuditWriter>, ids: Arc<ProductionIdGenerator>) -> Self {
        Self {
            writer,
            ids,
            event_bus: None,
        }
    }

    pub fn with_event_bus(mut self, bus: Arc<crate::ipc_handlers::event_bus::EventBus>) -> Self {
        self.event_bus = Some(bus);
        self
    }

    /// A user's revision is their news alone. The baseline's goes to everyone:
    /// each user who has not diverged runs it, and it is the shared default the
    /// rest can reset to, so none of them may be left refreshing late.
    fn publish_status_change(&self, principal: &str, revision_id: &str, status: &str) {
        if let Some(bus) = self.event_bus.as_ref() {
            let sid = (principal != nrr_storage::BASELINE_PRINCIPAL).then(|| principal.to_string());
            bus.publish(
                nrr_shared::ipc_payloads::StatusUpdateEvent::RevisionStatusChanged {
                    revision_id: revision_id.to_string(),
                    status: status.to_string(),
                    sid,
                },
            );
        }
    }

    fn next_event_id(&self) -> String {
        format!("adt-{}", self.ids.next_suffix())
    }

    fn append(
        &self,
        kind: AuditEventKind,
        result: AuditEventResult,
        reason: ReasonCode,
        revision_id: Option<String>,
        payload_summary_json: Option<String>,
    ) {
        let input = AuditEventInput {
            event_id: self.next_event_id(),
            kind,
            created_at: millis_since_epoch(),
            actor_kind: ActorKind::Service,
            actor_id_hash: None,
            revision_id,
            risk_level: None,
            result,
            reason_code: reason,
            payload_summary_json,
        };
        if let Err(e) = self.writer.append(input) {
            tracing::error!(
                target: "nrr::audit",
                msg_key = "prod-coord-activation-audit-append-failed",
                error = %e,
                "audit append failed for activation event",
            );
        }
    }
}

impl ActivationAuditEmitter for ProductionActivationAuditEmitter {
    fn dispatch_observed(
        &self,
        context: &ApplyDispatchContext,
        receipt: ScopedDispatchReceipt<'_>,
        dispatch_ok: bool,
    ) {
        let ScopedDispatchReceipt::Reported(report) = receipt else {
            return;
        };
        if context.target_sid.is_empty() || context.target_sid == nrr_storage::BASELINE_PRINCIPAL {
            return;
        }

        let mechanism = match report {
            ApplyDispatchReport::WindowsFilters(filters) => json!({
                "windows_filters": {
                    "disposition": format!("{:?}", filters.disposition),
                    "added": filters.filters_added,
                    "tracked": filters.live_total,
                },
            }),
            ApplyDispatchReport::LinuxCycle(cycle) => {
                let Some(filters) = cycle.filters else {
                    return;
                };
                json!({
                    "linux_cycle": {
                        "filter_operation": format!("{:?}", filters.observation),
                        "cycle_reported_applied_filters": filters.cycle_applied > 0,
                        "cycle_reported_partial_filter_result":
                            filters.cycle_skipped > 0 || filters.cycle_failed > 0,
                        "fresh_applying_book_for_consumer": true,
                    },
                })
            }
        };
        let mechanism = json!({
            "observed": mechanism,
            "route_dependency": "unknown",
            "dns_dependency": "unknown",
        });
        let outcome = if dispatch_ok {
            "returned-ok"
        } else {
            "returned-error"
        };
        // The dispatch can have returned Ok before the attempt was reverted.
        // Only the terminal coordinator event may say the revision activated.
        tracing::info!(
            target: "nrr::activation",
            msg_key = "phase2-dispatch-observed",
            sid = %context.target_sid,
            attempt = %context.attempt_id,
            outcome,
            mechanism = %mechanism,
            "Policy dispatch returned a mechanism observation",
        );
    }

    fn emit(&self, event: ActivationAuditEvent) {
        match event {
            ActivationAuditEvent::RevisionSubmitted {
                principal,
                revision_id,
                content_hash,
                source,
                correlation_id,
                was_dedup,
            } => {
                let payload = payload_from(
                    &principal,
                    &correlation_id,
                    json!({
                        "event": "submitted",
                        "content_hash": content_hash,
                        "dedup": was_dedup,
                    }),
                );
                let (kind, reason) = match source {
                    RulesRevisionSource::PresetImport => {
                        (AuditEventKind::ImportCreated, import::CANDIDATE_CREATED)
                    }
                    RulesRevisionSource::GuiRulesEdit
                    | RulesRevisionSource::RecoveryLkg
                    | RulesRevisionSource::Rollback => {
                        (AuditEventKind::ReviewApproved, REVIEW_APPROVED)
                    }
                };
                self.append(
                    kind,
                    AuditEventResult::Success,
                    reason,
                    Some(revision_id),
                    Some(payload),
                );
            }
            ActivationAuditEvent::DryRunRequested {
                principal,
                revision_id,
                correlation_id: _,
            } => {
                self.append(
                    AuditEventKind::ReviewApproved,
                    AuditEventResult::Success,
                    REVIEW_APPROVED,
                    Some(revision_id),
                    Some(payload_about(
                        &principal,
                        json!({ "event": "dry_run_requested" }),
                    )),
                );
            }
            ActivationAuditEvent::TokenIssued {
                principal,
                revision_id,
                token: _,
                ttl_secs,
            } => {
                let payload = payload_about(
                    &principal,
                    json!({ "event": "token_issued", "ttl_secs": ttl_secs }),
                );
                self.append(
                    AuditEventKind::ReviewApproved,
                    AuditEventResult::Success,
                    REVIEW_APPROVED,
                    Some(revision_id),
                    Some(payload),
                );
            }
            ActivationAuditEvent::TokenConsumed {
                principal,
                revision_id,
                token: _,
            } => {
                self.append(
                    AuditEventKind::ReviewApproved,
                    AuditEventResult::Success,
                    REVIEW_APPROVED,
                    Some(revision_id),
                    Some(payload_about(
                        &principal,
                        json!({ "event": "token_consumed" }),
                    )),
                );
            }
            ActivationAuditEvent::ActivationStarted {
                principal,
                revision_id,
                attempt_id,
                ..
            } => {
                let payload = payload_about(
                    &principal,
                    json!({ "event": "activation_started", "attempt_id": attempt_id }),
                );
                self.append(
                    AuditEventKind::RevisionActivated,
                    AuditEventResult::Success,
                    apply_reason::STARTED,
                    Some(revision_id),
                    Some(payload),
                );
            }
            ActivationAuditEvent::PreFlightPassed {
                principal,
                revision_id,
                sids: _,
            } => {
                self.append(
                    AuditEventKind::RevisionActivated,
                    AuditEventResult::Success,
                    apply_reason::STARTED,
                    Some(revision_id),
                    Some(payload_about(
                        &principal,
                        json!({ "event": "pre_flight_passed" }),
                    )),
                );
            }
            ActivationAuditEvent::PreFlightFailed {
                principal,
                revision_id,
                sid_failures,
            } => {
                let payload = payload_about(
                    &principal,
                    json!({
                        "event": "pre_flight_failed",
                        "failure_count": sid_failures.len(),
                    }),
                );
                self.append(
                    AuditEventKind::RevisionActivated,
                    AuditEventResult::Failure,
                    apply_reason::VERIFICATION_FAILED,
                    Some(revision_id),
                    Some(payload),
                );
            }
            ActivationAuditEvent::PreFlightPassedButApplyFailed {
                principal,
                revision_id,
                sid_failures,
            } => {
                let payload = payload_about(
                    &principal,
                    json!({
                        "event": "pre_flight_passed_but_apply_failed",
                        "failure_count": sid_failures.len(),
                    }),
                );
                self.append(
                    AuditEventKind::RevisionActivated,
                    AuditEventResult::Failure,
                    apply_reason::FAILED,
                    Some(revision_id),
                    Some(payload),
                );
            }
            ActivationAuditEvent::RevisionActivated {
                principal,
                revision_id,
                previous_revision_id,
                succeeded_sids,
                drift_sids,
            } => {
                let payload = payload_about(
                    &principal,
                    json!({
                        "event": "revision_activated",
                        "previous": previous_revision_id,
                        "succeeded": succeeded_sids.len(),
                        "drift": drift_sids.len(),
                    }),
                );
                self.append(
                    AuditEventKind::RevisionActivated,
                    AuditEventResult::Success,
                    apply_reason::COMPLETED,
                    Some(revision_id.clone()),
                    Some(payload),
                );
                self.publish_status_change(&principal, &revision_id, "active");
            }
            ActivationAuditEvent::RevisionRejected {
                principal,
                revision_id,
                reason,
                sid_failures: _,
            } => {
                let payload = payload_about(
                    &principal,
                    json!({ "event": "revision_rejected", "reason": reason }),
                );
                self.append(
                    AuditEventKind::ReviewRejected,
                    AuditEventResult::Failure,
                    apply_reason::FAILED,
                    Some(revision_id.clone()),
                    Some(payload),
                );
                self.publish_status_change(&principal, &revision_id, "rejected");
            }
            ActivationAuditEvent::RollbackRequested {
                principal,
                target,
                correlation_id,
            } => {
                let payload = payload_from(
                    &principal,
                    &correlation_id,
                    json!({ "event": "rollback_requested", "target": target }),
                );
                self.append(
                    AuditEventKind::RollbackStarted,
                    AuditEventResult::Success,
                    apply_reason::ROLLBACK_STARTED,
                    None,
                    Some(payload),
                );
            }
            ActivationAuditEvent::RolledBack {
                principal,
                from_revision_id,
                to_revision_id,
                correlation_id,
                drift_count,
            } => {
                let payload = payload_from(
                    &principal,
                    &correlation_id,
                    json!({
                        "event": "rolled_back",
                        "from": from_revision_id,
                        "to": to_revision_id,
                        "drift": drift_count,
                    }),
                );
                self.append(
                    AuditEventKind::RollbackCompleted,
                    AuditEventResult::Success,
                    apply_reason::ROLLBACK_COMPLETED,
                    Some(to_revision_id),
                    Some(payload),
                );
                // RevisionActivated already announced the new active row.
                if let Some(previous_id) = from_revision_id {
                    self.publish_status_change(&principal, &previous_id, "superseded");
                }
            }
            ActivationAuditEvent::ResetToBaseline {
                principal,
                deleted_revisions,
                correlation_id,
            } => {
                // a per-principal reset to baseline reads
                // as a revert to the shared default: audit it under the
                // rollback kind with a reset-specific payload. No target
                // revision id — the user falls through to baseline via the
                // provider read-through, not to a specific revision.
                // The rules in force changed, so the user's clients re-read them.
                if deleted_revisions > 0 {
                    self.publish_status_change(
                        &principal,
                        "",
                        nrr_shared::ipc_payloads::REVISION_STATUS_RESET_TO_BASELINE,
                    );
                }
                let payload = payload_from(
                    &principal,
                    &correlation_id,
                    json!({
                        "event": "reset_to_baseline",
                        "deleted": deleted_revisions,
                    }),
                );
                self.append(
                    AuditEventKind::RollbackCompleted,
                    AuditEventResult::Success,
                    apply_reason::ROLLBACK_COMPLETED,
                    None,
                    Some(payload),
                );
            }
            ActivationAuditEvent::ActiveIntegrityRejected {
                principal,
                rejected_revision_id,
                reason,
                rejected_user_rule_count,
                trusted_source_revision_id,
                trusted_user_rule_count,
                new_active_revision_id,
            } => {
                let reason_slug = match &reason {
                    RevisionRejectReason::Unsigned => "unsigned".to_string(),
                    RevisionRejectReason::Tampered => "tampered".to_string(),
                    RevisionRejectReason::RuleCapExceeded {
                        user_rule_count,
                        cap,
                    } => {
                        format!("rule-cap-exceeded({user_rule_count}>{cap})")
                    }
                };
                let payload = payload_about(
                    &principal,
                    json!({
                        "event": "active_integrity_rejected",
                        "reason": reason_slug,
                        "rejected_user_rule_count": rejected_user_rule_count,
                        "trusted_source_revision_id": trusted_source_revision_id,
                        "trusted_user_rule_count": trusted_user_rule_count,
                        "new_active_revision_id": new_active_revision_id,
                    }),
                );
                self.append(
                    AuditEventKind::UntrustedRevisionRejected,
                    AuditEventResult::Failure,
                    integrity::UNTRUSTED_REVISION_REJECTED,
                    Some(rejected_revision_id.clone()),
                    Some(payload),
                );
                self.publish_status_change(&principal, &rejected_revision_id, "rolled-back");
                if let Some(new_id) = &new_active_revision_id {
                    self.publish_status_change(&principal, new_id, "active");
                }
            }
        }
    }
}

// ── ProductionApplyMarkerStore ───────────────────────────────────────────────

/// File-backed `ApplyMarkerStore`. Persists a single JSON document at
/// `marker_path`. Writes are atomic via `.tmp` + rename. Reads distinguish
/// an absent file from an unreadable or malformed marker.
///
/// Format (kebab-case JSON):
/// ```json
/// {
///   "attempt-id": "att-...",
///   "active-revision-id": "rev-...",
///   "phase": "applying",
///   "started-at-epoch-secs": 1700000000,
///   "last-step-at-epoch-secs": 1700000005,
///   "intended-rollback-to": null,
///   "correlation-id": "ipc-..."
/// }
/// ```
pub struct ProductionApplyMarkerStore {
    marker_path: PathBuf,
}

// A previously stored correlation ID can occupy almost an entire IPC frame.
// Allow room for re-encoding and the generated fields while bounding startup reads.
const MAX_APPLY_MARKER_BYTES: usize = 2 * nrr_shared::ipc_transport::IPC_MAX_MESSAGE_BYTES;

impl ProductionApplyMarkerStore {
    pub fn new(data_dir: &std::path::Path) -> Self {
        Self {
            marker_path: data_dir.join("apply_marker.json"),
        }
    }

    fn phase_to_slug(phase: &ApplyPhase) -> &'static str {
        match phase {
            ApplyPhase::Preparing => "preparing",
            ApplyPhase::Applying => "applying",
            ApplyPhase::Verifying => "verifying",
            ApplyPhase::Applied => "applied",
            ApplyPhase::RollbackRequired => "rollback-required",
            ApplyPhase::RollingBack => "rolling-back",
            ApplyPhase::RollbackDone => "rollback-done",
            ApplyPhase::FailedRequiresManualAction => "failed-requires-manual-action",
        }
    }

    fn phase_from_slug(slug: &str) -> Option<ApplyPhase> {
        Some(match slug {
            "preparing" => ApplyPhase::Preparing,
            "applying" => ApplyPhase::Applying,
            "verifying" => ApplyPhase::Verifying,
            "applied" => ApplyPhase::Applied,
            "rollback-required" => ApplyPhase::RollbackRequired,
            "rolling-back" => ApplyPhase::RollingBack,
            "rollback-done" => ApplyPhase::RollbackDone,
            "failed-requires-manual-action" => ApplyPhase::FailedRequiresManualAction,
            _ => return None,
        })
    }

    /// Serialised by the JSON library, not by hand. The hand-rolled version
    /// escaped the quote and nothing else, so a `correlation_id` carrying a
    /// backslash — it comes from the caller — wrote a marker that
    /// [`Self::marker_from_json`] could not read back.
    fn marker_to_json(marker: &ApplyAttemptMarker) -> String {
        serde_json::json!({
            "attempt-id": marker.attempt_id,
            "active-revision-id": marker.active_revision_id,
            "phase": Self::phase_to_slug(&marker.phase),
            "started-at-epoch-secs": marker.started_at_epoch_secs,
            "last-step-at-epoch-secs": marker.last_step_at_epoch_secs,
            "intended-rollback-to": marker.intended_rollback_to,
            "correlation-id": marker.correlation_id,
        })
        .to_string()
    }

    fn marker_from_json(json: &str) -> Option<ApplyAttemptMarker> {
        let value: serde_json::Value = serde_json::from_str(json).ok()?;
        let obj = value.as_object()?;
        let phase_slug = obj.get("phase")?.as_str()?;
        Some(ApplyAttemptMarker {
            attempt_id: obj.get("attempt-id")?.as_str()?.to_string(),
            active_revision_id: obj.get("active-revision-id")?.as_str()?.to_string(),
            phase: Self::phase_from_slug(phase_slug)?,
            started_at_epoch_secs: obj.get("started-at-epoch-secs")?.as_u64()?,
            last_step_at_epoch_secs: obj.get("last-step-at-epoch-secs")?.as_u64()?,
            intended_rollback_to: obj
                .get("intended-rollback-to")
                .and_then(|v| v.as_str().map(str::to_string)),
            correlation_id: obj.get("correlation-id")?.as_str()?.to_string(),
        })
    }
}

impl ApplyMarkerStore for ProductionApplyMarkerStore {
    fn read(&self) -> io::Result<Option<ApplyAttemptMarker>> {
        let file = match std::fs::File::open(&self.marker_path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_APPLY_MARKER_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_APPLY_MARKER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds the marker size limit",
            ));
        }
        let json = std::str::from_utf8(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
        Self::marker_from_json(json)
            .map(Some)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid marker JSON"))
    }

    fn write(&self, marker: &ApplyAttemptMarker) -> Result<(), String> {
        let json = Self::marker_to_json(marker);
        let tmp_path = self.marker_path.with_extension("tmp");
        std::fs::write(&tmp_path, json.as_bytes()).map_err(|e| format!("write tmp marker: {e}"))?;
        std::fs::rename(&tmp_path, &self.marker_path)
            .map_err(|e| format!("rename tmp marker: {e}"))?;
        Ok(())
    }

    fn clear(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.marker_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove marker: {e}")),
        }
    }
}

// ── NoopRulesApplyDispatcher ─────────────────────────────────────────────────

/// No-op `RulesApplyDispatcher` for partial bring-up paths where the
/// `PerSidApplyOrchestrator` has not been constructed yet (it requires
/// a `WfpSession` + `RoutePolicySource` production adapter, both of
/// which land later). All trait methods succeed; `dry_run_for_sid`
/// returns a zeroed `SidActionPlanSummary` so the GUI sees "no
/// changes". [`ProductionRulesApplyDispatcher`] replaces this once the
/// orchestrator's policy source has a production adapter.
pub struct NoopRulesApplyDispatcher;

impl RulesApplyDispatcher for NoopRulesApplyDispatcher {
    fn dry_run_for_sid(
        &self,
        sid: &str,
        _rules_json: &str,
    ) -> Result<SidActionPlanSummary, DispatchFailure> {
        Ok(SidActionPlanSummary {
            sid: sid.to_string(),
            filter_additions: 0,
            filter_removals: 0,
            routing_actions: 0,
        })
    }

    fn pre_flight_for_sid(
        &self,
        _sid: &str,
        _rules_json: &str,
    ) -> Result<Vec<PreFlightWarning>, DispatchFailure> {
        Ok(Vec::new())
    }

    fn apply_for_sid(&self, _sid: &str, _rules_json: &str) -> Result<(), DispatchFailure> {
        Ok(())
    }

    fn revert_for_sid(
        &self,
        _sid: &str,
        _previous_rules_json: &str,
    ) -> Result<(), DispatchFailure> {
        Ok(())
    }
}

// ── ProductionRulesApplyDispatcher ───────────────────────────────────────────

/// Bridges the activation coordinator to the per-SID apply layer
/// (`PerSidApplyOrchestrator`). Each method delegates to the
/// orchestrator's existing API.
///
/// `apply_for_sid` calls `PerSidApplyOrchestrator::recompile_for_sid` with the
/// new rules; `revert_for_sid` is the same primitive with the previous rules.
///
/// `dry_run_for_sid`, `pre_flight_for_sid` and `plan_with_pre_flight_for_sid`
/// all go through `PerSidApplyOrchestrator::preview_for_sid`, which derives what
/// the apply would do without touching the engine or any live status. Two consequences
/// worth knowing: the add/remove counts are an id-level DIFF (an unchanged
/// policy previews as 0/0, which is what "already on baseline" reads), and
/// `routing_actions` stays 0 because the route plan is owned by the route
/// coordinator, not by the filter compute.
pub struct ProductionRulesApplyDispatcher {
    orchestrator: Arc<crate::per_sid_orchestrator::PerSidApplyOrchestrator>,
    /// optional state-DB handle so the dispatched
    /// snapshot gets the caller's `include_subdomains` widening (the same
    /// widening `ProductionRulesProvider::active_rules_for` applies). `None`
    /// (tests / partial bring-up) applies the rules as-is.
    settings_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
}

impl ProductionRulesApplyDispatcher {
    pub fn new(orchestrator: Arc<crate::per_sid_orchestrator::PerSidApplyOrchestrator>) -> Self {
        Self {
            orchestrator,
            settings_conn: None,
        }
    }

    /// attach the state-DB connection (see the
    /// `settings_conn` field doc).
    #[must_use]
    pub fn with_settings_conn(mut self, conn: Arc<std::sync::Mutex<rusqlite::Connection>>) -> Self {
        self.settings_conn = Some(conn);
        self
    }

    /// Decode dispatched rules-JSON via the provider's shared path and apply
    /// the caller's `include_subdomains` widening when the state DB is
    /// available.
    fn snapshot_for_dispatch(
        &self,
        sid: &str,
        rules_json: &str,
        origin: &str,
    ) -> Option<crate::per_sid_orchestrator::ActiveRulesSnapshot> {
        let mut snapshot =
            crate::production_rules_provider::decode_rules_snapshot(rules_json, origin)?;
        let mut include_subdomains = false;
        if let Some(conn) = self.settings_conn.as_ref() {
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            let configuration = crate::managed_policy_authority::load(&guard).ok()?;
            include_subdomains =
                crate::production_rules_provider::include_subdomains_for(&guard, sid);
            if configuration.enabled() && !sid.is_empty() && sid != nrr_storage::BASELINE_PRINCIPAL
            {
                snapshot.rule_book = crate::managed_policy_authority::without_temporary_overrides(
                    snapshot.rule_book,
                );
            }
        }
        snapshot.rule_book = dispatch_view(sid, snapshot.rule_book, include_subdomains);
        Some(snapshot)
    }

    fn apply_snapshot_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
        revision_owner: Option<&str>,
    ) -> Result<crate::per_sid_orchestrator::SidFilterReconcileReport, DispatchFailure> {
        // Use the candidate content the coordinator supplied before committing
        // the active pointer. This is a supplied snapshot, not a provider read.
        let snapshot = self
            .snapshot_for_dispatch(sid, rules_json, "activation-apply")
            .ok_or_else(|| DispatchFailure {
                sid: sid.to_string(),
                message: "dispatched rules-json failed to decode".to_string(),
            })?;
        let source = revision_owner
            .and_then(|owner| self.dispatched_book_source(owner, rules_json))
            .unwrap_or_default();
        let rules = crate::per_sid_orchestrator::SourcedRulesSnapshot {
            snapshot,
            source,
            // This snapshot was built for this call, outside the provider cache.
            decode_generation: 0,
        };
        self.orchestrator
            .recompile_for_sid_with_sourced_rules_observed(sid, &rules)
            .map_err(|e| DispatchFailure {
                sid: sid.to_string(),
                message: format!("recompile_for_sid failed: {e:?}"),
            })
    }

    fn dispatched_book_source(
        &self,
        owner: &str,
        rules_json: &str,
    ) -> Option<crate::per_sid_orchestrator::BookSource> {
        let conn = self.settings_conn.as_ref()?.lock().ok()?;
        let input = crate::applying_revision_overlay::applying_input_for(&conn, owner)?;
        if input.rules_json.as_ref() != rules_json {
            return None;
        }
        Some(crate::per_sid_orchestrator::BookSource::Applying {
            owner: owner.to_owned(),
            generation: input.generation,
            activation: Some(input.activation?.as_ref().clone()),
        })
    }
}

/// A dispatched book as the provider's enforcement read shapes it, in the same
/// order: an activation that skipped a step would install less than the next
/// recompute does, until that recompute comes.
fn dispatch_view(
    sid: &str,
    book: nrr_domain::canonical::CanonicalRuleBook,
    include_subdomains: bool,
) -> nrr_domain::canonical::CanonicalRuleBook {
    let mut book = crate::verify_overlay::effective(&book, sid);
    if include_subdomains {
        book = book.with_subdomain_coverage();
    }
    book = crate::any_zone_sites::expand(book);
    // A protected rule carried over from the book in force is not applied.
    crate::protected_rules::withhold_for(sid, book).0
}

/// The summary a SID with no reportable plan contributes.
fn zero_plan_summary(sid: &str) -> SidActionPlanSummary {
    SidActionPlanSummary {
        sid: sid.to_string(),
        filter_additions: 0,
        filter_removals: 0,
        routing_actions: 0,
    }
}

/// Project a computed preview onto the coordinator's per-SID summary.
///
/// Routing actions live in the route coordinator's plan, not in the filter
/// compute. Reporting 0 says "not counted here"; a guess would be worse than a
/// known gap.
fn plan_summary_of(
    sid: &str,
    preview: &crate::per_sid_orchestrator::SidApplyPreview,
) -> SidActionPlanSummary {
    SidActionPlanSummary {
        sid: sid.to_string(),
        filter_additions: u32::try_from(preview.additions).unwrap_or(u32::MAX),
        filter_removals: u32::try_from(preview.removals).unwrap_or(u32::MAX),
        routing_actions: 0,
    }
}

/// Which facts about a computed plan the user deserves to be told BEFORE the
/// apply, and under which category.
///
/// Pure on purpose: deciding what is worth a warning is policy, and it is
/// testable without a WFP engine. Deriving the facts is the orchestrator's job
/// ([`PerSidApplyOrchestrator::preview_for_sid`]).
fn preview_to_warnings(
    sid: &str,
    preview: &crate::per_sid_orchestrator::SidApplyPreview,
) -> Vec<PreFlightWarning> {
    let mut warnings = Vec::new();
    if !preview.colliding_filter_ids.is_empty() {
        warnings.push(PreFlightWarning {
            sid: sid.to_string(),
            category: PreFlightCategory::FilterIdCollision,
            subjects: Vec::new(),
            message: format!(
                "{} filter id(s) appear twice in the computed set; the engine keeps one of each \
                 pair, so the applied policy would enforce less than it lists",
                preview.colliding_filter_ids.len()
            ),
        });
    }
    // Production replacement uses one transaction for all additions and retires;
    // the chunk size of the separate batched API does not describe this plan.
    if !preview.unresolved_apps.is_empty() {
        warnings.push(PreFlightWarning {
            sid: sid.to_string(),
            category: PreFlightCategory::AppRuleUnenforceable,
            subjects: preview.unresolved_apps.clone(),
            message: format!(
                "no executable matched: {} — these rules would be stored but enforce nothing",
                preview.unresolved_apps.join(", ")
            ),
        });
    }
    if preview.secondary_binding_unresolved {
        warnings.push(PreFlightWarning {
            sid: sid.to_string(),
            category: PreFlightCategory::BindingUnresolved,
            subjects: Vec::new(),
            message: "the additional route's adapter cannot be resolved right now; the rules \
                      apply and their leak guard stays fail-closed until it returns"
                .to_string(),
        });
    }
    warnings
}

impl RulesApplyDispatcher for ProductionRulesApplyDispatcher {
    fn dry_run_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
    ) -> Result<SidActionPlanSummary, DispatchFailure> {
        // Content that will not decode has no plan to report. Pre-flight names
        // that as a blocker; a dry run stays quiet and lets it.
        let Some(snapshot) = self.snapshot_for_dispatch(sid, rules_json, "dry-run") else {
            return Ok(zero_plan_summary(sid));
        };
        match self.orchestrator.preview_for_sid(sid, &snapshot) {
            Ok(preview) => Ok(plan_summary_of(sid, &preview)),
            // A SID that cannot be previewed (baseline principal, empty SID) is
            // not a verdict on the revision — the coordinator dispatches per
            // active SID and one odd member must not sink the summary.
            Err(_) => Ok(zero_plan_summary(sid)),
        }
    }

    fn pre_flight_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
    ) -> Result<Vec<PreFlightWarning>, DispatchFailure> {
        // Content that will not decode cannot be applied, and finding that out
        // here costs one decode instead of a half-applied policy.
        let Some(snapshot) = self.snapshot_for_dispatch(sid, rules_json, "pre-flight") else {
            return Ok(vec![PreFlightWarning {
                sid: sid.to_string(),
                category: PreFlightCategory::InvalidRulesContent,
                subjects: Vec::new(),
                message: "rules content failed to decode".to_string(),
            }]);
        };
        match self.orchestrator.preview_for_sid(sid, &snapshot) {
            Ok(preview) => Ok(preview_to_warnings(sid, &preview)),
            Err(_) => Ok(Vec::new()),
        }
    }

    /// One compute, both answers — see the trait method's own documentation for
    /// why the preview path stopped asking twice. Each branch answers exactly
    /// what the two methods above answer separately, so the summary a user sees
    /// does not depend on which path produced it.
    fn plan_with_pre_flight_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
    ) -> (
        Result<SidActionPlanSummary, DispatchFailure>,
        Vec<PreFlightWarning>,
    ) {
        let Some(snapshot) = self.snapshot_for_dispatch(sid, rules_json, "preview") else {
            return (
                Ok(zero_plan_summary(sid)),
                vec![PreFlightWarning {
                    sid: sid.to_string(),
                    category: PreFlightCategory::InvalidRulesContent,
                    subjects: Vec::new(),
                    message: "rules content failed to decode".to_string(),
                }],
            );
        };
        match self.orchestrator.preview_for_sid(sid, &snapshot) {
            Ok(preview) => (
                Ok(plan_summary_of(sid, &preview)),
                preview_to_warnings(sid, &preview),
            ),
            Err(_) => (Ok(zero_plan_summary(sid)), Vec::new()),
        }
    }

    fn apply_for_sid(&self, sid: &str, rules_json: &str) -> Result<(), DispatchFailure> {
        self.apply_snapshot_for_sid(sid, rules_json, None)
            .map(|report| report.log_observation("activation-apply"))
    }

    fn apply_for_sid_observed(
        &self,
        context: &ApplyDispatchContext,
        rules_json: &str,
    ) -> ObservedApplyDispatch {
        match self.apply_snapshot_for_sid(
            &context.target_sid,
            rules_json,
            Some(&context.revision_owner),
        ) {
            Ok(report) => ObservedApplyDispatch {
                result: Ok(()),
                receipt: ApplyDispatchReceipt::Reported {
                    context: context.clone(),
                    report: ApplyDispatchReport::WindowsFilters(Box::new(report)),
                },
            },
            Err(error) => ObservedApplyDispatch {
                result: Err(error),
                receipt: ApplyDispatchReceipt::Unreported,
            },
        }
    }

    fn revert_for_sid(&self, sid: &str, previous_rules_json: &str) -> Result<(), DispatchFailure> {
        // Same pass-through as apply, with the PREVIOUS revision content. A
        // decode failure here (no previous revision / legacy blob) falls back
        // to the storage read — the active pointer is already restored to the
        // previous revision by revert time, and a revert must stay best-effort.
        match self.snapshot_for_dispatch(sid, previous_rules_json, "activation-revert") {
            Some(snapshot) => self
                .orchestrator
                .recompile_for_sid_with_rules_observed(sid, &snapshot),
            None => self.orchestrator.recompile_for_sid_observed(sid),
        }
        .map(|report| report.log_observation("activation-revert"))
        .map_err(|e| DispatchFailure {
            sid: sid.to_string(),
            message: format!("revert recompile_for_sid failed: {e:?}"),
        })
    }
}

// ── Production RecoveryAuditSink ─────────────────────────────────────────────

/// Maps `RecoveryAuditRecord` variants to NDJSON audit entries via
/// [`AuditWriter`]. Fails the recovery flow if the audit append fails
/// (the [`StartupRecoveryCoordinator`] aborts on `AuditWriteFailed`,
/// preserving the chain). All recovery actions are recorded against
/// `ActorKind::Service` since recovery runs without a user context.
pub struct ProductionRecoveryAuditSink {
    writer: Arc<AuditWriter>,
    ids: Arc<ProductionIdGenerator>,
}

impl ProductionRecoveryAuditSink {
    pub fn new(writer: Arc<AuditWriter>, ids: Arc<ProductionIdGenerator>) -> Self {
        Self { writer, ids }
    }
}

impl RecoveryAuditSink for ProductionRecoveryAuditSink {
    fn emit(&self, record: RecoveryAuditRecord) -> Result<(), String> {
        let (kind, reason, payload, revision_id) = match record {
            RecoveryAuditRecord::RecoveryStarted {
                attempt_id,
                phase_found,
            } => (
                AuditEventKind::RecoveryActionRequested,
                ReasonCode("integrity.recovery_started"),
                json!({
                    "event": "recovery_started",
                    "attempt_id": attempt_id,
                    "phase": phase_found,
                }),
                None,
            ),
            RecoveryAuditRecord::RollbackInitiated {
                attempt_id,
                target_revision,
            } => (
                AuditEventKind::RollbackStarted,
                apply_reason::ROLLBACK_STARTED,
                json!({ "event": "recovery_rollback_initiated", "attempt_id": attempt_id }),
                target_revision,
            ),
            RecoveryAuditRecord::RollbackCompleted { attempt_id } => (
                AuditEventKind::RollbackCompleted,
                apply_reason::ROLLBACK_COMPLETED,
                json!({ "event": "recovery_rollback_completed", "attempt_id": attempt_id }),
                None,
            ),
            // Deliberately NOT `AuditEventKind::RollbackCompleted`: nothing was
            // rolled back, and the reader of this trail must be able to tell
            // the two apart during an incident.
            RecoveryAuditRecord::RollbackDeferred { attempt_id, reason } => (
                AuditEventKind::RecoveryActionRequested,
                ReasonCode("integrity.rollback_deferred"),
                json!({ "event": "recovery_rollback_deferred", "attempt_id": attempt_id, "reason": reason }),
                None,
            ),
            RecoveryAuditRecord::VerificationPassed { attempt_id } => (
                AuditEventKind::RecoveryActionRequested,
                ReasonCode("integrity.recovery_verified"),
                json!({ "event": "recovery_verification_passed", "attempt_id": attempt_id }),
                None,
            ),
            RecoveryAuditRecord::ManualActionRequired { attempt_id, reason } => (
                AuditEventKind::IntegrityFailureDetected,
                ReasonCode("integrity.policy_integrity_failure"),
                json!({ "event": "recovery_manual_action_required", "attempt_id": attempt_id, "reason": reason }),
                None,
            ),
            RecoveryAuditRecord::SafeDisableExecuted {
                correlation_id,
                reason,
            } => (
                AuditEventKind::RecoveryActionRequested,
                ReasonCode("integrity.safe_disable_executed"),
                json!({ "event": "safe_disable", "correlation_id": correlation_id, "reason": reason }),
                None,
            ),
            RecoveryAuditRecord::MarkerCleared { attempt_id } => (
                AuditEventKind::RecoveryActionRequested,
                ReasonCode("integrity.marker_cleared"),
                json!({ "event": "recovery_marker_cleared", "attempt_id": attempt_id }),
                None,
            ),
        };
        let result = match kind {
            AuditEventKind::IntegrityFailureDetected => AuditEventResult::Blocked,
            _ => AuditEventResult::Success,
        };
        let input = AuditEventInput {
            event_id: format!("adt-{}", self.ids.next_suffix()),
            kind,
            created_at: millis_since_epoch(),
            actor_kind: ActorKind::Service,
            actor_id_hash: None,
            revision_id,
            risk_level: None,
            result,
            reason_code: reason,
            payload_summary_json: Some(payload.to_string()),
        };
        self.writer
            .append(input)
            .map_err(|e| format!("recovery audit append: {e:?}"))
    }
}

// ── Crash recovery startup hook ──────────────────────────────────────────────

/// Outcome surfaced by [`run_crash_recovery_on_startup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashRecoveryOutcome {
    /// Marker absent or already cleared; service may proceed normally.
    Clean,
    /// Recovery requires manual action — service should NOT transition
    /// to `Running`. The supervisor can route this to the bootstrap
    /// blocker path.
    ManualActionRequired { reason: String },
    /// Reconciliation is unverified or its audit failed. The marker stays;
    /// normal startup enforcement continues with a health warning.
    Deferred { reason: String },
}

/// Assess the apply marker before either platform's supervised runtime starts.
/// Without an audit writer this performs only a nonmutating assessment, not
/// the audited recovery workflow; pending state still reaches boot diagnostics.
pub fn run_crash_recovery_on_startup(
    data_dir: &std::path::Path,
    audit_writer: Option<Arc<AuditWriter>>,
    ids: Arc<ProductionIdGenerator>,
) -> CrashRecoveryOutcome {
    let marker_store = ProductionApplyMarkerStore::new(data_dir);

    let Some(writer) = audit_writer else {
        return match marker_store.read() {
            Ok(None) => CrashRecoveryOutcome::Clean,
            Ok(Some(marker)) if marker.phase == ApplyPhase::FailedRequiresManualAction => {
                CrashRecoveryOutcome::ManualActionRequired {
                    reason: format!(
                        "apply attempt {} left a FailedRequiresManualAction marker",
                        marker.attempt_id
                    ),
                }
            }
            Ok(Some(_)) => CrashRecoveryOutcome::Deferred {
                reason: "apply marker retained; audit sink unavailable".into(),
            },
            Err(error) => CrashRecoveryOutcome::ManualActionRequired {
                reason: format!("cannot read apply marker: {error}"),
            },
        };
    };
    let sink = ProductionRecoveryAuditSink::new(writer, ids);
    let coordinator = StartupRecoveryCoordinator::new(marker_store, sink);
    let state = coordinator.assess();
    let decision = decide_recovery(&state, true);
    outcome_of(coordinator.execute(decision))
}

impl CrashRecoveryOutcome {
    /// Put the outcome where the supervisor and the health card read it: a
    /// blocking phase for what stops the start, a warning for pending recovery.
    pub fn record_in(&self, report: &mut crate::managers::BootstrapReport) {
        use crate::bootstrap::phases::CRASH_RECOVERY;
        match self {
            Self::ManualActionRequired { reason } => {
                report.block(CRASH_RECOVERY, reason.clone());
            }
            Self::Deferred { reason } => {
                tracing::warn!(
                    target: "nrr::recovery",
                    msg_key = "svc-boot-crash-recovery-deferred",
                    reason = %reason,
                    "crash recovery remains pending; apply marker retained",
                );
                report.warn(CRASH_RECOVERY, format!("crash recovery pending: {reason}"));
            }
            Self::Clean => {}
        }
    }
}

fn outcome_of(result: RecoveryExecutionResult) -> CrashRecoveryOutcome {
    match result {
        RecoveryExecutionResult::Recovered => CrashRecoveryOutcome::Clean,
        RecoveryExecutionResult::ReconciliationPending => CrashRecoveryOutcome::Deferred {
            reason: "persisted policy and enforcement have not been reconciled".into(),
        },
        RecoveryExecutionResult::ManualActionRequired { reason } => {
            CrashRecoveryOutcome::ManualActionRequired { reason }
        }
        RecoveryExecutionResult::AuditWriteFailed { detail } => CrashRecoveryOutcome::Deferred {
            reason: format!("audit write failed: {detail}"),
        },
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {

    /// The token is the authority for the confirm phase, so two of them must
    /// not be related by anything an observer can compute. The old suffix was a
    /// nanosecond clock plus a counter: see one token, know the next.
    #[test]
    fn confirmation_tokens_are_not_derivable_from_each_other() {
        let gen = ProductionIdGenerator::new();
        let a = gen.new_token();
        let b = gen.new_token();
        assert_ne!(a, b);
        assert!(a.starts_with("tok-"));
        // 16 bytes hex-encoded, plus the prefix.
        assert_eq!(a.len(), "tok-".len() + 32, "token: {a}");

        // A counter shows up as a shared prefix that grows by one at the end;
        // random ids share nothing beyond the tag.
        let (ta, tb) = (&a["tok-".len()..], &b["tok-".len()..]);
        let shared = ta
            .chars()
            .zip(tb.chars())
            .take_while(|(x, y)| x == y)
            .count();
        assert!(
            shared < 8,
            "two tokens share {shared} leading hex digits, which a counter would explain: {a} / {b}",
        );
    }

    /// Revision and attempt ids deliberately keep the ordered suffix: they name
    /// things, and an operator reading the audit trail benefits from ids that
    /// sort by time.
    #[test]
    fn revision_ids_stay_ordered() {
        let gen = ProductionIdGenerator::new();
        let first = gen.new_revision_id();
        let second = gen.new_revision_id();
        assert!(first.as_str() < second.as_str(), "{first:?} !< {second:?}");
    }
    use super::*;
    use crate::activation_coordinator::ApplyFailurePolicy;
    use std::collections::HashSet;

    // ── ProductionIdGenerator ────────────────────────────────────────────────

    #[test]
    fn production_id_generator_emits_unique_revision_ids() {
        let gen = ProductionIdGenerator::new();
        let mut seen = HashSet::new();
        for _ in 0..100 {
            let id = gen.new_revision_id();
            assert!(seen.insert(id.as_str().to_string()), "duplicate id");
        }
    }

    #[test]
    fn production_id_generator_revision_ids_carry_rev_prefix() {
        let gen = ProductionIdGenerator::new();
        let id = gen.new_revision_id();
        assert!(id.as_str().starts_with("rev-"));
    }

    #[test]
    fn production_id_generator_tokens_and_attempts_are_distinct_namespaces() {
        let gen = ProductionIdGenerator::new();
        let token = gen.new_token();
        let attempt = gen.new_attempt_id();
        assert!(token.starts_with("tok-"));
        assert!(attempt.starts_with("att-"));
        assert_ne!(token, attempt);
    }

    /// A `site.*` rule the cache knows under `.ru` is enforced there from the
    /// activation on, not only after the next recompute reads the provider.
    #[test]
    fn an_activation_installs_the_site_rule_under_every_zone_seen() {
        use nrr_domain::canonical::{
            CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
        };
        let cache = Arc::new(crate::fqdn_cache_lookup::MockFqdnCacheLookup::new());
        cache.set_ips(
            "shop.dispatchsite.ru",
            vec![std::net::Ipv4Addr::new(192, 0, 2, 7)],
        );
        crate::any_zone_sites::install(cache);
        let book = CanonicalRuleBook {
            primary: CanonicalRuleSet::default(),
            secondary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                id: nrr_domain::RuleId("s".into()),
                enabled: true,
                address_match: Some(CanonicalAddressMatch::AnyZoneDomain("dispatchsite".into())),
                app_match: None,
                comment: String::new(),
                action: nrr_domain::RuleAction::Route,
                origin: None,
            }]),
        };
        let view = dispatch_view("S-1-5-21-DISPATCH", book, false);
        assert!(
            view.secondary.rules().iter().any(|r| r.address_match
                == Some(CanonicalAddressMatch::SuffixDomain(
                    "dispatchsite.ru".into()
                ))),
            "{:?}",
            view.secondary.rules()
        );
    }

    // ── Pre-flight warning mapping ───────────────────────────────────────────

    fn clean_preview() -> crate::per_sid_orchestrator::SidApplyPreview {
        crate::per_sid_orchestrator::SidApplyPreview {
            sid: "S-1-5-21-A".into(),
            enforceable: true,
            filters: 12,
            installed_now: 10,
            additions: 3,
            removals: 1,
            ..Default::default()
        }
    }

    /// The default answer is silence. A pre-flight that warns about an ordinary
    /// apply teaches the user to click past warnings.
    #[test]
    fn an_ordinary_plan_produces_no_warnings() {
        assert!(preview_to_warnings("S-1-5-21-A", &clean_preview()).is_empty());
    }

    #[test]
    fn atomic_replacement_above_batch_size_is_not_refused_by_strict_preflight() {
        for filters in [501, 1500] {
            let mut preview = clean_preview();
            preview.filters = filters;
            preview.additions = filters;
            preview.removals = filters;
            let warnings = preview_to_warnings("S-1-5-21-A", &preview);
            assert!(
                warnings.is_empty(),
                "one replacement transaction must not acquire a fictitious batch warning: {warnings:?}"
            );

            preview.colliding_filter_ids = vec![7];
            let warnings = preview_to_warnings("S-1-5-21-A", &preview);
            assert_eq!(warnings.len(), 1);
            assert_eq!(warnings[0].category, PreFlightCategory::FilterIdCollision);
            assert!(warnings[0]
                .category
                .refuses_activation(ApplyFailurePolicy::PreFlightThenAllOrNothing));
        }
    }

    #[test]
    fn colliding_filter_ids_are_reported_as_a_collision() {
        let mut preview = clean_preview();
        preview.colliding_filter_ids = vec![7, 9];
        let warnings = preview_to_warnings("S-1-5-21-A", &preview);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].category, PreFlightCategory::FilterIdCollision);
        assert_eq!(warnings[0].sid, "S-1-5-21-A");
        assert!(
            warnings[0].message.contains('2'),
            "the message must say how many collided: {}",
            warnings[0].message
        );
    }

    #[test]
    fn an_app_rule_that_matched_no_executable_is_named() {
        let mut preview = clean_preview();
        preview.unresolved_apps = vec!["nowhere.exe".into(), "gone.exe".into()];
        let warnings = preview_to_warnings("S-1-5-21-A", &preview);
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            warnings[0].category,
            PreFlightCategory::AppRuleUnenforceable
        );
        assert!(warnings[0].message.contains("nowhere.exe"));
        assert!(warnings[0].message.contains("gone.exe"));
    }

    #[test]
    fn an_unresolvable_binding_is_reported_without_blocking_the_apply() {
        let mut preview = clean_preview();
        preview.secondary_binding_unresolved = true;
        let warnings = preview_to_warnings("S-1-5-21-A", &preview);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].category, PreFlightCategory::BindingUnresolved);
        assert!(
            warnings[0].message.contains("fail-closed"),
            "the user needs to know what applying means here: {}",
            warnings[0].message
        );
    }

    /// Several findings at once are all reported — the first one is not the whole
    /// story, and a user who fixes it should not discover the next on the next
    /// attempt.
    #[test]
    fn every_finding_is_reported_not_just_the_first() {
        let mut preview = clean_preview();
        preview.colliding_filter_ids = vec![1];
        preview.filters = nrr_platform_api::wfp::MAX_FILTERS_PER_TRANSACTION * 2;
        preview.unresolved_apps = vec!["nowhere.exe".into()];
        preview.secondary_binding_unresolved = true;
        let categories: Vec<PreFlightCategory> = preview_to_warnings("S-1-5-21-A", &preview)
            .into_iter()
            .map(|w| w.category)
            .collect();
        assert_eq!(
            categories,
            vec![
                PreFlightCategory::FilterIdCollision,
                PreFlightCategory::AppRuleUnenforceable,
                PreFlightCategory::BindingUnresolved,
            ]
        );
    }

    // ── Revision status push ─────────────────────────────────────────────────

    fn emitter_on(
        bus: &Arc<crate::ipc_handlers::event_bus::EventBus>,
    ) -> (ProductionActivationAuditEmitter, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let writer = Arc::new(AuditWriter::open(
            nrr_diagnostics::audit::writer::AuditWriterConfig::new(dir.path()),
        ));
        let emitter =
            ProductionActivationAuditEmitter::new(writer, Arc::new(ProductionIdGenerator::new()))
                .with_event_bus(Arc::clone(bus));
        (emitter, dir)
    }

    #[test]
    fn a_rejected_attempt_does_not_announce_activation_from_a_dispatch_observation() {
        use crate::per_sid_orchestrator::{
            BookSource, FilterReconcileDisposition, SidFilterReconcileReport,
        };
        use nrr_diagnostics::{
            LogFileIndex, LogQueryFilter, LogReader, LogWriter, LogWriterConfig, NdjsonTracingLayer,
        };
        use nrr_shared::diagnostics_dto::DiagnosticsAudience;
        use tracing_subscriber::layer::SubscriberExt;

        let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let (emitter, audit_dir) = emitter_on(&bus);
        let log_dir = tempfile::tempdir().expect("log directory");
        let subscriber = tracing_subscriber::registry().with(NdjsonTracingLayer::new(Arc::new(
            LogWriter::open(LogWriterConfig::new(log_dir.path())),
        )));
        let context = ApplyDispatchContext {
            attempt_id: "att-rejected".to_owned(),
            revision_id: RevisionId::from_prefixed_string("rev-baseline-candidate".to_owned())
                .expect("revision ID"),
            revision_owner: nrr_storage::BASELINE_PRINCIPAL.to_owned(),
            target_sid: "S-1-A".to_owned(),
        };
        let report = ApplyDispatchReport::WindowsFilters(Box::new(SidFilterReconcileReport {
            sid: context.target_sid.clone(),
            book_source: Some(BookSource::Untracked),
            book_decode_generation: 0,
            filters_added: 2,
            live_total: 4,
            disposition: FilterReconcileDisposition::Submitted {
                skipped_filters: 0,
                retirement_held: false,
            },
            prior_withdrawal: None,
        }));

        emitter.emit(ActivationAuditEvent::RevisionRejected {
            principal: context.revision_owner.clone(),
            revision_id: context.revision_id.as_str().to_owned(),
            reason: "another consumer failed and this one was reverted".to_owned(),
            sid_failures: Vec::new(),
        });
        tracing::subscriber::with_default(subscriber, || {
            emitter.dispatch_observed(&context, ScopedDispatchReceipt::Reported(&report), true);
        });

        let audit = nrr_diagnostics::audit::AuditReader::new(audit_dir.path()).scan(
            &nrr_diagnostics::audit::AuditQueryFilter::new(),
            &DiagnosticsAudience::Machine,
        );
        assert_eq!(audit.len(), 1, "the receipt must add no activation event");
        assert_eq!(audit[0].kind, AuditEventKind::ReviewRejected.as_str());

        let reader = LogReader::new(log_dir.path());
        let read_for = |sid: &str| {
            reader.page_newest_first(
                &LogQueryFilter::new(),
                &DiagnosticsAudience::Principal(sid.to_owned()),
                None,
                10,
                &LogFileIndex::new(),
            )
        };
        let own = read_for("S-1-A");
        assert_eq!(own.events.len(), 1);
        let line = &own.events[0];
        assert_eq!(line.message_key, "diag.event.phase2-dispatch-observed");
        assert_eq!(line.principal.as_deref(), Some("S-1-A"));
        let payload = line.payload.as_ref().expect("observation facts");
        assert_eq!(payload["attempt"], "att-rejected");
        assert!(!payload.to_string().contains(context.revision_id.as_str()));
        assert!(read_for("S-1-B").events.is_empty());
    }

    /// One user's activation, rejection or rollback made every other session's
    /// GUI refresh and handed it that user's revision ids.
    #[test]
    fn a_users_revision_change_reaches_only_that_user() {
        let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let alice = bus.subscribe_as("gui-a".into(), Some("S-1-A".into()), Some(0));
        let bob = bus.subscribe_as("gui-b".into(), Some("S-1-B".into()), Some(0));
        let (emitter, _dir) = emitter_on(&bus);

        emitter.emit(ActivationAuditEvent::RevisionActivated {
            principal: "S-1-A".into(),
            revision_id: "rev-a".into(),
            previous_revision_id: None,
            succeeded_sids: vec!["S-1-A".into()],
            drift_sids: vec![],
        });
        emitter.emit(ActivationAuditEvent::RevisionRejected {
            principal: "S-1-A".into(),
            revision_id: "rev-a2".into(),
            reason: "test".into(),
            sid_failures: vec![],
        });
        emitter.emit(ActivationAuditEvent::RolledBack {
            principal: "S-1-A".into(),
            from_revision_id: Some("rev-a3".into()),
            to_revision_id: "rev-a".into(),
            correlation_id: "corr".into(),
            drift_count: 0,
        });

        assert_eq!(bus.peek_pending_for(&alice.subscription_id, 16).len(), 3);
        assert!(
            bus.peek_pending_for(&bob.subscription_id, 16).is_empty(),
            "another user must not see this user's revisions"
        );
    }

    /// The baseline is what every un-diverged user runs, so its change is news
    /// for all of them — addressing it to the `__baseline__` sentinel would
    /// reach nobody at all.
    #[test]
    fn a_baseline_revision_change_reaches_every_user() {
        let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let alice = bus.subscribe_as("gui-a".into(), Some("S-1-A".into()), Some(0));
        let bob = bus.subscribe_as("gui-b".into(), Some("S-1-B".into()), Some(0));
        let (emitter, _dir) = emitter_on(&bus);

        emitter.emit(ActivationAuditEvent::RevisionActivated {
            principal: nrr_storage::BASELINE_PRINCIPAL.into(),
            revision_id: "rev-base".into(),
            previous_revision_id: None,
            succeeded_sids: vec!["S-1-A".into(), "S-1-B".into()],
            drift_sids: vec![],
        });

        for sub in [&alice, &bob] {
            let pending = bus.peek_pending_for(&sub.subscription_id, 16);
            assert_eq!(pending.len(), 1);
            assert!(matches!(
                &pending[0].event,
                nrr_shared::ipc_payloads::StatusUpdateEvent::RevisionStatusChanged {
                    sid: None,
                    ..
                }
            ));
        }
    }

    /// A reset changes the rules in force as much as an activation does; a
    /// window left on the old table would put them back on its next apply.
    #[test]
    fn a_reset_to_baseline_tells_that_users_clients_to_reread() {
        let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let alice = bus.subscribe_as("gui-a".into(), Some("S-1-A".into()), Some(0));
        let bob = bus.subscribe_as("gui-b".into(), Some("S-1-B".into()), Some(0));
        let (emitter, _dir) = emitter_on(&bus);

        emitter.emit(ActivationAuditEvent::ResetToBaseline {
            principal: "S-1-A".into(),
            deleted_revisions: 2,
            correlation_id: "c-1".into(),
        });

        let pending = bus.peek_pending_for(&alice.subscription_id, 16);
        assert_eq!(pending.len(), 1);
        assert!(matches!(
            &pending[0].event,
            nrr_shared::ipc_payloads::StatusUpdateEvent::RevisionStatusChanged { status, sid, .. }
                if status == nrr_shared::ipc_payloads::REVISION_STATUS_RESET_TO_BASELINE
                    && sid.as_deref() == Some("S-1-A")
        ));
        assert!(bus.peek_pending_for(&bob.subscription_id, 16).is_empty());
    }

    /// A user already on the baseline lost nothing; nobody has to re-read.
    #[test]
    fn a_reset_that_deleted_nothing_announces_nothing() {
        let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let alice = bus.subscribe_as("gui-a".into(), Some("S-1-A".into()), Some(0));
        let (emitter, _dir) = emitter_on(&bus);

        emitter.emit(ActivationAuditEvent::ResetToBaseline {
            principal: "S-1-A".into(),
            deleted_revisions: 0,
            correlation_id: "c-1".into(),
        });

        assert!(bus.peek_pending_for(&alice.subscription_id, 16).is_empty());
    }

    // ── Audit payloads ───────────────────────────────────────────────────────

    /// A Windows path, a quote, a newline and control characters: what a
    /// rejection reason or a caller-supplied id may carry. Built from code
    /// points so the fixture carries no escapes of its own.
    fn nasty() -> String {
        [
            'C',
            ':',
            char::from(92u8),
            'p',
            char::from(34u8),
            char::from(10u8),
            char::from(13u8),
            char::from(9u8),
            char::from(1u8),
            char::from(31u8),
            'q',
        ]
        .into_iter()
        .collect()
    }

    fn payloads_in(dir: &std::path::Path) -> Vec<serde_json::Value> {
        nrr_diagnostics::audit::AuditReader::new(dir)
            .scan(
                &nrr_diagnostics::audit::AuditQueryFilter::new(),
                &nrr_shared::diagnostics_dto::DiagnosticsAudience::Machine,
            )
            .into_iter()
            .map(|e| {
                let raw = e.payload_summary_json.expect("a payload");
                serde_json::from_str(&raw).unwrap_or_else(|err| panic!("{err}: {raw}"))
            })
            .collect()
    }

    #[test]
    fn activation_payloads_carry_any_text_as_valid_json_and_the_chain_holds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let writer = Arc::new(AuditWriter::open(
            nrr_diagnostics::audit::writer::AuditWriterConfig::new(dir.path()),
        ));
        let emitter = ProductionActivationAuditEmitter::new(
            Arc::clone(&writer),
            Arc::new(ProductionIdGenerator::new()),
        );
        let n = nasty();
        emitter.emit(ActivationAuditEvent::RevisionSubmitted {
            principal: n.clone(),
            revision_id: n.clone(),
            content_hash: n.clone(),
            source: nrr_domain::rules_revision::RulesRevisionSource::GuiRulesEdit,
            correlation_id: n.clone(),
            was_dedup: false,
        });
        emitter.emit(ActivationAuditEvent::RevisionRejected {
            principal: n.clone(),
            revision_id: n.clone(),
            reason: n.clone(),
            sid_failures: vec![],
        });
        emitter.emit(ActivationAuditEvent::RollbackRequested {
            principal: n.clone(),
            target: n.clone(),
            correlation_id: n.clone(),
        });
        emitter.emit(ActivationAuditEvent::RevisionActivated {
            principal: n.clone(),
            revision_id: n.clone(),
            previous_revision_id: Some(n.clone()),
            succeeded_sids: vec![],
            drift_sids: vec![],
        });
        emitter.emit(ActivationAuditEvent::RolledBack {
            principal: n.clone(),
            from_revision_id: Some(n.clone()),
            to_revision_id: n.clone(),
            correlation_id: "corr".into(),
            drift_count: 0,
        });
        emitter.emit(ActivationAuditEvent::ActiveIntegrityRejected {
            principal: n.clone(),
            rejected_revision_id: n.clone(),
            reason: RevisionRejectReason::Tampered,
            rejected_user_rule_count: 1,
            trusted_source_revision_id: Some(n.clone()),
            trusted_user_rule_count: None,
            new_active_revision_id: None,
        });

        let payloads = payloads_in(dir.path());
        assert_eq!(payloads.len(), 6);
        let text = |i: usize, key: &str| payloads[i][key].as_str().map(str::to_owned);
        assert_eq!(text(0, "content_hash"), Some(n.clone()));
        assert_eq!(text(1, "reason"), Some(n.clone()));
        assert_eq!(text(2, "target"), Some(n.clone()));
        assert_eq!(text(3, "previous"), Some(n.clone()));
        assert_eq!(text(4, "from"), Some(n.clone()));
        assert_eq!(text(4, "to"), Some(n.clone()));
        assert_eq!(text(5, "trusted_source_revision_id"), Some(n.clone()));
        assert!(payloads[5]["new_active_revision_id"].is_null());
        assert!(writer.verify_chain(None).chain_ok);
    }

    /// A reader of the trail can tell a baseline revision from a user's and
    /// link it to the admitted request that wrote it: the submission carries
    /// the request's correlation id, every step the revision id.
    #[test]
    fn a_baseline_revision_is_named_as_such_and_linked_to_its_request() {
        let dir = tempfile::tempdir().expect("tempdir");
        let writer = Arc::new(AuditWriter::open(
            nrr_diagnostics::audit::writer::AuditWriterConfig::new(dir.path()),
        ));
        let emitter = ProductionActivationAuditEmitter::new(
            Arc::clone(&writer),
            Arc::new(ProductionIdGenerator::new()),
        );
        let baseline = || nrr_storage::BASELINE_PRINCIPAL.to_string();
        emitter.emit(ActivationAuditEvent::RevisionSubmitted {
            principal: baseline(),
            revision_id: "rev-base".into(),
            content_hash: "hash".into(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "rules-update-admin-1".into(),
            was_dedup: false,
        });
        emitter.emit(ActivationAuditEvent::RevisionActivated {
            principal: baseline(),
            revision_id: "rev-base".into(),
            previous_revision_id: None,
            succeeded_sids: vec![],
            drift_sids: vec![],
        });
        emitter.emit(ActivationAuditEvent::ResetToBaseline {
            principal: "S-1-A".into(),
            deleted_revisions: 1,
            correlation_id: "tui-reset-7".into(),
        });

        let payloads = payloads_in(dir.path());
        assert_eq!(payloads[0]["correlation_id"], "rules-update-admin-1");
        assert_eq!(payloads[0]["baseline"], true);
        assert_eq!(payloads[1]["baseline"], true);
        assert_eq!(payloads[2]["correlation_id"], "tui-reset-7");
        assert!(payloads[2].get("baseline").is_none(), "a user's reset");
    }

    /// Every step of one user's activation, rollback, reset or integrity
    /// refusal is that user's to read; another user sees none of it, and a
    /// baseline change is everyone's.
    #[test]
    fn a_users_activation_trail_is_read_by_that_user_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let writer = Arc::new(AuditWriter::open(
            nrr_diagnostics::audit::writer::AuditWriterConfig::new(dir.path()),
        ));
        let emitter = ProductionActivationAuditEmitter::new(
            Arc::clone(&writer),
            Arc::new(ProductionIdGenerator::new()),
        );
        let trail_of = |who: &str| {
            let p = || who.to_string();
            let rev = || format!("rev-{who}");
            vec![
                ActivationAuditEvent::RevisionSubmitted {
                    principal: p(),
                    revision_id: rev(),
                    content_hash: "hash".into(),
                    source: RulesRevisionSource::GuiRulesEdit,
                    correlation_id: "corr".into(),
                    was_dedup: false,
                },
                ActivationAuditEvent::DryRunRequested {
                    principal: p(),
                    revision_id: String::new(),
                    correlation_id: "corr".into(),
                },
                ActivationAuditEvent::TokenIssued {
                    principal: p(),
                    revision_id: rev(),
                    token: "tok".into(),
                    ttl_secs: 60,
                },
                ActivationAuditEvent::TokenConsumed {
                    principal: p(),
                    revision_id: rev(),
                    token: "tok".into(),
                },
                ActivationAuditEvent::ActivationStarted {
                    principal: p(),
                    revision_id: rev(),
                    attempt_id: "att".into(),
                    previous_revision_id: None,
                    sid_snapshot: vec![p()],
                    policy: ApplyFailurePolicy::AllOrNothing,
                },
                ActivationAuditEvent::PreFlightPassed {
                    principal: p(),
                    revision_id: rev(),
                    sids: vec![p()],
                },
                ActivationAuditEvent::PreFlightFailed {
                    principal: p(),
                    revision_id: rev(),
                    sid_failures: vec![(p(), "no".into())],
                },
                ActivationAuditEvent::PreFlightPassedButApplyFailed {
                    principal: p(),
                    revision_id: rev(),
                    sid_failures: vec![(p(), "no".into())],
                },
                ActivationAuditEvent::RevisionActivated {
                    principal: p(),
                    revision_id: rev(),
                    previous_revision_id: None,
                    succeeded_sids: vec![p()],
                    drift_sids: vec![],
                },
                ActivationAuditEvent::RevisionRejected {
                    principal: p(),
                    revision_id: rev(),
                    reason: "apply failed".into(),
                    sid_failures: vec![],
                },
                ActivationAuditEvent::RollbackRequested {
                    principal: p(),
                    target: "previous".into(),
                    correlation_id: "corr".into(),
                },
                ActivationAuditEvent::RolledBack {
                    principal: p(),
                    from_revision_id: Some(rev()),
                    to_revision_id: "rev-0".into(),
                    correlation_id: "corr".into(),
                    drift_count: 0,
                },
                ActivationAuditEvent::ResetToBaseline {
                    principal: p(),
                    deleted_revisions: 1,
                    correlation_id: "corr".into(),
                },
                ActivationAuditEvent::ActiveIntegrityRejected {
                    principal: p(),
                    rejected_revision_id: rev(),
                    reason: RevisionRejectReason::Unsigned,
                    rejected_user_rule_count: 1,
                    trusted_source_revision_id: None,
                    trusted_user_rule_count: None,
                    new_active_revision_id: None,
                },
            ]
        };
        let a_trail = trail_of("S-1-A");
        let per_user = a_trail.len();
        for event in a_trail.into_iter().chain(trail_of("S-1-B")) {
            emitter.emit(event);
        }
        emitter.emit(ActivationAuditEvent::RevisionActivated {
            principal: nrr_storage::BASELINE_PRINCIPAL.into(),
            revision_id: "rev-base".into(),
            previous_revision_id: None,
            succeeded_sids: vec![],
            drift_sids: vec![],
        });

        let reader = nrr_diagnostics::audit::AuditReader::new(dir.path());
        let seen_by = |audience: nrr_shared::diagnostics_dto::DiagnosticsAudience| {
            reader
                .scan(&nrr_diagnostics::audit::AuditQueryFilter::new(), &audience)
                .into_iter()
                .map(|e| e.payload_summary_json.expect("a payload"))
                .collect::<Vec<String>>()
        };
        let a_sees = seen_by(nrr_shared::diagnostics_dto::DiagnosticsAudience::Principal(
            "S-1-A".into(),
        ));
        assert_eq!(a_sees.len(), per_user + 1, "own trail plus the baseline");
        assert!(
            a_sees
                .iter()
                .all(|p| !p.contains("S-1-B") && !p.contains("rev-S-1-B")),
            "another user's steps leaked: {a_sees:?}"
        );
        assert!(
            a_sees.last().is_some_and(|p| !p.contains("sid")),
            "the baseline names nobody"
        );
        let machine = seen_by(nrr_shared::diagnostics_dto::DiagnosticsAudience::Machine);
        assert_eq!(machine.len(), per_user * 2 + 1);
        assert!(writer.verify_chain(None).chain_ok);
    }

    /// An import and a refusal each land under their own kind, not under the
    /// approval or activation they used to be filed as.
    #[test]
    fn an_import_and_a_rejection_are_recorded_as_what_they_are() {
        let dir = tempfile::tempdir().expect("tempdir");
        let writer = Arc::new(AuditWriter::open(
            nrr_diagnostics::audit::writer::AuditWriterConfig::new(dir.path()),
        ));
        let emitter = ProductionActivationAuditEmitter::new(
            Arc::clone(&writer),
            Arc::new(ProductionIdGenerator::new()),
        );
        let submitted = |source| ActivationAuditEvent::RevisionSubmitted {
            principal: "S-1-A".into(),
            revision_id: "rev-1".into(),
            content_hash: "hash".into(),
            source,
            correlation_id: "corr".into(),
            was_dedup: false,
        };
        emitter.emit(submitted(RulesRevisionSource::PresetImport));
        emitter.emit(submitted(RulesRevisionSource::GuiRulesEdit));
        emitter.emit(ActivationAuditEvent::RevisionRejected {
            principal: "S-1-A".into(),
            revision_id: "rev-1".into(),
            reason: "apply failed".into(),
            sid_failures: vec![],
        });

        let events: Vec<(String, String, String)> =
            nrr_diagnostics::audit::AuditReader::new(dir.path())
                .scan(
                    &nrr_diagnostics::audit::AuditQueryFilter::new(),
                    &nrr_shared::diagnostics_dto::DiagnosticsAudience::Machine,
                )
                .into_iter()
                .map(|e| (e.kind, e.result, e.reason_code))
                .collect();
        let row = |kind: &str, result: &str, reason: &str| {
            (kind.to_string(), result.to_string(), reason.to_string())
        };
        assert_eq!(
            events,
            vec![
                row("import_created", "success", "import.candidate_created"),
                row("review_approved", "success", "review.approved"),
                row("review_rejected", "failure", "apply.failed"),
            ]
        );
    }

    #[test]
    fn recovery_payloads_carry_any_text_as_valid_json_and_the_chain_holds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let writer = Arc::new(AuditWriter::open(
            nrr_diagnostics::audit::writer::AuditWriterConfig::new(dir.path()),
        ));
        let sink = ProductionRecoveryAuditSink::new(
            Arc::clone(&writer),
            Arc::new(ProductionIdGenerator::new()),
        );
        let n = nasty();
        for record in [
            RecoveryAuditRecord::RecoveryStarted {
                attempt_id: n.clone(),
                phase_found: n.clone(),
            },
            RecoveryAuditRecord::RollbackDeferred {
                attempt_id: n.clone(),
                reason: n.clone(),
            },
            RecoveryAuditRecord::ManualActionRequired {
                attempt_id: n.clone(),
                reason: n.clone(),
            },
            RecoveryAuditRecord::SafeDisableExecuted {
                correlation_id: n.clone(),
                reason: n.clone(),
            },
        ] {
            sink.emit(record).expect("append");
        }

        let payloads = payloads_in(dir.path());
        assert_eq!(payloads.len(), 4);
        assert_eq!(payloads[0]["phase"].as_str(), Some(n.as_str()));
        for p in &payloads[1..] {
            assert_eq!(p["reason"].as_str(), Some(n.as_str()), "{p}");
        }
        assert_eq!(payloads[3]["correlation_id"].as_str(), Some(n.as_str()));
        assert!(writer.verify_chain(None).chain_ok);
    }

    // ── ProductionApplyMarkerStore ───────────────────────────────────────────

    #[test]
    fn marker_store_read_returns_none_when_file_absent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProductionApplyMarkerStore::new(dir.path());
        assert!(store.read().expect("read marker").is_none());
    }

    #[test]
    fn marker_store_round_trips_marker_through_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProductionApplyMarkerStore::new(dir.path());
        let marker = ApplyAttemptMarker {
            attempt_id: "att-test-1".into(),
            active_revision_id: "rev-test-1".into(),
            phase: ApplyPhase::Applying,
            started_at_epoch_secs: 1_700_000_000,
            last_step_at_epoch_secs: 1_700_000_005,
            intended_rollback_to: Some("rev-prev".into()),
            correlation_id: "corr-1".into(),
        };
        store.write(&marker).expect("write");
        assert_eq!(store.read().expect("read marker"), Some(marker));
    }

    /// The `correlation_id` comes from the caller. Hand-escaping only the quote
    /// meant a backslash in it wrote a marker that could not be read back — and
    /// an unreadable marker reads as "nothing was in flight", so a crash
    /// mid-apply recovered by proceeding instead of rolling back.
    #[test]
    fn a_marker_survives_a_correlation_id_full_of_json_metacharacters() {
        // Built from code points so the literals here carry no escapes of their
        // own — what is under test is escaping, and a doubly-escaped fixture
        // proves nothing.
        let bs = char::from(92u8);
        let quote = char::from(34u8);
        let newline = char::from(10u8);
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProductionApplyMarkerStore::new(dir.path());
        let marker = ApplyAttemptMarker {
            attempt_id: format!("att{bs}1"),
            active_revision_id: format!("rev{quote}1"),
            phase: ApplyPhase::RollbackRequired,
            started_at_epoch_secs: 1,
            last_step_at_epoch_secs: 2,
            intended_rollback_to: Some(format!("rev{newline}prev")),
            correlation_id: format!("corr{bs}{quote}{newline}1"),
        };
        store.write(&marker).expect("write");
        assert_eq!(store.read().expect("read marker"), Some(marker));
    }

    #[test]
    fn marker_store_clear_removes_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProductionApplyMarkerStore::new(dir.path());
        let marker = ApplyAttemptMarker {
            attempt_id: "att-clear".into(),
            active_revision_id: "rev-clear".into(),
            phase: ApplyPhase::Applied,
            started_at_epoch_secs: 0,
            last_step_at_epoch_secs: 0,
            intended_rollback_to: None,
            correlation_id: "corr-clear".into(),
        };
        store.write(&marker).expect("write");
        assert!(store.read().expect("read marker").is_some());
        store.clear().expect("clear");
        assert!(store.read().expect("read marker").is_none());
    }

    #[test]
    fn marker_store_clear_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProductionApplyMarkerStore::new(dir.path());
        // Calling clear on an absent file must not error.
        store.clear().expect("clear on absent");
        store.clear().expect("clear again");
    }

    // ── run_crash_recovery_on_startup ─────────────────────────────────────────

    #[test]
    fn crash_recovery_no_marker_returns_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outcome = run_crash_recovery_on_startup(
            dir.path(),
            None, // no audit writer is fine when there is no marker
            Arc::new(ProductionIdGenerator::new()),
        );
        assert_eq!(outcome, CrashRecoveryOutcome::Clean);
    }

    #[test]
    fn startup_preserves_pending_marker_and_warns_with_or_without_audit() {
        for audit_available in [true, false] {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = ProductionApplyMarkerStore::new(dir.path());
            let marker = ApplyAttemptMarker {
                attempt_id: "att-pending".into(),
                active_revision_id: "rev-new".into(),
                phase: ApplyPhase::Applying,
                started_at_epoch_secs: 1,
                last_step_at_epoch_secs: 1,
                intended_rollback_to: Some("rev-old".into()),
                correlation_id: "corr-pending".into(),
            };
            store.write(&marker).expect("write marker");
            let writer = audit_available.then(|| {
                Arc::new(AuditWriter::open(
                    nrr_diagnostics::audit::writer::AuditWriterConfig::new(
                        dir.path().join("audit"),
                    ),
                ))
            });
            let outcome = run_crash_recovery_on_startup(
                dir.path(),
                writer.clone(),
                Arc::new(ProductionIdGenerator::new()),
            );
            assert_eq!(store.read().expect("read marker"), Some(marker.clone()));
            assert!(matches!(outcome, CrashRecoveryOutcome::Deferred { .. }));
            let mut report = crate::managers::BootstrapReport::default();
            outcome.record_in(&mut report);
            assert!(
                !report.blocking,
                "pending recovery must not stop enforcement"
            );
            assert_eq!(
                report.worst_severity,
                crate::state::ServiceHealthSeverity::Warning
            );

            let mut failed = marker;
            failed.phase = ApplyPhase::FailedRequiresManualAction;
            store.write(&failed).expect("write failed marker");
            let outcome = run_crash_recovery_on_startup(
                dir.path(),
                writer,
                Arc::new(ProductionIdGenerator::new()),
            );
            let mut report = crate::managers::BootstrapReport::default();
            outcome.record_in(&mut report);
            assert!(report.blocking, "manual recovery must remain a blocker");
            assert_eq!(store.read().expect("read failed marker"), Some(failed));
        }
    }

    #[test]
    fn crash_recovery_invalid_utf8_marker_is_not_clean() {
        assert_unreadable_marker_is_reported(&[0xff]);
    }

    #[test]
    fn crash_recovery_truncated_json_marker_is_not_clean() {
        assert_unreadable_marker_is_reported(br#"{"phase":"applying"#);
    }

    #[test]
    fn crash_recovery_oversized_marker_is_refused() {
        let marker = ApplyAttemptMarker {
            attempt_id: "att-oversized".into(),
            active_revision_id: "rev-oversized".into(),
            phase: ApplyPhase::Applying,
            started_at_epoch_secs: 1,
            last_step_at_epoch_secs: 1,
            intended_rollback_to: None,
            correlation_id: "corr-oversized".into(),
        };
        let mut bytes = ProductionApplyMarkerStore::marker_to_json(&marker).into_bytes();
        bytes.resize(
            2 * nrr_shared::ipc_transport::IPC_MAX_MESSAGE_BYTES + 1,
            b' ',
        );
        assert_unreadable_marker_is_reported(&bytes);
    }

    fn assert_unreadable_marker_is_reported(bytes: &[u8]) {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker_path = dir.path().join("apply_marker.json");
        std::fs::write(&marker_path, bytes).expect("write marker fixture");
        assert_marker_read_problem_is_reported(dir.path());
        assert_eq!(std::fs::read(&marker_path).expect("marker remains"), bytes);
    }

    #[test]
    fn crash_recovery_marker_io_error_is_not_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker_path = dir.path().join("apply_marker.json");
        std::fs::create_dir(&marker_path).expect("create directory in place of marker");
        assert_marker_read_problem_is_reported(dir.path());
        assert!(
            marker_path.is_dir(),
            "unexpected entry must remain in place"
        );
    }

    fn assert_marker_read_problem_is_reported(data_dir: &std::path::Path) {
        let outcome =
            run_crash_recovery_on_startup(data_dir, None, Arc::new(ProductionIdGenerator::new()));
        assert_ne!(outcome, CrashRecoveryOutcome::Clean);
        let mut report = crate::managers::BootstrapReport::default();
        outcome.record_in(&mut report);
        assert!(
            !report.phases.is_empty(),
            "marker read failure must reach health"
        );
    }

    #[test]
    fn an_audit_failure_postpones_recovery_without_holding_the_start() {
        let outcome = outcome_of(RecoveryExecutionResult::AuditWriteFailed {
            detail: "disk full".into(),
        });
        assert!(matches!(outcome, CrashRecoveryOutcome::Deferred { .. }));
        let mut report = crate::managers::BootstrapReport::default();
        outcome.record_in(&mut report);
        assert!(!report.blocking);
        assert_eq!(
            report.worst_severity,
            crate::state::ServiceHealthSeverity::Warning
        );
    }
}
