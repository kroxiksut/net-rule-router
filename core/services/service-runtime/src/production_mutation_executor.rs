//! Production [`MutationExecutor`] backed by
//! [`ActivationCoordinator`].
//!
//! Handles `MutationKind::RulesUpdate` end-to-end through the
//! coordinator's revision lifecycle:
//! - `preview` → `submit_candidate` (idempotent dedup) +
//!   `dry_run_rules` → `ReviewSummaryResponse`
//! - `execute` → `submit_candidate` + `issue_confirmation_token` +
//!   `activate` → `MutationOutcome`
//! - `rollback` → `rollback_to(target)` → `MutationOutcome`
//! - `safe_disable` → `crash_recovery::execute_safe_disable` (audit +
//!   confirmation) THEN the caller's own pause via the routing-pause
//!   coordinator, resumable by their routing-pause toggle. Other users keep
//!   their routing. Requires `with_pause_coordinator`; refused with
//!   `apply-layer-unavailable` without it.
//!
//! Other `MutationKind` variants (`RouteBindingsUpdate`, `PresetImport`,
//! `PresetExport`, `SettingsExport`) return a structured "not yet
//! implemented" result. `RouteBindingsUpdate` is intentionally NOT
//! routed here — per-SID route policy has its own dedicated
//! `RoutePolicyUpdate` IPC op.
//!
//! Wire payload schema for `RulesUpdate` (kebab-case JSON):
//! ```json
//! {
//!   "rules-json": "<serialised RulesRevisionContent>",
//!   "content-hash": "<sha-256 hex>",
//!   "correlation-id": "<ipc request id>"
//! }
//! ```

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::activation_coordinator::{
    ActivationCoordinator, ActivationOutcome, ApplyFailurePolicy, CandidateSubmission,
    ConfirmationToken, DryRunSummary, PolicyError, PreFlightCategory, PreFlightWarning,
    RollbackTarget,
};
use crate::crash_recovery::{
    execute_safe_disable, RecoveryAuditSink, SafeDisableOutcome, SafeDisableRequest,
};
use crate::ipc_handlers::event_bus::EventBus;
use crate::ipc_handlers::mutation_token_store::StoredMutation;
use crate::ipc_handlers::operation_status_store::OperationError;
use crate::ipc_handlers::payloads::{
    MutationKind, ReviewRiskLevel, ReviewSummaryResponse, SecurityAlertMutationPayload,
};
use crate::ipc_handlers::providers::{
    rule_edits_allowed_for, MutationExecutor, MutationOutcome, RoutePolicyApplyTrigger,
    ServiceStabilityConfigProvider, RULES_LOCKED_ERROR_CODE, RULES_LOCKED_MESSAGE,
};
use crate::tamper_bootstrap::{
    mutation_refused_by_alert, SECURITY_ALERT_GATE_CODE, SECURITY_ALERT_GATE_MESSAGE,
};
use nrr_diagnostics::audit::alert::{SecurityAlertState, SecurityAlertsRepository};
use nrr_domain::canonical::{CanonicalProfile, CanonicalRuleBook, CanonicalRuleSet};
use nrr_domain::preset_canonicalize::{canonicalize_preset_rules, PresetRulesCanonicalizeOutcome};
use nrr_domain::preset_validation::{
    validate_preset_bytes, PresetFileValidationOutcome, PresetImportRejectedReason,
};
use nrr_domain::revision::RevisionId;
use nrr_domain::rule_value_validation::RefusedRuleValue;
use nrr_domain::rules_file::HostPlatform;
use nrr_domain::rules_json_codec;
use nrr_domain::rules_revision::{RevisionStatus, RulesRevisionContent, RulesRevisionSource};
use nrr_domain::{AdapterIdentity, BindingSource, RouteBehaviorMode, RouteBinding, RouteRole};
use nrr_shared::ipc_payloads::RiskSignalDto;
use nrr_shared::ipc_payloads::{
    CrossSetDuplicateDto, PresetImportPayload, PresetImportPayloadError, PresetImportTarget,
    RollbackTargetDto, StatusUpdateEvent,
};
use nrr_shared::rules_json;
use rusqlite::Connection;

/// 5-minute TTL for the *internal* coordinator confirmation token. The
/// IPC-side confirmation token (handled by `MutationTokenStore`) has
/// its own TTL; the coordinator token is consumed within milliseconds
/// of issue inside `execute_rules_update` and never returns to the
/// caller, so the TTL here is only a defensive ceiling.
const COORDINATOR_TOKEN_TTL_SECS: i64 = 60;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RulesUpdatePayload {
    rules_json: String,
    content_hash: String,
    #[serde(default)]
    correlation_id: Option<String>,
}

pub struct ProductionMutationExecutor {
    coordinator: Arc<ActivationCoordinator>,
    /// Recovery audit sink for `safe_disable`. When `None`,
    /// safe-disable returns `audit-unavailable`. Wired by
    /// `runtime_deps.rs` once the production audit writer is present.
    recovery_audit_sink: Option<Arc<dyn RecoveryAuditSink>>,
    /// Security alerts: read by the tamper gate, written by ack/resolve.
    /// `None` leaves the gate open and makes ack/resolve answer
    /// `alerts-store-unavailable`.
    alerts_repo: Option<Arc<dyn SecurityAlertsRepository>>,
    /// State DB connection used by the real
    /// risk-scoring path to load the previous active revision via
    /// `RevisionsRepository::get_active`. When `None`, the executor
    /// falls back to the count-based heuristic
    /// ([`classify_risk_heuristic`]) — keeping older tests that don't
    /// construct a full DB working.
    state_conn: Option<Arc<Mutex<Connection>>>,
    /// Event bus for emitting `MutationProgress`
    /// push events at execute() lifecycle boundaries. When `None`,
    /// progress emission is suppressed (older tests, runtime paths
    /// where the GUI doesn't care about per-mutation progress).
    event_bus: Option<Arc<EventBus>>,
    /// Recompile hook fired after a `RulesResetToBaseline`
    /// so the caller's live WFP enforcement falls back to the baseline
    /// rules immediately (same `on_policy_changed(sid)` trigger
    /// `RoutePolicyUpdate` uses). `rules-update` / `preset-import` don't
    /// need this — they recompile inside `ActivationCoordinator::activate`
    /// — but a reset bypasses activation (it deletes, it doesn't activate).
    /// When `None` (tests / recovery-blocked startup) the state is reset
    /// and live recompile is skipped.
    apply_trigger: Option<Arc<dyn RoutePolicyApplyTrigger>>,
    /// Routing-pause coordinator, so
    /// `safe_disable` performs the REAL teardown (remove every active SID's WFP
    /// filters + persist the pause flag) instead of an audit-only no-op. When
    /// `None` (WFP/orchestrator unavailable, or tests) safe-disable falls back
    /// to audit-only and reports the apply layer as unavailable.
    pause_coordinator: Option<Arc<crate::routing_pause::RoutingPauseCoordinator>>,
    /// Reader for the machine-wide administrative rules lock. Enforced here —
    /// not only at the IPC handler — because this is where mutations actually
    /// land, and because the companion-domain author submits through this
    /// executor without passing any handler at all. `None` leaves the gate
    /// open (degraded boot / tests).
    stability: Option<Arc<dyn ServiceStabilityConfigProvider>>,
    /// Whose application section incoming rules belong to, which decides how
    /// their names are spelled: always the host outside tests.
    host_platform: HostPlatform,
    /// The audit trail an administrator's chain restart is written to. `None`
    /// refuses the restart as `audit-unavailable`.
    audit_writer: Option<Arc<nrr_diagnostics::AuditWriter>>,
    /// Screens new network rules against this machine's links and pool.
    /// `None` accepts them on their values alone.
    network_screen: Option<Arc<dyn NetworkRuleScreen>>,
    /// Refuses a new rule naming a folder in another user's profile. `None`
    /// accepts such rules, which enforcement then leaves unread.
    path_coverage: Option<Arc<crate::app_path_coverage::AppPathCoverage>>,
}

impl ProductionMutationExecutor {
    pub fn new(coordinator: Arc<ActivationCoordinator>) -> Self {
        Self {
            host_platform: HostPlatform::compiled(),
            coordinator,
            recovery_audit_sink: None,
            alerts_repo: None,
            state_conn: None,
            event_bus: None,
            apply_trigger: None,
            pause_coordinator: None,
            stability: None,
            audit_writer: None,
            network_screen: None,
            path_coverage: None,
        }
    }

    /// Attach the runtime screen for new network rules.
    pub fn with_network_screen(mut self, screen: Arc<dyn NetworkRuleScreen>) -> Self {
        self.network_screen = Some(screen);
        self
    }

    /// Attach the profile check for new rules by program path.
    pub fn with_path_coverage(
        mut self,
        coverage: Arc<crate::app_path_coverage::AppPathCoverage>,
    ) -> Self {
        self.path_coverage = Some(coverage);
        self
    }

    /// Attach the audit trail so an administrator can restart its chain.
    pub fn with_audit_writer(mut self, writer: Arc<nrr_diagnostics::AuditWriter>) -> Self {
        self.audit_writer = Some(writer);
        self
    }

    /// Attach the reader for the machine-wide administrative rules lock, so a
    /// non-elevated submission is refused where mutations are applied rather
    /// than only where they arrive.
    pub fn with_stability_provider(
        mut self,
        provider: Arc<dyn ServiceStabilityConfigProvider>,
    ) -> Self {
        self.stability = Some(provider);
        self
    }

    /// Attaches the per-SID recompile trigger so a
    /// `RulesResetToBaseline` re-applies the baseline rules to the
    /// caller's live WFP filters. Without it, the reset still clears the
    /// stored divergence (read-through resumes on the next snapshot/apply)
    /// but does not eagerly recompile.
    /// Test seam: canonicalize as another platform's service would.
    #[doc(hidden)]
    pub fn with_host_platform(mut self, platform: HostPlatform) -> Self {
        self.host_platform = platform;
        self
    }

    pub fn with_apply_trigger(mut self, trigger: Arc<dyn RoutePolicyApplyTrigger>) -> Self {
        self.apply_trigger = Some(trigger);
        self
    }

    /// Attaches the routing-pause coordinator so
    /// `safe_disable` really tears down enforcement (per-active-SID
    /// `remove_for_sid` + persisted pause) via the same path the routing-pause
    /// toggle uses. Without it, `safe_disable` is audit-only and reports the
    /// apply layer unavailable.
    pub fn with_pause_coordinator(
        mut self,
        coordinator: Arc<crate::routing_pause::RoutingPauseCoordinator>,
    ) -> Self {
        self.pause_coordinator = Some(coordinator);
        self
    }

    /// Attaches the event bus so `execute()` emits
    /// `StatusUpdateEvent::MutationProgress` at start (`phase:
    /// "started"`) and end (`phase: "completed"` / `"failed"`). The
    /// GUI's `MutationsModel` consumes these via the
    /// `StatusUpdatesSubscribe` push channel to drive `hasInFlight`
    /// state without polling.
    pub fn with_event_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.event_bus = Some(bus);
        self
    }

    /// Attaches the state DB connection so the
    /// dry-run path can load the previous active revision and run
    /// [`nrr_domain::risk::score_candidate`] over a real
    /// `StructuralDiff` instead of the count-based heuristic.
    pub fn with_state_conn(mut self, conn: Arc<Mutex<Connection>>) -> Self {
        self.state_conn = Some(conn);
        self
    }

    /// Attaches a recovery audit sink so `safe_disable` can
    /// run. Until an apply-layer suspension hook is defined,
    /// `apply_available` is hardcoded to `true` here (the caller has
    /// already validated the IPC-level confirmation token via
    /// `MutationTokenStore`; the upstream
    /// [`crate::ipc_handlers::product_impact_disable`] handler is the
    /// one place that reaches `safe_disable`).
    pub fn with_recovery_audit_sink(mut self, sink: Arc<dyn RecoveryAuditSink>) -> Self {
        self.recovery_audit_sink = Some(sink);
        self
    }

    /// Attaches the security alerts repository: arms the tamper gate and lets
    /// `SecurityAlertAck` / `SecurityAlertResolve` run.
    pub fn with_alerts_repo(mut self, repo: Arc<dyn SecurityAlertsRepository>) -> Self {
        self.alerts_repo = Some(repo);
        self
    }

    fn parse_rules_payload(
        payload: &serde_json::Value,
    ) -> Result<RulesUpdatePayload, OperationError> {
        let parsed =
            serde_json::from_value::<RulesUpdatePayload>(payload.clone()).map_err(|e| {
                OperationError {
                    args: Default::default(),
                    code: "malformed-payload".into(),
                    message: format!("RulesUpdate payload invalid: {e}"),
                }
            })?;
        match unrecognized::unreadable_submitted_rule(&parsed.rules_json) {
            Some(refusal) => Err(refusal),
            None => Ok(parsed),
        }
    }

    /// The gates `submit_candidate` enforces (rule shape, control characters,
    /// rule values), run early so a preview refuses the same rules the execute
    /// would. `Some` is the summary the preview answers with.
    fn submission_gate_refusal(
        &self,
        rules_json: &str,
        principal: &str,
    ) -> Option<ReviewSummaryResponse> {
        match self.content_gate(rules_json, principal)? {
            ContentRefusal::Values(refused) => Some(invalid_rule_value_summary(&refused)),
            ContentRefusal::Other(error) => Some(refused_summary(&error)),
        }
    }

    /// The content gates a book passes before it is put into force, whether
    /// it arrives as an edit or comes back from history.
    fn content_gate(&self, rules_json: &str, principal: &str) -> Option<ContentRefusal> {
        // First, as on the execute path: a network that would cut a link is
        // refused whatever else the book holds.
        if let Some(error) = self.network_refusal(rules_json, principal) {
            return Some(ContentRefusal::Other(error));
        }
        let carried = self.coordinator.rules_json_in_force_for(principal);
        if let Some((rule_id, reason)) =
            crate::activation_coordinator::unsupported_rule_shape(rules_json, carried.as_deref())
        {
            return Some(ContentRefusal::Other(unsupported_rule_shape_error(
                &rule_id, reason,
            )));
        }
        if let Some(hit) = crate::activation_coordinator::control_character_in_rules(rules_json) {
            return Some(ContentRefusal::Other(control_character_error(
                &hit.rule_id,
                hit.field,
            )));
        }
        let refused = crate::activation_coordinator::rules_with_refused_values(
            rules_json,
            carried.as_deref(),
        );
        if !refused.is_empty() {
            return Some(ContentRefusal::Values(refused));
        }
        if let Some(network) =
            crate::activation_coordinator::network_on_both_routes(rules_json, carried.as_deref())
        {
            return Some(ContentRefusal::Other(network_on_both_routes_error(
                &network,
            )));
        }
        crate::activation_coordinator::folder_on_both_routes(rules_json, carried.as_deref())
            .map(|folder| ContentRefusal::Other(folder_on_both_routes_error(&folder)))
    }

    /// Defense-in-depth rule caps on every write: the user's own rules up to
    /// the Free cap, app-authored ones up to their allowance against the book
    /// in force for `principal` — a crafted payload marking rules `auto` must
    /// not escape both, and a book saved before the budget must stay editable.
    /// Counted with the domain's one cap function over the SAME decoder the
    /// apply layer uses; a string that does not decode is refused downstream,
    /// never applied. Write path only: the activation integrity gate keeps its
    /// own check so a stored revision is never refused after the fact.
    fn enforce_free_rule_cap(
        &self,
        rules_json: &str,
        principal: &str,
    ) -> Result<(), OperationError> {
        let Ok(dto) = nrr_shared::rules_json::from_canonical_string(rules_json) else {
            return Ok(());
        };
        let flags = || {
            dto.primary
                .iter()
                .chain(dto.secondary.iter())
                .map(|rule| rule.origin.is_none())
        };
        let incoming_auto = flags().filter(|own| !own).count();
        // Only a write that carries more than the budget pays for reading the
        // book it replaces.
        let auto_limit = if incoming_auto > nrr_domain::auto_rule_budget::MAX_AUTO_RULES {
            let carried = self
                .coordinator
                .rules_json_in_force_for(principal)
                .and_then(|json| nrr_shared::rules_json::from_canonical_string(&json).ok())
                .map_or(0, |book| {
                    book.primary
                        .iter()
                        .chain(book.secondary.iter())
                        .filter(|rule| rule.origin.is_some())
                        .count()
                });
            nrr_domain::auto_rule_budget::auto_rule_allowance(carried)
        } else {
            nrr_domain::auto_rule_budget::MAX_AUTO_RULES
        };
        match nrr_domain::validation::rule_cap_excess(flags(), Some(auto_limit)) {
            None => Ok(()),
            Some(nrr_domain::validation::RuleCapExcess::User { count, limit }) => {
                Err(OperationError {
                    args: Default::default(),
                    code: "rule-cap-exceeded".into(),
                    message: format!(
                        "Up to {limit} active rules are allowed; this revision has {count}."
                    ),
                })
            }
            Some(nrr_domain::validation::RuleCapExcess::Auto { count, limit }) => {
                Err(OperationError {
                    args: Default::default(),
                    code: "auto-rule-cap-exceeded".into(),
                    message: format!(
                        "Up to {limit} app-added rules are allowed; this revision has {count}."
                    ),
                })
            }
        }
    }

    /// Re-spell the incoming rule book the one canonical way, and re-hash it.
    ///
    /// A client can send a rule book that never went through validation, so
    /// `Cloud.exe` and `cloud.exe` arrive as two different payloads with two
    /// different content hashes — and since the hash is what dedupes
    /// revisions, the same rule set became a NEW revision every time the
    /// spelling flipped, which the apply layer then saw as a rule added and
    /// removed on every pass. Canonicalizing here makes the two identical
    /// before anything downstream compares them.
    ///
    /// A payload we cannot decode keeps its bytes: rejecting it is the
    /// validation layer's call. The hash is always the service's own — a
    /// client's wrong one would dedupe to the active revision and answer
    /// "already active" without applying anything.
    fn canonicalize_rules_payload(payload: &mut RulesUpdatePayload, platform: HostPlatform) {
        let canonical = serde_json::from_str::<nrr_shared::rules_json::CanonicalRulesJsonV1>(
            &payload.rules_json,
        )
        .ok()
        .and_then(|dto| nrr_domain::rules_json_codec::decode(dto, platform).ok())
        .and_then(|content| {
            nrr_shared::rules_json::to_canonical_string(&nrr_domain::rules_json_codec::encode(
                &content,
            ))
            .ok()
        });
        if let Some(canonical) = canonical {
            payload.rules_json = canonical;
        }
        let mut hasher = Sha256::new();
        hasher.update(payload.rules_json.as_bytes());
        payload.content_hash = format!("{:x}", hasher.finalize());
    }

    fn submission_from(
        payload: &RulesUpdatePayload,
        fallback_correlation: &str,
        principal: &str,
    ) -> CandidateSubmission {
        CandidateSubmission {
            // The caller's principal (own SID for a
            // `UserScopedMutation`, or baseline for an elevated
            // `MutationRequest`), threaded from `IpcRequestContext.caller_stored()`
            // by the submit handler.
            principal: principal.to_string(),
            rules_json: payload.rules_json.clone(),
            content_hash: payload.content_hash.clone(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: payload
                .correlation_id
                .clone()
                .unwrap_or_else(|| fallback_correlation.to_string()),
            risk_level: None,
            review_summary_json: None,
        }
    }

    fn preview_rules_update(
        &self,
        payload: &serde_json::Value,
        principal: &str,
    ) -> ReviewSummaryResponse {
        let mut parsed = match Self::parse_rules_payload(payload) {
            Ok(p) => p,
            Err(e) => return refused_summary(&e),
        };
        // Same spelling the execute path will store, so the preview scores and
        // dedupes against exactly what would be applied.
        Self::canonicalize_rules_payload(&mut parsed, self.host_platform);
        self.carry_unrecognized(&mut parsed, principal);
        if keeps_inactive(payload) {
            self.carry_inactive(&mut parsed, principal);
        }
        if let Err(e) = self.enforce_free_rule_cap(&parsed.rules_json, principal) {
            return refused_summary(&e);
        }
        if let Some(refusal) = self.submission_gate_refusal(&parsed.rules_json, principal) {
            return refusal;
        }
        // Edits only: a file read in keeps such a line (`profile_paths`).
        if let Some(e) = self.foreign_profile_refusal(&parsed.rules_json, principal) {
            return refused_summary(&e);
        }
        if let Some(e) = self.moved_rules_refusal(
            &parsed.rules_json,
            rules_update_base(payload, principal),
            principal,
        ) {
            return refused_summary(&e);
        }
        // The score is reflected back into the wire `ReviewSummaryResponse`.
        let scored = self.score_candidate_for_payload(&parsed.rules_json, principal);
        // Planned from the payload, NOT from a stored candidate. This is a read
        // operation; submitting one made it write a revision row per press of
        // the preview button, and those rows then showed up in the user's
        // pending list as edits they never made.
        let summary = self
            .coordinator
            .dry_run_rules(principal, &parsed.rules_json, "ipc-dry-run");
        let mut response =
            dry_run_to_review_summary(&summary, scored, self.coordinator.failure_policy());
        response.cross_set_duplicates =
            cross_set_duplicates_of(&parsed.rules_json, self.host_platform);
        response
    }

    /// Computes the [`RiskAssessment`] for the
    /// candidate against the currently-active revision. Returns
    /// `None` when:
    /// - The executor has no state DB connection wired (older test
    ///   fixtures, recovery-blocked startup);
    /// - The candidate's `rules_json` fails to decode (`malformed_summary`
    ///   already handled it upstream);
    /// - Any storage failure on `get_active` — degrades to the
    ///   count-based heuristic so a transient lock doesn't break the
    ///   dry-run path.
    ///
    /// `None` means "no real scoring; fall back to heuristic". `Some`
    /// carries the wire-shaped (`ReviewRiskLevel`,
    /// `Vec<RiskSignalDto>`) ready for the response.
    fn score_candidate_for_payload(
        &self,
        rules_json: &str,
        principal: &str,
    ) -> Option<ScoredCandidate> {
        let conn = self.state_conn.as_ref()?;
        let candidate_book = decode_rule_book(rules_json, self.host_platform)?;
        // Against the book the caller is under: their own once they diverged,
        // the baseline until then — never the baseline over their own.
        let prev_book = load_active_rule_book(conn, principal, self.host_platform);

        let prev_profile = prev_book.map(|book| profile_for(conn, principal, book));
        let next_profile = profile_for(conn, principal, candidate_book);

        let diff = nrr_domain::review::compute_diff(prev_profile.as_ref(), &next_profile);
        let assessment = nrr_domain::risk::score_candidate(
            &diff,
            &nrr_domain::revision::RevisionSource::DirectEdit,
        );

        let wire_signals: Vec<RiskSignalDto> =
            assessment.signals.iter().map(RiskSignalDto::from).collect();
        // Project the domain ReviewSummary (per-rule
        // diff buckets) into wire `RuleSummaryEntryDto` vectors so
        // the GUI's ReviewDiffDialog renders the three columns with
        // real content.
        let review = diff.to_review_summary();
        Some(ScoredCandidate {
            level: assessment.level.into(),
            signals: wire_signals,
            rules_added: review.rules_added.iter().map(map_rule_entry).collect(),
            rules_removed: review.rules_removed.iter().map(map_rule_entry).collect(),
            rules_modified: review.rules_modified.iter().map(map_rule_entry).collect(),
            rules_retargeted: review.rules_retargeted.iter().map(map_rule_entry).collect(),
        })
    }

    /// The administrative rules lock and the tamper gate, enforced where every
    /// writer lands. The IPC handler refuses the same submissions earlier with
    /// a typed wire code; the rule author reaches this executor without any
    /// handler, so this is the gate that holds for it.
    fn gate_refusal(&self, stored: &StoredMutation, principal: &str) -> Option<OperationError> {
        let error = self.refusal_at_gate(stored.kind, stored.caller_is_elevated)?;
        if error.code == RULES_LOCKED_ERROR_CODE {
            tracing::warn!(
                target: "nrr::mutation::execute",
                msg_key = "prod-mutation-locked",
                kind = ?stored.kind,
                principal = %principal,
                "mutation refused — rule changes are locked by the administrator",
            );
        } else {
            tracing::warn!(
                target: "nrr::mutation::execute",
                msg_key = "prod-mutation-security-alert-active",
                kind = ?stored.kind,
                principal = %principal,
                "mutation refused — a security alert must be acknowledged first",
            );
        }
        Some(error)
    }

    /// [`Self::gate_refusal`] without its log line: the answer alone.
    fn refusal_at_gate(
        &self,
        kind: MutationKind,
        caller_is_elevated: bool,
    ) -> Option<OperationError> {
        if kind.changes_rules()
            && !rule_edits_allowed_for(self.stability.as_ref(), caller_is_elevated)
        {
            return Some(OperationError {
                args: Default::default(),
                code: RULES_LOCKED_ERROR_CODE.into(),
                message: RULES_LOCKED_MESSAGE.into(),
            });
        }
        let repo = self.alerts_repo.as_ref()?;
        mutation_refused_by_alert(kind, repo.as_ref()).then(|| OperationError {
            args: Default::default(),
            code: SECURITY_ALERT_GATE_CODE.into(),
            message: SECURITY_ALERT_GATE_MESSAGE.into(),
        })
    }

    // Split across files, same inherent impl: alerts in `::alerts`, preset
    // import in `::preset_import`, driving a revision to active in
    // `::activation_drive`.
}

/// Who a mutation's progress is news for: the owner of the rules it changes.
/// The baseline, which every un-diverged user runs, and the machine-wide kinds
/// (alerts, the audit chain) reach every session.
fn progress_addressee(kind: MutationKind, principal: &str) -> Option<String> {
    (kind.changes_rules() && principal != nrr_storage::BASELINE_PRINCIPAL)
        .then(|| principal.to_string())
}

/// The channel a rules change arrives through, named as the revision it
/// writes will record it. `None` for kinds with no channel to name.
fn review_provenance(kind: MutationKind) -> Option<&'static str> {
    match kind {
        MutationKind::RulesUpdate => Some(RulesRevisionSource::GuiRulesEdit.as_slug()),
        MutationKind::PresetImport => Some(RulesRevisionSource::PresetImport.as_slug()),
        _ => None,
    }
}

/// Map `MutationKind` to its kebab-case wire slug. Mirrors the
/// `#[serde(rename_all = "kebab-case")]` derivation on the enum so
/// the slug round-trips through the wire DTO.
#[allow(deprecated)] // PresetExport / SettingsExport variants are wire-stable but deprecated
fn mutation_kind_slug(kind: MutationKind) -> &'static str {
    match kind {
        MutationKind::RulesUpdate => "rules-update",
        MutationKind::RouteBindingsUpdate => "route-bindings-update",
        MutationKind::PresetImport => "preset-import",
        MutationKind::PresetExport => "preset-export",
        MutationKind::SettingsExport => "settings-export",
        MutationKind::SecurityAlertAck => "security-alert-ack",
        MutationKind::SecurityAlertResolve => "security-alert-resolve",
        MutationKind::RulesResetToBaseline => "rules-reset-to-baseline",
        MutationKind::AuditChainRestart => "audit-chain-restart",
    }
}

#[allow(deprecated)] // PresetExport / SettingsExport variants are wire-stable but deprecated
impl ProductionMutationExecutor {
    fn execute_with_policy_snapshot(
        &self,
        stored: StoredMutation,
        principal: &str,
        expected: Option<&nrr_domain::managed_policy::ManagedPolicySnapshot>,
    ) -> MutationOutcome {
        let recovery = matches!(
            stored.kind,
            MutationKind::SecurityAlertAck | MutationKind::SecurityAlertResolve
        );
        let _policy_write = if stored.kind.changes_rules() || recovery {
            let pass = match self.coordinator.begin_managed_policy_write() {
                Ok(pass) => pass,
                Err(error) => return policy_error_outcome(&error),
            };
            let configuration = match self.coordinator.managed_policy_mutation_configuration() {
                Ok(configuration) => configuration,
                Err(_) => {
                    return MutationOutcome::Failed(
                        crate::managed_policy_authority::configuration_unavailable(),
                    )
                }
            };
            if expected.is_some_and(|expected| expected != &configuration) {
                return MutationOutcome::Failed(crate::managed_policy_authority::rules_locked());
            }
            let allowed = if recovery {
                stored.caller_is_elevated
                    || crate::managed_policy_authority::permits_write(
                        configuration.configuration(),
                        &stored.issuer_sid,
                        &stored.issuer_sid,
                    )
            } else {
                crate::managed_policy_authority::permits_write(
                    configuration.configuration(),
                    &stored.issuer_sid,
                    principal,
                )
            };
            if !allowed {
                return MutationOutcome::Failed(crate::managed_policy_authority::rules_locked());
            }
            Some(pass)
        } else {
            None
        };
        tracing::info!(
            target: "nrr::mutation::execute",
            msg_key = "prod-mutation-execute-started",
            kind = ?stored.kind,
            principal = %principal,
            correlation_id = stored.correlation_id.as_deref().unwrap_or(""),
            payload_size = stored.payload.to_string().len(),
            "mutation execute started",
        );
        // Emit `started` push event before dispatch
        // so the GUI's MutationsModel marks the correlation-id in
        // flight. Suppressed when correlation_id is None (older
        // clients / non-progress-aware payloads) or when no event
        // bus is wired.
        self.emit_progress(&stored, principal, "started", None);

        if let Some(error) = self.gate_refusal(&stored, principal) {
            self.emit_progress(&stored, principal, "failed", Some(&error));
            return MutationOutcome::Failed(error);
        }

        let outcome = match stored.kind {
            MutationKind::RulesUpdate => self.execute_rules_update(&stored.payload, principal),
            MutationKind::RouteBindingsUpdate => MutationOutcome::Failed(OperationError {
                args: Default::default(),
                code: "wrong-channel".into(),
                message: "RouteBindingsUpdate uses RoutePolicyUpdate IPC op".into(),
            }),
            MutationKind::PresetImport => self.execute_preset_import(&stored.payload, principal),
            MutationKind::RulesResetToBaseline => self.execute_reset_to_baseline(
                principal,
                stored.correlation_id.as_deref().unwrap_or("ipc-reset"),
            ),
            MutationKind::PresetExport | MutationKind::SettingsExport => {
                MutationOutcome::Failed(OperationError {
                    args: Default::default(),
                    code: "wrong-channel".into(),
                    message: format!(
                        "{:?} is deprecated; use PresetExportGet / SettingsExportFull \
                         read-only IPC ops instead",
                        stored.kind
                    ),
                })
            }
            MutationKind::SecurityAlertAck => self.execute_alert_state_change(
                &stored.payload,
                SecurityAlertState::Acknowledged,
                principal,
                stored.caller_is_elevated,
            ),
            MutationKind::SecurityAlertResolve => self.execute_alert_state_change(
                &stored.payload,
                SecurityAlertState::Resolved,
                principal,
                stored.caller_is_elevated,
            ),
            MutationKind::AuditChainRestart => {
                self.execute_audit_chain_restart(&stored.payload, principal)
            }
        };

        // Terminal phase event; the error's code and args reach the wire so
        // the toast can say what was refused.
        match &outcome {
            MutationOutcome::Completed(_) => {
                tracing::info!(
                    target: "nrr::mutation::execute",
                    msg_key = "prod-mutation-execute-completed",
                    kind = ?stored.kind,
                    correlation_id = stored.correlation_id.as_deref().unwrap_or(""),
                    "mutation execute completed",
                );
                self.emit_progress(&stored, principal, "completed", None);
            }
            MutationOutcome::Failed(err) => {
                tracing::warn!(
                    target: "nrr::mutation::execute",
                    msg_key = "prod-mutation-execute-failed",
                    kind = ?stored.kind,
                    correlation_id = stored.correlation_id.as_deref().unwrap_or(""),
                    error_code = %err.code,
                    error_message = %err.message,
                    "mutation execute failed",
                );
                self.emit_progress(&stored, principal, "failed", Some(err));
            }
        }
        outcome
    }
}

#[allow(deprecated)] // PresetExport / SettingsExport variants remain wire-stable
impl MutationExecutor for ProductionMutationExecutor {
    fn rollback_close_verified(&self, alert_id: &str) -> bool {
        let Some(alert) = self
            .alerts_repo
            .as_ref()
            .and_then(|r| r.find_by_id(alert_id).ok().flatten())
        else {
            return false;
        };
        self.audit_writer.is_some()
            && alert.state == SecurityAlertState::Acknowledged
            && alert.kind == "rules_store_rolled_back"
            && self
                .coordinator
                .with_verified_rollback(&alert, |_| Ok(()))
                .is_ok()
    }
    fn ctl_security_rules_review(&self) -> Option<nrr_shared::ipc_payloads::CtlActiveRules> {
        self.coordinator.ctl_active_rules()
    }
    fn preview(
        &self,
        kind: MutationKind,
        payload: &serde_json::Value,
        principal: &str,
    ) -> ReviewSummaryResponse {
        // Demoted info → debug: a preview runs on every "Save and
        // review" click. Operationally interesting events live on
        // the `execute` boundary (started / completed / warn-failed)
        // which already log via the bus and via tracing below.
        // The correlation id names the CALL SITE (the client prefixes it), and
        // two flows can preview a byte-identical payload at the same moment —
        // without this, a log of two previews cannot say who asked for either.
        tracing::debug!(
            target: "nrr::mutation::preview",
            kind = ?kind,
            principal = %principal,
            payload_size = payload.to_string().len(),
            correlation_id = payload
                .get("correlation-id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(""),
            "mutation preview requested",
        );
        let mut summary = match kind {
            MutationKind::RulesUpdate => self.preview_rules_update(payload, principal),
            // RouteBindingsUpdate goes through the dedicated
            // `RoutePolicyUpdate` IPC op — not routed via
            // this executor.
            MutationKind::RouteBindingsUpdate => {
                not_implemented_summary("use RoutePolicyUpdate IPC op for per-SID route policy")
            }
            MutationKind::PresetImport => self.preview_preset_import(payload, principal),
            MutationKind::RulesResetToBaseline => self.preview_reset_to_baseline(principal),
            MutationKind::PresetExport | MutationKind::SettingsExport => not_implemented_summary(
                "use PresetExportGet / SettingsExportFull read-only IPC ops",
            ),
            MutationKind::SecurityAlertAck => {
                self.alert_review_summary(payload, SecurityAlertState::Acknowledged)
            }
            MutationKind::SecurityAlertResolve => {
                self.alert_review_summary(payload, SecurityAlertState::Resolved)
            }
            MutationKind::AuditChainRestart => self.audit_chain_restart_summary(),
        };
        if let Some(provenance) = review_provenance(kind) {
            summary.provenance = provenance.to_string();
        }
        summary
    }

    fn unverified_rows(
        &self,
        kind: MutationKind,
        payload: &serde_json::Value,
    ) -> Vec<nrr_shared::ipc_payloads::UnverifiedRowDto> {
        match kind {
            MutationKind::SecurityAlertAck | MutationKind::SecurityAlertResolve => {
                self.alert_unverified_rows(payload)
            }
            _ => Vec::new(),
        }
    }

    fn audit_chain_preview(
        &self,
        kind: MutationKind,
    ) -> Option<nrr_shared::ipc_payloads::AuditChainRestartPreviewDto> {
        match kind {
            MutationKind::AuditChainRestart => self.audit_chain_restart_preview(),
            _ => None,
        }
    }

    fn closed_gate(&self, kind: MutationKind, caller_is_elevated: bool) -> Option<OperationError> {
        self.refusal_at_gate(kind, caller_is_elevated)
    }

    fn erase_every_users_rules(&self, erase: &mut dyn FnMut()) -> Result<(), OperationError> {
        let _policy_write = self
            .coordinator
            .begin_managed_policy_write()
            .map_err(|error| policy_error(&error))?;
        let configuration = self
            .coordinator
            .managed_policy_mutation_configuration()
            .map_err(|_| crate::managed_policy_authority::configuration_unavailable())?;
        if configuration.enabled() {
            return Err(crate::managed_policy_authority::rules_locked());
        }
        let reset = self
            .coordinator
            .erase_every_users_rules(erase, "full-reset")
            .map_err(|e| policy_error(&e))?;
        // As after one user's reset: their filters follow the baseline now.
        if let Some(trigger) = self.apply_trigger.as_ref() {
            for principal in &reset {
                trigger.on_policy_changed(principal);
            }
        }
        Ok(())
    }

    fn execute(&self, stored: StoredMutation, principal: &str) -> MutationOutcome {
        self.execute_with_policy_snapshot(stored, principal, None)
    }

    fn execute_managed_approval(
        &self,
        stored: StoredMutation,
        principal: &str,
        expected: &nrr_domain::managed_policy::ManagedPolicySnapshot,
    ) -> MutationOutcome {
        if stored.kind != MutationKind::RulesUpdate
            || !expected.enabled()
            || !crate::managed_policy_authority::permits_write(
                expected.configuration(),
                &stored.issuer_sid,
                principal,
            )
        {
            return MutationOutcome::Failed(crate::managed_policy_authority::rules_locked());
        }
        self.execute_with_policy_snapshot(stored, principal, Some(expected))
    }

    fn rollback(&self, principal: &str, target_revision_id: Option<&str>) -> MutationOutcome {
        let _policy_write = match self.coordinator.begin_managed_policy_write() {
            Ok(pass) => pass,
            Err(error) => return policy_error_outcome(&error),
        };
        let configuration = match self.coordinator.managed_policy_mutation_configuration() {
            Ok(configuration) => configuration,
            Err(_) => {
                return MutationOutcome::Failed(
                    crate::managed_policy_authority::configuration_unavailable(),
                )
            }
        };
        if !crate::managed_policy_authority::permits_write(
            configuration.configuration(),
            principal,
            principal,
        ) {
            return MutationOutcome::Failed(crate::managed_policy_authority::rules_locked());
        }
        // A rules write like any other: an unacknowledged tamper alert holds it
        // (the rules lock is the rollback handler's, which knows the caller).
        if let Some(repo) = self.alerts_repo.as_ref() {
            if mutation_refused_by_alert(MutationKind::RulesUpdate, repo.as_ref()) {
                return MutationOutcome::Failed(OperationError {
                    args: Default::default(),
                    code: SECURITY_ALERT_GATE_CODE.into(),
                    message: SECURITY_ALERT_GATE_MESSAGE.into(),
                });
            }
        }
        let target = match rollback_target_of(target_revision_id) {
            Ok(target) => target,
            Err(error) => return MutationOutcome::Failed(error),
        };
        // History comes back through the gates an edit passes today.
        if let Ok(Some(record)) = self.coordinator.rollback_target_for(principal, &target) {
            match self.content_gate(&record.rules_json, principal) {
                Some(ContentRefusal::Values(refused)) => {
                    return MutationOutcome::Failed(invalid_rule_value_error(&refused));
                }
                Some(ContentRefusal::Other(error)) => return MutationOutcome::Failed(error),
                None => {}
            }
        }
        match self
            .coordinator
            .rollback_to(principal, target, "ipc-rollback")
        {
            Ok(outcome) => activation_to_outcome(outcome),
            Err(e) => policy_error_outcome(&e),
        }
    }

    fn rollback_target(
        &self,
        principal: &str,
        target_revision_id: Option<&str>,
    ) -> Result<Option<RollbackTargetDto>, OperationError> {
        let target = rollback_target_of(target_revision_id)?;
        let record = self
            .coordinator
            .rollback_target_for(principal, &target)
            .map_err(|e| policy_error(&e))?;
        Ok(record.map(|record| RollbackTargetDto {
            rule_count: rules_json::user_rule_count(&record.rules_json) as u64,
            revision_id: record.revision_id,
            activated_at: record.activated_at,
            superseded_at: record.superseded_at,
        }))
    }

    fn safe_disable(
        &self,
        principal: &str,
        reason: &str,
        term: nrr_shared::ipc_payloads::SafeDisableTerm,
    ) -> MutationOutcome {
        let _policy_write = match self.coordinator.begin_managed_policy_write() {
            Ok(pass) => pass,
            Err(error) => return policy_error_outcome(&error),
        };
        let configuration = match self.coordinator.managed_policy_mutation_configuration() {
            Ok(configuration) => configuration,
            Err(_) => {
                return MutationOutcome::Failed(
                    crate::managed_policy_authority::configuration_unavailable(),
                )
            }
        };
        if configuration.enabled() {
            return MutationOutcome::Failed(crate::managed_policy_authority::rules_locked());
        }
        if principal.is_empty() {
            return MutationOutcome::Failed(OperationError {
                args: Default::default(),
                code: "safe-disable-teardown-failed".into(),
                message: "safe-disable acts on the caller's own routing; the caller is unknown"
                    .into(),
            });
        }
        // Calls `crash_recovery::execute_safe_disable` with
        // the production recovery audit sink. The IPC-level confirmation
        // token has already been validated by the upstream handler; we
        // pass identical tokens to the inner check so it short-circuits
        // (defence in depth — if the sink is misconfigured the outcome
        // is `AuditWriteFailed`, not silent corruption).
        let Some(sink) = self.recovery_audit_sink.as_ref() else {
            return MutationOutcome::Failed(OperationError {
                args: Default::default(),
                code: "audit-unavailable".into(),
                message: "recovery audit sink not wired; safe-disable refused".into(),
            });
        };
        const CONFIRM_TOKEN: &str = "ipc-safe-disable";
        let request = SafeDisableRequest {
            correlation_id: "ipc-safe-disable".into(),
            reason: reason.to_string(),
            confirm_token: CONFIRM_TOKEN.into(),
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // The apply layer is "available" exactly
        // when the routing-pause coordinator is wired (WFP/orchestrator present).
        // Without it, safe-disable is audit-only and must NOT claim enforcement
        // was suspended, so report the apply layer as unavailable.
        let apply_available = self.pause_coordinator.is_some();
        match execute_safe_disable(
            &request,
            CONFIRM_TOKEN,
            apply_available,
            sink.as_ref(),
            now_secs,
        ) {
            SafeDisableOutcome::Disabled {
                disabled_at_epoch_secs,
            } => {
                // The SafeDisableExecuted audit is written; now pause the
                // caller alone — another signed-in user's protection is not
                // theirs to lift — and tell them, as the toggle does.
                let Some(coordinator) = self.pause_coordinator.as_ref() else {
                    // Unreachable given the `apply_available` gate above.
                    return MutationOutcome::Failed(OperationError {
                        args: Default::default(),
                        code: "apply-layer-unavailable".into(),
                        message: "pause coordinator not wired; cannot suspend enforcement".into(),
                    });
                };
                let end = crate::routing_pause::pause_end_for(
                    term,
                    i64::try_from(crate::conn_observation_consumer::now_unix_ms())
                        .unwrap_or(i64::MAX),
                );
                let resumes_at_ms = match end {
                    nrr_storage::pause_state::PauseEnd::At(at) => Some(at),
                    _ => None,
                };
                match coordinator.pause_until(principal, Some(reason), end) {
                    Ok(()) => {
                        if let Some(bus) = self.event_bus.as_ref() {
                            bus.publish_for(
                                principal,
                                StatusUpdateEvent::RoutingPauseStateChanged {
                                    sid: principal.to_string(),
                                    paused: true,
                                    paused_at: Some(disabled_at_epoch_secs),
                                    resumes_at_ms,
                                    until_restart: end
                                        == nrr_storage::pause_state::PauseEnd::Restart,
                                },
                            );
                        }
                        MutationOutcome::Completed(serde_json::json!({
                            "outcome": "safe-disabled",
                            "disabled-at-secs": disabled_at_epoch_secs,
                            "reason": reason,
                            "suspended-sids": 1,
                            "term": term.slug(),
                            "resumes-at-ms": resumes_at_ms,
                        }))
                    }
                    Err(e) => MutationOutcome::Failed(OperationError {
                        args: Default::default(),
                        code: "safe-disable-teardown-failed".into(),
                        message: format!("enforcement teardown failed after audit: {e}"),
                    }),
                }
            }
            SafeDisableOutcome::AlreadyDisabled => MutationOutcome::Completed(serde_json::json!({
                "outcome": "already-safe-disabled",
            })),
            SafeDisableOutcome::AuditWriteFailed { detail } => {
                MutationOutcome::Failed(OperationError {
                    args: Default::default(),
                    code: "audit-write-failed".into(),
                    message: format!("audit write failed before safe-disable: {detail}"),
                })
            }
            SafeDisableOutcome::ApplyLayerUnavailable => MutationOutcome::Failed(OperationError {
                args: Default::default(),
                code: "apply-layer-unavailable".into(),
                message: "apply layer unreachable; cannot restore default routing".into(),
            }),
            SafeDisableOutcome::ConfirmationRequired => {
                // Defensive: tokens are constructed identical above.
                MutationOutcome::Failed(OperationError {
                    args: Default::default(),
                    code: "confirmation-required".into(),
                    message: "internal: confirmation token mismatch".into(),
                })
            }
        }
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Review summary for a `RulesResetToBaseline` dry-run.
/// `has_divergence` is whether the caller currently has its own active
/// revision; `discarded_rules` is how many of the caller's rules will be
/// dropped (when decodable). The GUI renders this in the confirm dialog.
fn reset_review_summary(
    has_divergence: bool,
    discarded_rules: Option<usize>,
) -> ReviewSummaryResponse {
    let (diff_summary, requires_review, risk_level) = if has_divergence {
        // Machine-parseable form so `ReviewDiffDialog.diffSummaryText()`
        // localises it (mirrors the SID-counter `diff_summary`). Fallback
        // count `0` keeps the `\d+` shape when the user's own rules_json
        // can't be decoded (rare); the GUI only ever renders this diverged
        // branch (the no-op branch is short-circuited client-side).
        let count = discarded_rules.unwrap_or(0);
        (
            format!("reset-to-baseline; discard {count} rule(s)"),
            true,
            ReviewRiskLevel::Medium,
        )
    } else {
        (
            "reset-to-baseline: already on baseline (no custom rules to discard)".to_string(),
            false,
            ReviewRiskLevel::Low,
        )
    };
    ReviewSummaryResponse {
        diff_summary,
        provenance: "service".into(),
        risk_level,
        requires_review,
        changed_fields: vec!["rules:reset-to-baseline".into()],
        risk_signals: Vec::new(),
        rules_added: Vec::new(),
        rules_removed: Vec::new(),
        rules_modified: Vec::new(),
        rules_retargeted: Vec::new(),
        cross_set_duplicates: Vec::new(),
    }
}

/// The same rule written into both route sets, both copies enabled.
///
/// Reported with the preview rather than blocked: the candidate is valid, the
/// two copies simply disagree about where the traffic goes, and only the user
/// can settle that. An undecodable candidate yields nothing — the malformed
/// path already speaks for it.
fn cross_set_duplicates_of(rules_json: &str, platform: HostPlatform) -> Vec<CrossSetDuplicateDto> {
    let Some(book) = decode_rule_book(rules_json, platform) else {
        return Vec::new();
    };
    nrr_domain::validation::enabled_duplicates_across_sets(&book)
        .into_iter()
        .map(|found| CrossSetDuplicateDto {
            identity_key: found.identity_key,
            primary_rule_id: found.primary_rule_id.as_str().to_string(),
            secondary_rule_id: found.secondary_rule_id.as_str().to_string(),
            match_summary: found.match_summary,
        })
        .collect()
}

/// A preview the execute would refuse with `err`, marked so a client cannot
/// read its empty diff as "nothing changes".
/// Why a book does not pass the content gates. Refused values keep their list:
/// the preview names them.
enum ContentRefusal {
    Values(Vec<RefusedRuleValue>),
    Other(OperationError),
}

fn refused_summary(err: &OperationError) -> ReviewSummaryResponse {
    let mut summary = malformed_summary(&err.message);
    summary.risk_signals.push(RiskSignalDto::ChangeRefused {
        code: err.code.clone(),
        args: err.args.clone(),
    });
    summary
}

fn malformed_summary(message: &str) -> ReviewSummaryResponse {
    ReviewSummaryResponse {
        diff_summary: format!("malformed payload: {message}"),
        provenance: "service".into(),
        risk_level: ReviewRiskLevel::Low,
        requires_review: true,
        changed_fields: Vec::new(),
        risk_signals: Vec::new(),
        rules_added: Vec::new(),
        rules_removed: Vec::new(),
        rules_modified: Vec::new(),
        rules_retargeted: Vec::new(),
        cross_set_duplicates: Vec::new(),
    }
}

/// Output of [`ProductionMutationExecutor::assemble_preset_import`] —
/// fully canonicalised + serialised, ready for `CandidateSubmission`.
struct AssembledPresetImport {
    /// Canonical `rules_json` covering both routes after merge.
    rules_json: String,
    /// SHA-256 hex of `rules_json`.
    content_hash: String,
    /// Caller-supplied correlation ID (forwarded to the coordinator and
    /// to `MutationProgress` push events).
    correlation_id: Option<String>,
}

/// Build a `CandidateSubmission` for the assembled preset import. Mirrors
/// [`ProductionMutationExecutor::submission_from`] but tags the
/// revision with `RulesRevisionSource::PresetImport`.
fn preset_submission_from(
    assembled: &AssembledPresetImport,
    fallback_correlation: &str,
    principal: &str,
) -> CandidateSubmission {
    CandidateSubmission {
        // The caller's principal, threaded from the submit
        // handler's `IpcRequestContext.caller_stored()` (own SID for a
        // `UserScopedMutation`, baseline for an elevated `MutationRequest`).
        principal: principal.to_string(),
        rules_json: assembled.rules_json.clone(),
        content_hash: assembled.content_hash.clone(),
        source: RulesRevisionSource::PresetImport,
        correlation_id: assembled
            .correlation_id
            .clone()
            .unwrap_or_else(|| fallback_correlation.to_string()),
        risk_level: None,
        review_summary_json: None,
    }
}

/// Decode a base64-wrapped preset blob, run the structural validator,
/// and canonicalize it for `route`. Returns the resulting
/// `CanonicalRuleSet` on success. Errors map to wire-stable codes:
///
/// - `malformed-payload` — base64 decode failed.
/// - `payload-too-large` — preset > 1 MiB.
/// - `file-encoding` — preset is not valid UTF-8.
/// - `match-value-too-long`, `inline-comment-too-long`, `too-many-rules`
///   — corresponding rejection reasons from `validate_preset_bytes`.
/// - `canonicalize-rejected` — semantic validation failure
///   (IDNA / IPv4 / unsupported section in a known slot / etc.).
fn canonicalize_route_bytes(
    b64: &str,
    route: RouteRole,
    include_child_processes: bool,
    import_only_active: bool,
    platform: HostPlatform,
) -> Result<(CanonicalRuleSet, Vec<nrr_shared::rules_json::RuleDto>), OperationError> {
    let bytes = BASE64_STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| OperationError {
            args: Default::default(),
            code: "malformed-payload".into(),
            message: format!("PresetImport: base64 decode failed for {route:?}: {e}"),
        })?;
    canonicalize_route_file_bytes_keeping(
        &bytes,
        route,
        include_child_processes,
        import_only_active,
        platform,
    )
}

/// [`canonicalize_route_bytes`] past the base64 layer: what a rules file on
/// disk goes through, so a provisioned file meets the parser an imported one does.
pub(crate) fn canonicalize_route_file_bytes(
    bytes: &[u8],
    route: RouteRole,
    include_child_processes: bool,
    import_only_active: bool,
    platform: HostPlatform,
) -> Result<CanonicalRuleSet, OperationError> {
    canonicalize_route_file_bytes_keeping(
        bytes,
        route,
        include_child_processes,
        import_only_active,
        platform,
    )
    .map(|(set, _)| set)
}

/// [`canonicalize_route_file_bytes`], plus the file's rules no book may apply,
/// as written: an import keeps them aside instead of losing them.
fn canonicalize_route_file_bytes_keeping(
    bytes: &[u8],
    route: RouteRole,
    include_child_processes: bool,
    import_only_active: bool,
    platform: HostPlatform,
) -> Result<(CanonicalRuleSet, Vec<nrr_shared::rules_json::RuleDto>), OperationError> {
    let outcome = validate_preset_bytes(bytes);
    let parse_outcome = match outcome {
        PresetFileValidationOutcome::Accepted { parse_outcome } => parse_outcome,
        PresetFileValidationOutcome::AcceptedWithWarnings { parse_outcome, .. } => parse_outcome,
        PresetFileValidationOutcome::Rejected(reason) => {
            return Err(rejection_to_operation_error(route, &reason));
        }
        // Forward-compat: `PresetFileValidationOutcome` is
        // `#[non_exhaustive]` — treat any future variant as a rejection
        // so the executor never panics on unknown shapes.
        _ => {
            return Err(OperationError {
                args: Default::default(),
                code: "preset-validation-failed".into(),
                message: format!("PresetImport: unknown validation outcome for {route:?}"),
            });
        }
    };
    // Diagnostic: surface how many rules the SERVER-side
    // parser actually recognised vs dropped into unknown/unsupported sections.
    // A report of "GUI shows N rules but the service stores 0" pins here:
    // if known_rules==0 while the file clearly had Free-section rules, the
    // server parser disagrees with the launcher parser (nrr_shared::
    // preset_parser) — the divergence the parser-unification will remove.
    {
        let known_rules: usize = parse_outcome
            .parsed
            .sections
            .iter()
            .map(|s| s.entries.len())
            .sum();
        let unknown_rules: usize = parse_outcome
            .unknown_sections
            .iter()
            .map(|u| u.entries.len())
            .sum();
        tracing::info!(
            target: "nrr::mutation::preset",
            msg_key = "prod-mutation-preset-parsed",
            route = ?route,
            known_sections = parse_outcome.parsed.sections.len(),
            known_rules,
            unknown_sections = parse_outcome.unknown_sections.len(),
            unknown_rules,
            "preset bytes parsed (server-side)"
        );
    }
    let canonicalized =
        canonicalize_preset_rules(&parse_outcome, route, platform, include_child_processes);
    let kept_aside: Vec<_> = nrr_domain::preset_canonicalize::preset_rules_kept_aside(
        &parse_outcome,
        platform,
        include_child_processes,
        canonicalized.warnings(),
    )
    .into_iter()
    .filter(|rule| rule.enabled || !import_only_active)
    .collect();
    // "Import only active": drop rules disabled in the source preset
    // (commented recognizable lines — e.g. application rules left off pending
    // per-process routing) so they don't enter the revision at all. Filtering
    // here (server-side, before the revision is built) keeps the service and
    // the GUI consistent; a client-side table filter would drift because the
    // service would still store and re-send the disabled rows.
    let finalize = |rule_set: CanonicalRuleSet| -> CanonicalRuleSet {
        if !import_only_active {
            return rule_set;
        }
        CanonicalRuleSet::from_rules(
            rule_set
                .rules()
                .iter()
                .filter(|r| r.enabled)
                .cloned()
                .collect(),
        )
    };
    match canonicalized {
        PresetRulesCanonicalizeOutcome::Accepted { rule_set } => {
            Ok((finalize(rule_set), kept_aside))
        }
        PresetRulesCanonicalizeOutcome::AcceptedWithWarnings { rule_set, .. } => {
            Ok((finalize(rule_set), kept_aside))
        }
        PresetRulesCanonicalizeOutcome::Rejected { errors } => Err(OperationError {
            args: Default::default(),
            code: "canonicalize-rejected".into(),
            message: format!(
                "PresetImport: canonicalization rejected {route:?} ({} errors): {errors:?}",
                errors.len()
            ),
        }),
        // Forward-compat: `PresetRulesCanonicalizeOutcome` is
        // `#[non_exhaustive]`. If domain adds a new variant, default to
        // a generic rejection so the executor never panics.
        _ => Err(OperationError {
            args: Default::default(),
            code: "canonicalize-rejected".into(),
            message: format!("PresetImport: unknown canonicalize outcome for {route:?}"),
        }),
    }
}

fn rejection_to_operation_error(
    route: RouteRole,
    reason: &PresetImportRejectedReason,
) -> OperationError {
    let (code, detail) = match reason {
        PresetImportRejectedReason::FileTooLarge {
            size_bytes,
            limit_bytes,
        } => (
            "payload-too-large",
            format!("{size_bytes} bytes (limit {limit_bytes})"),
        ),
        PresetImportRejectedReason::EncodingError => {
            ("file-encoding", "not valid UTF-8".to_string())
        }
        PresetImportRejectedReason::TooManyRules { count, limit } => {
            ("too-many-rules", format!("{count} rules (limit {limit})"))
        }
        PresetImportRejectedReason::MatchValueTooLong {
            section,
            len,
            limit,
            ..
        } => (
            "match-value-too-long",
            format!("section '{section}' value {len} bytes (limit {limit})"),
        ),
        PresetImportRejectedReason::InlineCommentTooLong {
            section,
            chars,
            limit,
            ..
        } => (
            "inline-comment-too-long",
            format!("section '{section}' comment {chars} chars (limit {limit})"),
        ),
        PresetImportRejectedReason::ControlCharacter { section, field } => (
            CONTROL_CHARACTER_CODE,
            format!("section '{section}' {field} contains a control character"),
        ),
        // Forward-compat: `#[non_exhaustive]` enum — map any future
        // variant to a generic code rather than panic.
        _ => (
            "preset-validation-failed",
            "unknown rejection reason".to_string(),
        ),
    };
    OperationError {
        args: Default::default(),
        code: code.into(),
        message: format!("PresetImport: {route:?} {detail}"),
    }
}

/// Single-route preset import preserves the OTHER route's rules from the book
/// in force — the baseline for a user who never diverged. Empty when there is
/// none or it does not read (first-import scenario).
fn load_active_primary(
    conn: Option<&Arc<Mutex<Connection>>>,
    principal: &str,
    platform: HostPlatform,
) -> CanonicalRuleSet {
    load_active_book_or_empty(conn, principal, platform).primary
}

fn load_active_secondary(
    conn: Option<&Arc<Mutex<Connection>>>,
    principal: &str,
    platform: HostPlatform,
) -> CanonicalRuleSet {
    load_active_book_or_empty(conn, principal, platform).secondary
}

fn load_active_book_or_empty(
    conn: Option<&Arc<Mutex<Connection>>>,
    principal: &str,
    platform: HostPlatform,
) -> CanonicalRuleBook {
    conn.and_then(|conn| load_active_rule_book(conn, principal, platform))
        .unwrap_or_default()
}

fn not_implemented_summary(reason: &str) -> ReviewSummaryResponse {
    ReviewSummaryResponse {
        diff_summary: format!("not implemented: {reason}"),
        provenance: "service".into(),
        risk_level: ReviewRiskLevel::Low,
        requires_review: true,
        changed_fields: Vec::new(),
        risk_signals: Vec::new(),
        rules_added: Vec::new(),
        rules_removed: Vec::new(),
        rules_modified: Vec::new(),
        rules_retargeted: Vec::new(),
        cross_set_duplicates: Vec::new(),
    }
}

/// Wire-shaped scoring result produced by
/// [`ProductionMutationExecutor::score_candidate_for_payload`]. When
/// `None` is returned the dry-run path falls back to the legacy
/// count-based heuristic.
///
/// Also carries the projected per-rule
/// diff buckets, populated when the wire `ReviewSummaryResponse`
/// returns them to the GUI's `ReviewDiffDialog`.
#[derive(Debug)]
struct ScoredCandidate {
    level: ReviewRiskLevel,
    signals: Vec<RiskSignalDto>,
    rules_added: Vec<nrr_shared::ipc_payloads::RuleSummaryEntryDto>,
    rules_removed: Vec<nrr_shared::ipc_payloads::RuleSummaryEntryDto>,
    rules_modified: Vec<nrr_shared::ipc_payloads::RuleSummaryEntryDto>,
    rules_retargeted: Vec<nrr_shared::ipc_payloads::RuleSummaryEntryDto>,
}

/// Projects a domain `RuleSummaryEntry` into the
/// wire `RuleSummaryEntryDto`. `route` is rendered as the slug
/// `"primary"` / `"secondary"` so the GUI can use it as a CSS-style
/// hint (column accent, sort key) without enum awareness.
fn map_rule_entry(
    entry: &nrr_domain::review::RuleSummaryEntry,
) -> nrr_shared::ipc_payloads::RuleSummaryEntryDto {
    // The same slugs the rules list uses, so the review labels a block and a
    // `?` rule the way the table does.
    let route_slug = match (entry.action, entry.route) {
        (nrr_domain::RuleAction::Block, _) => "block",
        (_, nrr_domain::RouteRole::Primary) => "primary",
        (_, nrr_domain::RouteRole::Secondary) => "secondary",
    };
    nrr_shared::ipc_payloads::RuleSummaryEntryDto {
        id: entry.id.clone(),
        display: entry.display.clone(),
        route: route_slug.to_string(),
        verify: entry.action == nrr_domain::RuleAction::Verify,
        enabled: entry.enabled,
    }
}

/// Decode a canonical rules-json string into a domain
/// [`CanonicalRuleBook`]. Returns `None` on any wire/codec failure —
/// the caller falls back to the heuristic path.
fn decode_rule_book(rules_json: &str, platform: HostPlatform) -> Option<CanonicalRuleBook> {
    let dto = nrr_shared::rules_json::from_canonical_string(rules_json).ok()?;
    let content = nrr_domain::rules_json_codec::decode(dto, platform).ok()?;
    Some(content.rule_book)
}

/// The book `principal` is under, resolved as the rules provider resolves it
/// (a revision mid-activation, their own, then the baseline) and decoded for
/// `platform`. `None` means no book (first activation) or one that does not
/// read; risk scoring degrades either way (`RuleSetEmptied` /
/// `HighRemovalRatio` simply do not fire).
fn load_active_rule_book(
    conn: &Arc<Mutex<Connection>>,
    principal: &str,
    platform: HostPlatform,
) -> Option<CanonicalRuleBook> {
    let guard = conn.lock().ok()?;
    let dto = crate::production_rules_provider::stored_book_in_force_for(&guard, principal)?;
    Some(rules_json_codec::decode(dto, platform).ok()?.rule_book)
}

/// Wrap a rule book into the [`CanonicalProfile`] the risk scorer compares.
///
/// The binding and the behaviour mode are read from the caller's stored policy
/// rather than invented, so the scorer sees the user's real default route.
///
/// `DefaultBehaviorChanged` and `UnstableInterfaceBinding` still cannot fire
/// HERE, and that is correct: editing rules changes neither, so both sides of
/// this diff carry the same policy. They belong to the route-policy update
/// path, which does not score risk at all today.
fn profile_for(
    conn: &Arc<Mutex<Connection>>,
    principal: &str,
    rule_book: CanonicalRuleBook,
) -> CanonicalProfile {
    const SYNTHETIC_ID: &str = "synthetic-rules-update";
    let stored = conn.lock().ok().and_then(|guard| {
        nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
            .load_for_sid(principal)
            .ok()
    });
    let binding = |b: Option<&nrr_storage::RouteBindingRecord>, role: RouteRole| RouteBinding {
        role,
        adapter: AdapterIdentity {
            stable_id: b
                .map(|b| b.stable_id.clone())
                .unwrap_or_else(|| SYNTHETIC_ID.to_string()),
            display_name: b
                .map(|b| b.display_name.clone())
                .unwrap_or_else(|| SYNTHETIC_ID.to_string()),
        },
        source: BindingSource::UserAssigned,
    };
    CanonicalProfile {
        primary: binding(
            stored.as_ref().and_then(|p| p.primary.as_ref()),
            RouteRole::Primary,
        ),
        secondary: stored
            .as_ref()
            .and_then(|p| p.secondary.as_ref())
            .map(|b| binding(Some(b), RouteRole::Secondary)),
        behavior_mode: stored
            .as_ref()
            .map(|p| match p.mode {
                nrr_storage::route_bindings::BehaviorMode::PreferPrimary => {
                    RouteBehaviorMode::PreferPrimary
                }
                nrr_storage::route_bindings::BehaviorMode::PreferSecondaryWhenAvailable => {
                    RouteBehaviorMode::PreferSecondaryWhenAvailable
                }
            })
            .unwrap_or(RouteBehaviorMode::PreferPrimary),
        rule_book,
    }
}

fn dry_run_to_review_summary(
    summary: &DryRunSummary,
    scored: Option<ScoredCandidate>,
    policy: ApplyFailurePolicy,
) -> ReviewSummaryResponse {
    let total_additions: u32 = summary
        .action_plans
        .iter()
        .map(|p| p.filter_additions)
        .sum();
    let total_removals: u32 = summary.action_plans.iter().map(|p| p.filter_removals).sum();
    let warning_count = summary.pre_flight_warnings.len();
    let (
        risk_level,
        mut risk_signals,
        rules_added,
        rules_removed,
        rules_modified,
        rules_retargeted,
    ) = match scored {
        Some(s) => (
            s.level,
            s.signals,
            s.rules_added,
            s.rules_removed,
            s.rules_modified,
            s.rules_retargeted,
        ),
        None => (
            classify_risk_heuristic(
                total_additions,
                total_removals,
                &summary.pre_flight_warnings,
            ),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    };
    risk_signals.extend(pre_flight_signals(&summary.pre_flight_warnings, policy));
    ReviewSummaryResponse {
        diff_summary: format!(
            "{} SID(s); +{total_additions} / -{total_removals} filters; {warning_count} pre-flight warning(s)",
            summary.action_plans.len(),
        ),
        provenance: "service".into(),
        risk_level,
        requires_review: warning_count > 0
            || total_additions + total_removals > 0
            || !matches!(risk_level, ReviewRiskLevel::Low),
        changed_fields: summary
            .action_plans
            .iter()
            .map(|p| format!("sid:{}", p.sid))
            .collect(),
        risk_signals,
        // Populate per-rule diff buckets from
        // the scored candidate so the GUI's three diff columns render
        // real content when the candidate added/removed/modified rules.
        rules_added,
        rules_removed,
        rules_modified,
        rules_retargeted,
        cross_set_duplicates: Vec::new(),
    }
}

/// Pre-apply findings the user can act on, one signal per kind: the review
/// otherwise showed only their count. Whether a finding refuses the apply
/// depends on the `policy` the apply will run under.
fn pre_flight_signals(
    warnings: &[PreFlightWarning],
    policy: ApplyFailurePolicy,
) -> Vec<RiskSignalDto> {
    let mut executables: Vec<String> = Vec::new();
    let (mut adapter_missing, mut refused, mut batched) = (false, false, false);
    for w in warnings {
        refused |= w.category.refuses_activation(policy);
        match w.category {
            PreFlightCategory::AppRuleUnenforceable => {
                executables.extend(w.subjects.iter().cloned());
            }
            PreFlightCategory::BindingUnresolved => adapter_missing = true,
            PreFlightCategory::BatchOverflow => batched = true,
            _ => {}
        }
    }
    executables.sort_unstable();
    executables.dedup();
    let mut signals = Vec::new();
    if refused {
        signals.push(RiskSignalDto::ApplyWillBeRefused);
    } else if batched {
        signals.push(RiskSignalDto::ApplyInSeveralBatches);
    }
    if adapter_missing {
        signals.push(RiskSignalDto::AdditionalAdapterUnresolved);
    }
    if !executables.is_empty() {
        signals.push(RiskSignalDto::AppRuleUnenforceable { executables });
    }
    signals
}

/// Legacy count-based heuristic, kept as the
/// fallback path (no state DB connection wired). Production wiring
/// always passes [`Some(ScoredCandidate)`] to
/// [`dry_run_to_review_summary`]; this function only fires in test
/// fixtures or recovery-blocked startup.
fn classify_risk_heuristic(
    additions: u32,
    removals: u32,
    warnings: &[PreFlightWarning],
) -> ReviewRiskLevel {
    if !warnings.is_empty() || removals + additions > 100 {
        ReviewRiskLevel::High
    } else if removals + additions > 10 {
        ReviewRiskLevel::Medium
    } else {
        ReviewRiskLevel::Low
    }
}

fn activation_to_outcome(outcome: ActivationOutcome) -> MutationOutcome {
    match outcome {
        ActivationOutcome::Activated {
            revision_id,
            applied_at_secs,
        } => MutationOutcome::Completed(serde_json::json!({
            "outcome": "activated",
            "revision-id": revision_id.as_str(),
            "applied-at-secs": applied_at_secs,
        })),
        ActivationOutcome::AppliedWithDrift {
            revision_id,
            succeeded_sids,
            failed_sids,
        } => MutationOutcome::Completed(serde_json::json!({
            "outcome": "applied-with-drift",
            "revision-id": revision_id.as_str(),
            "succeeded-sids": succeeded_sids,
            "failed-sids": failed_sids,
        })),
        ActivationOutcome::RolledBackOnFailure {
            rejected_revision,
            reverted_sids,
            reason,
        } => MutationOutcome::Failed(OperationError {
            args: Default::default(),
            code: "rolled-back-on-failure".into(),
            message: format!(
                "revision {} rejected; reverted {} SID(s); reason: {reason}",
                rejected_revision.as_str(),
                reverted_sids.len(),
            ),
        }),
        ActivationOutcome::PreFlightFailed {
            rejected_revision,
            sid_failures,
        } => MutationOutcome::Failed(OperationError {
            args: Default::default(),
            code: "pre-flight-failed".into(),
            message: format!(
                "revision {} rejected by pre-flight; {} SID failure(s)",
                rejected_revision.as_str(),
                sid_failures.len(),
            ),
        }),
    }
}

/// The refusal for a rule enforcement cannot carry out as written. One code
/// for both actions: the GUI shows one message, the log keeps the reason.
fn unsupported_rule_shape_error(
    rule_id: &str,
    reason: nrr_domain::rule_shape::UnsupportedShapeReason,
) -> OperationError {
    OperationError {
        args: Default::default(),
        code: "unsupported-rule-shape".into(),
        message: format!(
            "rule {rule_id} names both an application and an address ({reason}); enforcement cannot limit that address to the application, so the change was refused"
        ),
    }
}

/// One code for the rules payload and the preset file alike: the GUI shows one
/// message, the detail names the rule or section.
const CONTROL_CHARACTER_CODE: &str = "control-character";

fn control_character_error(rule_id: &str, field: &str) -> OperationError {
    OperationError {
        args: Default::default(),
        code: CONTROL_CHARACTER_CODE.into(),
        message: format!(
            "rule {rule_id:?}: {field} contains a line break or other control character"
        ),
    }
}

/// Rows whose value the rules table marks as an error, named by id. The values
/// reach the GUI only through the preview: a mutation's outcome code is
/// announced to every session.
/// The GUI's `errors.<code>` for one network written on both routes.
const NETWORK_ON_BOTH_ROUTES_CODE: &str = "network-on-both-routes";

fn network_on_both_routes_error(network: &str) -> OperationError {
    OperationError {
        args: std::collections::BTreeMap::from([("network".to_owned(), network.to_owned())]),
        code: NETWORK_ON_BOTH_ROUTES_CODE.into(),
        message: format!("the network {network} is on both routes; give it one route"),
    }
}

/// The GUI's `errors.<code>` for one program folder written on both routes.
const FOLDER_ON_BOTH_ROUTES_CODE: &str = "folder-on-both-routes";

fn folder_on_both_routes_error(folder: &str) -> OperationError {
    OperationError {
        args: std::collections::BTreeMap::from([("folder".to_owned(), folder.to_owned())]),
        code: FOLDER_ON_BOTH_ROUTES_CODE.into(),
        message: format!("the program folder {folder} is on both routes; give it one route"),
    }
}

fn invalid_rule_value_error(rules: &[RefusedRuleValue]) -> OperationError {
    let ids: Vec<&str> = rules.iter().map(|r| r.rule_id.as_str()).collect();
    OperationError {
        args: Default::default(),
        code: INVALID_RULE_VALUE_CODE.into(),
        message: format!(
            "rules {}: the value is not valid for the rule type, so the change was refused",
            ids.join(", ")
        ),
    }
}

/// The GUI's `errors.<code>` for a revision refused over rule values; the
/// preview signal naming the values carries the same kind.
const INVALID_RULE_VALUE_CODE: &str = "invalid-rule-value";

/// How many refused values the preview names; a longer list ends in `…`.
const REFUSED_VALUES_SHOWN: usize = 10;

/// The preview's answer to rules the execute would refuse over their values.
fn invalid_rule_value_summary(rules: &[RefusedRuleValue]) -> ReviewSummaryResponse {
    let mut shown: Vec<String> = rules
        .iter()
        .take(REFUSED_VALUES_SHOWN)
        .map(|r| r.value.clone())
        .collect();
    if rules.len() > REFUSED_VALUES_SHOWN {
        shown.push("…".into());
    }
    let mut summary = malformed_summary(&invalid_rule_value_error(rules).message);
    summary
        .risk_signals
        .push(RiskSignalDto::InvalidRuleValue { rules: shown });
    summary
}

/// `None` is the last-known-good revision.
fn rollback_target_of(target_revision_id: Option<&str>) -> Result<RollbackTarget, OperationError> {
    let Some(raw) = target_revision_id else {
        return Ok(RollbackTarget::Lkg);
    };
    RevisionId::from_prefixed_string(raw.to_string())
        .map(RollbackTarget::Specific)
        .map_err(|e| OperationError {
            args: Default::default(),
            code: "malformed-revision-id".into(),
            message: format!("invalid target revision id: {e}"),
        })
}

fn policy_error_outcome(err: &PolicyError) -> MutationOutcome {
    MutationOutcome::Failed(policy_error(err))
}

fn policy_error(err: &PolicyError) -> OperationError {
    let (code, message) = match err {
        PolicyError::ConfirmationTokenUnknown => (
            "token-not-found",
            "confirmation token unknown to coordinator store".into(),
        ),
        PolicyError::ConfirmationTokenAlreadyUsed => (
            "token-already-consumed",
            "confirmation token already used".into(),
        ),
        PolicyError::ConfirmationTokenExpired => {
            ("token-expired", "confirmation token TTL elapsed".into())
        }
        PolicyError::ConfirmationTokenForOtherRevision => (
            "token-revision-mismatch",
            "confirmation token was issued for a different revision".into(),
        ),
        PolicyError::RevisionNotFound(_) => ("revision-not-found", err.to_string()),
        PolicyError::RevisionNotInExpectedStatus { .. } => {
            ("revision-status-mismatch", err.to_string())
        }
        PolicyError::NoLastKnownGood => (
            "no-last-known-good",
            "rollback to LKG requested but no last-known-good revision exists".into(),
        ),
        PolicyError::StorageFailure { .. } => ("storage-failure", err.to_string()),
        PolicyError::MarkerWriteFailed(_) => ("marker-write-failed", err.to_string()),
        PolicyError::ActivationBusy => (
            "busy-conflict",
            "another rules change is still being applied".into(),
        ),
        PolicyError::RulesChangedElsewhere => ("rules-changed-elsewhere", err.to_string()),
        PolicyError::ActivationNotRecorded {
            revision_id,
            detail,
        } => (
            "activation-not-recorded",
            format!(
                "revision {} was not activated and the previous rules were restored: {detail}",
                revision_id.as_str()
            ),
        ),
        PolicyError::RevisionIntegrityRejected {
            revision_id,
            reason,
        } => (
            "revision-integrity-rejected",
            format!(
                "revision {} failed the integrity gate: {reason:?}",
                revision_id.as_str()
            ),
        ),
        PolicyError::UnsupportedRuleShape { rule_id, reason } => {
            return unsupported_rule_shape_error(rule_id, *reason);
        }
        PolicyError::ControlCharacterInRule { rule_id, field } => {
            return control_character_error(rule_id, field);
        }
        PolicyError::InvalidRuleValue { rules } => {
            return invalid_rule_value_error(rules);
        }
        PolicyError::NetworkOnBothRoutes { network } => {
            return network_on_both_routes_error(network);
        }
        PolicyError::FolderOnBothRoutes { folder } => {
            return folder_on_both_routes_error(folder);
        }
    };
    OperationError {
        args: Default::default(),
        code: code.into(),
        message,
    }
}

// `Duration` import retained for future TTL plumbing.
#[allow(dead_code)]
const _DURATION_USED: Duration = Duration::from_secs(0);

// `ConfirmationToken` import is used through `coordinator.activate(...)`.
#[allow(dead_code)]
fn _confirmation_token_unused(_: &ConfirmationToken) {}

// ── Tests ────────────────────────────────────────────────────────────────────

mod activation_drive;
mod alerts;
mod audit_chain;
mod preset_import;
mod profile_paths;
pub use profile_paths::PATH_IN_OTHER_USERS_PROFILE_CODE;
#[cfg(test)]
mod tests;
mod unrecognized;

use activation_drive::{base_revision_in, rules_update_base};
#[cfg(test)]
pub(crate) use unrecognized::first_report_of_book;
pub(crate) use unrecognized::report_unrecognized_rules;
pub(crate) use unrecognized::KEEP_INACTIVE_KEY;
use unrecognized::{carry_forward, keeps_inactive};
pub use unrecognized::{
    NetworkRuleConflict, NetworkRuleScreen, NETWORK_COVERS_FAKE_IP_POOL_CODE,
    NETWORK_COVERS_LINK_CODE,
};
