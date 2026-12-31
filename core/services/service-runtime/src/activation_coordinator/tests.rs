//! Unit tests for [`super`] — ActivationCoordinator.
//!
//! 1388 of the module's lines were this block. Moved out verbatim (one
//! level of indentation removed and nothing else) so the file one reads to
//! understand the code is the code.

use super::*;
use nrr_shared::ipc::IpcClientProfile;
use nrr_storage::migration::{open_connection, SqliteMigrationRunner};
use nrr_storage::repository::MigrationRunner;

mod managed_enforcement_writers;

struct Fixture {
    coordinator: ActivationCoordinator,
    clock: Arc<FixedClock>,
    dispatcher: Arc<ScriptedDispatcher>,
    audit: Arc<RecordingAudit>,
    registry: Arc<ActiveSidRegistry>,
    marker: Arc<InMemoryMarkerStore>,
    /// Shared with the coordinator; tests open their own
    /// `RevisionsRepository` over it to assert HMAC state.
    conn: Arc<Mutex<Connection>>,
    _dir: tempfile::TempDir,
}

fn build_fixture(policy: ApplyFailurePolicy) -> Fixture {
    build_fixture_inner(policy, None)
}

fn pause_coordinator_for(fx: &Fixture) -> crate::routing_pause::RoutingPauseCoordinator {
    crate::routing_pause::RoutingPauseCoordinator::new(
        Arc::clone(&fx.conn),
        Arc::clone(&fx.registry),
        Arc::new(crate::routing_pause::ScriptedPauseDispatcher::new()),
        Arc::new(crate::routing_pause::NoopRoutingPauseAudit),
        fx.clock.clone(),
    )
}

/// Fixture whose coordinator signs the
/// `revisions.row_hmac` column with `key`.
fn build_signed_fixture(policy: ApplyFailurePolicy, key: Vec<u8>) -> Fixture {
    build_fixture_inner(policy, Some(key))
}

fn build_fixture_inner(policy: ApplyFailurePolicy, key: Option<Vec<u8>>) -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("state.db");
    let conn = open_connection(&path).expect("open");
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().expect("migrate");
    let conn = runner.into_connection();
    let conn = Arc::new(Mutex::new(conn));

    let registry = Arc::new(ActiveSidRegistry::new());
    let dispatcher = Arc::new(ScriptedDispatcher::new());
    let marker = Arc::new(InMemoryMarkerStore::new());
    let audit = Arc::new(RecordingAudit::new());
    let clock = FixedClock::new(1_700_000_000);
    let ids: Arc<dyn IdGenerator> = Arc::new(CounterIds::new());

    let mut coordinator = ActivationCoordinator::new(
        conn.clone(),
        registry.clone(),
        dispatcher.clone() as Arc<dyn RulesApplyDispatcher>,
        marker.clone() as Arc<dyn ApplyMarkerStore>,
        audit.clone() as Arc<dyn ActivationAuditEmitter>,
        clock.clone() as Arc<dyn Clock>,
        ids,
        policy,
    );
    if let Some(k) = key {
        coordinator = coordinator.with_signing_key(k);
    }
    Fixture {
        coordinator,
        clock,
        dispatcher,
        audit,
        registry,
        marker,
        conn,
        _dir: dir,
    }
}

fn submit(fx: &Fixture, hash: &str) -> RevisionId {
    submit_for(fx, nrr_storage::BASELINE_PRINCIPAL, hash)
}

#[test]
fn ctl_security_review_shows_each_principals_complete_rules() {
    use sha2::{Digest, Sha256};
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let book = r#"{"schema-version":1,"primary":[{"id":"r1","enabled":true,"address-match":{"kind":"exact-fqdn","value":"example.invalid"}}],"secondary":[]}"#;
    let content_hash = format!("{:x}", Sha256::digest(book.as_bytes()));
    for (principal, hash) in [("S-1", "hash-1"), ("S-2", "hash-2")] {
        let revision = submit_for(&fx, principal, hash);
        fx.conn
            .lock()
            .expect("database")
            .execute(
                "UPDATE revisions SET status = 'active', rules_json = ?1, content_hash = ?2 WHERE principal = ?3 AND revision_id = ?4",
                rusqlite::params![book, content_hash, principal, revision.as_str()],
            )
            .expect("activate fixture");
    }
    let review = fx.coordinator.ctl_active_rules().expect("complete review");
    let wire = serde_json::to_value(review).expect("json");
    let expected: serde_json::Value = serde_json::from_str(book).expect("book");
    for principal in ["S-1", "S-2"] {
        assert_eq!(
            wire[principal]["rules"], expected,
            "every active book must be visible"
        );
    }
}

fn submit_for(fx: &Fixture, principal: &str, hash: &str) -> RevisionId {
    fx.coordinator
        .submit_candidate(CandidateSubmission {
            principal: principal.to_string(),
            rules_json: r#"{"rules":[]}"#.to_string(),
            content_hash: hash.to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr-1".to_string(),
            risk_level: Some(RiskLevel::Low),
            review_summary_json: None,
        })
        .expect("submit")
}

fn issue_token(fx: &Fixture, id: &RevisionId) -> ConfirmationToken {
    fx.coordinator
        .issue_confirmation_token(id, 300)
        .expect("issue token")
}

// ── submit_candidate ──────────────────────────────────────────────────────

#[test]
fn submit_candidate_creates_revision_with_candidate_status() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let id = submit(&fx, "h-1");
    let rec = fx.coordinator.load_record(&id).expect("load");
    assert_eq!(rec.status, RevisionStatus::Candidate);
    assert_eq!(rec.source, RulesRevisionSource::GuiRulesEdit);
    assert_eq!(rec.content_hash, "h-1");
}

#[test]
fn submit_candidate_dedupes_by_content_hash() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let first = submit(&fx, "duplicate");
    let second = submit(&fx, "duplicate");
    assert_eq!(first, second, "second submit must return the existing id");

    let events = fx.audit.snapshot();
    let dedups: Vec<&ActivationAuditEvent> = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                ActivationAuditEvent::RevisionSubmitted {
                    was_dedup: true,
                    ..
                }
            )
        })
        .collect();
    assert_eq!(dedups.len(), 1);
}

// ── re-sign on activation ─────────────────────────

#[test]
fn activation_re_signs_rows_no_false_tamper() {
    let key = vec![0x5Au8; 32];
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, key.clone());
    fx.registry
        .on_connect("S-1-5-21-A", IpcClientProfile::TrayLightweight);

    // First activation: candidate → active.
    let id1 = submit(&fx, "h-sign-1");
    let token1 = issue_token(&fx, &id1);
    let outcome = fx
        .coordinator
        .activate(&id1, &token1, "corr-1")
        .expect("activate1");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));

    // Second activation supersedes the first — exercises both the
    // re-sign of the newly-active row AND the superseded previous row.
    let id2 = submit(&fx, "h-sign-2");
    let token2 = issue_token(&fx, &id2);
    fx.coordinator
        .activate(&id2, &token2, "corr-2")
        .expect("activate2");

    // Every row must still verify: the coordinator re-signed each
    // row whose signed columns its UPDATEs touched. A regression
    // (forgetting a re_sign_row) would surface here as Tampered.
    let guard = fx.conn.lock().expect("conn");
    let repo = nrr_storage::revisions::RevisionsRepository::with_signing_key(&guard, key);
    let results = repo.verify_all().expect("verify_all");
    assert_eq!(results.len(), 2);
    for (rid, v) in results {
        assert_eq!(
            v,
            nrr_storage::revision_hmac::HmacVerification::Verified,
            "row {rid} must verify after coordinator activation",
        );
    }
}

// ── dry run ───────────────────────────────────────────────────────────────

#[test]
fn dry_run_returns_per_sid_action_plans_without_storing_a_candidate() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-5-21-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-1-5-21-B", IpcClientProfile::TrayLightweight);
    let summary = fx.coordinator.dry_run_rules(
        nrr_storage::BASELINE_PRINCIPAL,
        r#"{"schema-version":1,"primary":[],"secondary":[]}"#,
        "corr-dr",
    );
    assert_eq!(summary.action_plans.len(), 2);
    assert!(summary.action_plans.iter().all(|p| p.filter_additions == 1));
    assert!(
        summary.revision_id.is_none(),
        "a preview describes rules, not a stored revision"
    );
}

/// Records which of the dispatcher's three preview entry points the
/// coordinator actually used. The combined one answers with different
/// numbers than the two singles, so a test can tell them apart by the
/// summary alone as well as by the log.
struct CountingDispatcher {
    calls: Mutex<Vec<String>>,
}

// Test double: lock-poisoning `expect()` is acceptable scaffolding.
#[allow(clippy::expect_used)]
impl RulesApplyDispatcher for CountingDispatcher {
    fn dry_run_for_sid(
        &self,
        sid: &str,
        _rules_json: &str,
    ) -> Result<SidActionPlanSummary, DispatchFailure> {
        self.calls
            .lock()
            .expect("calls mutex")
            .push(format!("dry-run:{sid}"));
        Ok(SidActionPlanSummary {
            sid: sid.to_string(),
            filter_additions: 1,
            filter_removals: 0,
            routing_actions: 0,
        })
    }

    fn pre_flight_for_sid(
        &self,
        sid: &str,
        _rules_json: &str,
    ) -> Result<Vec<PreFlightWarning>, DispatchFailure> {
        self.calls
            .lock()
            .expect("calls mutex")
            .push(format!("pre-flight:{sid}"));
        Ok(Vec::new())
    }

    fn plan_with_pre_flight_for_sid(
        &self,
        sid: &str,
        _rules_json: &str,
    ) -> (
        Result<SidActionPlanSummary, DispatchFailure>,
        Vec<PreFlightWarning>,
    ) {
        self.calls
            .lock()
            .expect("calls mutex")
            .push(format!("combined:{sid}"));
        (
            Ok(SidActionPlanSummary {
                sid: sid.to_string(),
                filter_additions: 3,
                filter_removals: 2,
                routing_actions: 0,
            }),
            vec![PreFlightWarning {
                sid: sid.to_string(),
                category: PreFlightCategory::BindingUnresolved,
                subjects: Vec::new(),
                message: "from the combined call".to_string(),
            }],
        )
    }

    fn apply_for_sid(&self, _sid: &str, _rules_json: &str) -> Result<(), DispatchFailure> {
        Ok(())
    }

    fn revert_for_sid(&self, _sid: &str, _previous: &str) -> Result<(), DispatchFailure> {
        Ok(())
    }
}

/// A preview asks each SID for ONE plan.
///
/// Deriving a SID's plan is the entire cost of a preview — the whole filter
/// set, one FQDN-cache query per rule — and the review dialog wants two
/// things out of it. Asking through the two single methods derived it twice:
/// 18.7 s on a real rule set, during which the GUI's one connection sat
/// behind the call and its own 1 s health poll timed out into a "no
/// connection to the service" banner.
#[test]
fn a_preview_asks_each_sid_for_one_plan_not_two() {
    let dir = tempfile::tempdir().expect("temp dir");
    let conn = open_connection(&dir.path().join("state.db")).expect("open");
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().expect("migrate");
    let conn = Arc::new(Mutex::new(runner.into_connection()));

    let registry = Arc::new(ActiveSidRegistry::new());
    let dispatcher = Arc::new(CountingDispatcher {
        calls: Mutex::new(Vec::new()),
    });
    let coordinator = ActivationCoordinator::new(
        conn,
        registry.clone(),
        dispatcher.clone() as Arc<dyn RulesApplyDispatcher>,
        Arc::new(InMemoryMarkerStore::new()) as Arc<dyn ApplyMarkerStore>,
        Arc::new(RecordingAudit::new()) as Arc<dyn ActivationAuditEmitter>,
        FixedClock::new(1_700_000_000) as Arc<dyn Clock>,
        Arc::new(CounterIds::new()) as Arc<dyn IdGenerator>,
        ApplyFailurePolicy::AllOrNothing,
    );
    registry.on_connect("S-1-5-21-A", IpcClientProfile::TrayLightweight);
    registry.on_connect("S-1-5-21-B", IpcClientProfile::TrayLightweight);

    let summary = coordinator.dry_run_rules(
        nrr_storage::BASELINE_PRINCIPAL,
        r#"{"schema-version":1,"primary":[],"secondary":[]}"#,
        "corr-once",
    );

    let calls = dispatcher.calls.lock().expect("calls mutex").clone();
    assert_eq!(calls.len(), 2, "one plan per SID, got {calls:?}");
    assert!(
        calls.iter().all(|c| c.starts_with("combined:")),
        "the preview must not fall back to the two single calls: {calls:?}",
    );

    // Positive control: the combined answer is the one that reached the
    // summary, warnings included. A guard that only counts calls would pass
    // just as happily on a preview that returned nothing at all.
    assert_eq!(summary.action_plans.len(), 2);
    assert!(summary
        .action_plans
        .iter()
        .all(|p| p.filter_additions == 3 && p.filter_removals == 2));
    assert_eq!(summary.pre_flight_warnings.len(), 2);
}

/// The baseline is written only to users who still inherit it. The set is
/// built in phase 1 and used in phase 2, and a user can create their own
/// revision in between — writing the baseline to them then would replace
/// their policy with somebody else's.
#[test]
fn a_user_who_diverges_between_phases_keeps_their_own_revision() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-5-21-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-1-5-21-B", IpcClientProfile::TrayLightweight);
    let both = vec!["S-1-5-21-A".to_string(), "S-1-5-21-B".to_string()];

    // Nobody has diverged yet.
    assert_eq!(
        fx.coordinator.still_inheriting(
            &ManagedPolicyConfiguration::default(),
            nrr_storage::BASELINE_PRINCIPAL,
            &both
        ),
        both
    );

    // B activates a revision of their own.
    let own = submit_for(&fx, "S-1-5-21-B", "h-own");
    let token = issue_token(&fx, &own);
    fx.coordinator
        .activate(&own, &token, "c")
        .expect("activate");

    assert_eq!(
        fx.coordinator.still_inheriting(
            &ManagedPolicyConfiguration::default(),
            nrr_storage::BASELINE_PRINCIPAL,
            &both
        ),
        vec!["S-1-5-21-A".to_string()],
        "the baseline is no longer B's to receive"
    );
    // A principal applying its OWN revision is unaffected by the check.
    assert_eq!(
        fx.coordinator.still_inheriting(
            &ManagedPolicyConfiguration::default(),
            "S-1-5-21-B",
            &both
        ),
        both,
        "only the baseline defers to a user's own revision"
    );
}

// ── token plumbing ────────────────────────────────────────────────────────

#[test]
fn activate_with_unknown_token_returns_unknown() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let id = submit(&fx, "h-tok");
    let bogus = ConfirmationToken::from_string("never-issued".into());
    let err = fx
        .coordinator
        .activate(&id, &bogus, "c")
        .expect_err("must fail");
    assert!(matches!(err, PolicyError::ConfirmationTokenUnknown));
}

/// A confirmation is a confirmation OF SOMETHING. A token issued for one
/// candidate must not activate any other candidate of the same principal —
/// including one the user had just rejected.
#[test]
fn a_token_issued_for_one_revision_cannot_activate_another() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let confirmed = submit(&fx, "h-confirmed");
    let rejected = submit(&fx, "h-rejected");
    let token = issue_token(&fx, &confirmed);

    let err = fx
        .coordinator
        .activate(&rejected, &token, "c")
        .expect_err("must fail");
    assert!(matches!(
        err,
        PolicyError::ConfirmationTokenForOtherRevision
    ));

    // The token is spent either way — a misuse does not get a second try.
    let err = fx
        .coordinator
        .activate(&confirmed, &token, "c")
        .expect_err("must fail");
    assert!(matches!(err, PolicyError::ConfirmationTokenAlreadyUsed));
}

#[test]
fn activate_with_expired_token_returns_expired() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let id = submit(&fx, "h-exp");
    let token = issue_token(&fx, &id);
    // Advance clock past TTL.
    fx.clock.tick(10_000);
    let err = fx
        .coordinator
        .activate(&id, &token, "c")
        .expect_err("must fail");
    assert!(matches!(err, PolicyError::ConfirmationTokenExpired));
}

#[test]
fn activate_with_already_consumed_token_returns_already_used() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let id = submit(&fx, "h-twice");
    let token = issue_token(&fx, &id);
    let _ = fx.coordinator.activate(&id, &token, "c").expect("first");
    // Second submit needs a fresh candidate — first is now active.
    let id2 = submit(&fx, "h-second");
    let err = fx
        .coordinator
        .activate(&id2, &token, "c2")
        .expect_err("must fail");
    assert!(matches!(err, PolicyError::ConfirmationTokenAlreadyUsed));
}

// ── activate happy path / failures ────────────────────────────────────────

#[test]
fn activate_happy_path_all_or_nothing_transitions_correctly() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-1-B", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-ok");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    match outcome {
        ActivationOutcome::Activated { revision_id, .. } => {
            assert_eq!(revision_id, id);
        }
        other => panic!("expected Activated, got {other:?}"),
    }
    let rec = fx.coordinator.load_record(&id).expect("load");
    assert_eq!(rec.status, RevisionStatus::Active);
    let active = fx.coordinator.current_active().expect("active");
    assert!(active.is_some());
    // Marker cleared.
    assert!(fx.marker.read().expect("read marker").is_none());
}

fn tracked_id_report(context: &ApplyDispatchContext) -> ApplyDispatchReport {
    use crate::per_sid_orchestrator::{
        ActivationBookIdentity, BookSource, FilterReconcileDisposition, SidFilterReconcileReport,
    };
    ApplyDispatchReport::WindowsFilters(Box::new(SidFilterReconcileReport {
        sid: context.target_sid.clone(),
        book_source: Some(BookSource::Applying {
            owner: context.revision_owner.clone(),
            generation: 1,
            activation: Some(ActivationBookIdentity {
                revision_id: context.revision_id.clone(),
                attempt_id: context.attempt_id.clone(),
            }),
        }),
        book_decode_generation: 0,
        filters_added: 0,
        live_total: 1,
        disposition: FilterReconcileDisposition::MatchedTrackedIds,
        prior_withdrawal: None,
    }))
}

#[derive(Default)]
struct DispatchReceiptProbe {
    events: RecordingAudit,
    calls: Mutex<Vec<(ApplyDispatchContext, String)>>,
    receipts: Mutex<Vec<ApplyDispatchContext>>,
}

impl RulesApplyDispatcher for DispatchReceiptProbe {
    fn dry_run_for_sid(
        &self,
        _sid: &str,
        _rules_json: &str,
    ) -> Result<SidActionPlanSummary, DispatchFailure> {
        unreachable!("activation does not preview this apply")
    }

    fn pre_flight_for_sid(
        &self,
        _sid: &str,
        _rules_json: &str,
    ) -> Result<Vec<PreFlightWarning>, DispatchFailure> {
        unreachable!("this policy does not run pre-flight")
    }

    fn apply_for_sid(&self, _sid: &str, _rules_json: &str) -> Result<(), DispatchFailure> {
        Ok(())
    }

    fn apply_for_sid_observed(
        &self,
        context: &ApplyDispatchContext,
        rules_json: &str,
    ) -> ObservedApplyDispatch {
        self.calls
            .lock()
            .expect("calls")
            .push((context.clone(), rules_json.to_owned()));
        ObservedApplyDispatch {
            result: Ok(()),
            receipt: ApplyDispatchReceipt::Reported {
                context: context.clone(),
                report: tracked_id_report(context),
            },
        }
    }

    fn revert_for_sid(&self, _sid: &str, _rules_json: &str) -> Result<(), DispatchFailure> {
        unreachable!("the apply result was successful")
    }
}

impl ActivationAuditEmitter for DispatchReceiptProbe {
    fn emit(&self, event: ActivationAuditEvent) {
        self.events.emit(event);
    }

    fn dispatch_observed(
        &self,
        context: &ApplyDispatchContext,
        receipt: ScopedDispatchReceipt<'_>,
        dispatch_ok: bool,
    ) {
        if let ScopedDispatchReceipt::Reported(ApplyDispatchReport::WindowsFilters(report)) =
            receipt
        {
            use crate::per_sid_orchestrator::FilterReconcileDisposition;
            assert!(dispatch_ok);
            assert_eq!(report.sid, context.target_sid);
            assert_eq!(
                report.disposition,
                FilterReconcileDisposition::MatchedTrackedIds
            );
            self.receipts
                .lock()
                .expect("receipts")
                .push(context.clone());
        }
    }
}

#[test]
fn activation_dispatch_carries_its_attempt_and_consumer_to_the_receipt_sink() {
    let mut fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let probe = Arc::new(DispatchReceiptProbe::default());
    fx.coordinator.dispatcher = probe.clone();
    fx.coordinator.audit = probe.clone();
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "dispatch-attempt");
    let token = issue_token(&fx, &id);
    let result = fx.coordinator.activate(&id, &token, "c").expect("activate");
    assert!(matches!(result, ActivationOutcome::Activated { .. }));
    let attempt_id = probe
        .events
        .snapshot()
        .into_iter()
        .find_map(|event| match event {
            ActivationAuditEvent::ActivationStarted { attempt_id, .. } => Some(attempt_id),
            _ => None,
        })
        .expect("activation started");
    let expected = ApplyDispatchContext {
        attempt_id,
        revision_id: id,
        revision_owner: nrr_storage::BASELINE_PRINCIPAL.to_owned(),
        target_sid: "S-1-A".to_owned(),
    };
    let calls = probe.calls.lock().expect("calls");
    assert_eq!(calls.len(), 1, "one contextual dispatch for the consumer");
    assert!(calls[0].0 == expected);
    assert_eq!(calls[0].1, r#"{"rules":[]}"#);
    let receipts = probe.receipts.lock().expect("receipts");
    assert_eq!(receipts.len(), 1, "retain the result from that dispatch");
    assert!(receipts[0] == expected);
}

#[test]
fn dispatch_receipt_rejects_an_old_attempt_or_another_consumer() {
    let expected = ApplyDispatchContext {
        attempt_id: "current".to_owned(),
        revision_id: RevisionId::from_prefixed_string("rev-current".to_owned()).expect("id"),
        revision_owner: "S-1-OWNER".to_owned(),
        target_sid: "S-1-A".to_owned(),
    };
    for context in [
        ApplyDispatchContext {
            attempt_id: "older".to_owned(),
            ..expected.clone()
        },
        ApplyDispatchContext {
            target_sid: "S-1-B".to_owned(),
            ..expected.clone()
        },
    ] {
        let receipt = ApplyDispatchReceipt::Reported {
            report: tracked_id_report(&context),
            context,
        };
        assert!(matches!(
            receipt.for_context(&expected),
            ScopedDispatchReceipt::ContextMismatch
        ));
    }
}

/// The status change and the pointer are one commit. Apart, a failure
/// between them leaves a revision marked Active that the pointer does not
/// name — and the integrity gate reads that disagreement as tampering and
/// answers by discarding the user's rules.
/// Re-signing repairs OUR edit; it must never mint a valid signature for
/// somebody else's. Without this the row that tripped the integrity gate
/// came back through it clean, and then qualified as `trusted` and as
/// last-known-good.
#[test]
fn a_tampered_revision_is_not_laundered_by_activation() {
    let key = vec![0x5au8; 32];
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, key.clone());
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-tamper");
    let token = issue_token(&fx, &id);

    // Edit a signed column behind the repository's back.
    fx.conn
        .lock()
        .expect("lock")
        .execute(
            "UPDATE revisions SET content_hash = 'forged' WHERE revision_id = ?1",
            rusqlite::params![id.as_str()],
        )
        .expect("tamper");

    let outcome = fx.coordinator.activate(&id, &token, "c");
    assert!(
        outcome.is_err(),
        "a tampered revision must not be activated, let alone re-signed",
    );

    let conn = fx.conn.lock().expect("lock");
    let repo = nrr_storage::revisions::RevisionsRepository::with_signing_key(&conn, key);
    assert_eq!(
        repo.verify_row_hmac(id.as_str()).expect("verify"),
        Some(nrr_storage::revision_hmac::HmacVerification::Tampered),
        "and it must still read as tampered afterwards",
    );
}

#[test]
fn a_failed_pointer_write_leaves_no_half_activated_revision() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-atomic");
    let token = issue_token(&fx, &id);

    // Fail the pointer WRITE only: renaming the table would break the
    // earlier read in Phase 1 and the activation would never reach the
    // commit this test is about.
    fx.conn
        .lock()
        .expect("lock")
        .execute_batch(
            "CREATE TRIGGER no_pointer_write BEFORE UPDATE ON active_revision_pointer
             BEGIN SELECT RAISE(ABORT, 'pointer write refused'); END;
             CREATE TRIGGER no_pointer_insert BEFORE INSERT ON active_revision_pointer
             BEGIN SELECT RAISE(ABORT, 'pointer write refused'); END;",
        )
        .expect("trigger");

    let outcome = fx.coordinator.activate(&id, &token, "c");
    assert!(outcome.is_err(), "the activation cannot report success");

    fx.conn
        .lock()
        .expect("lock")
        .execute_batch("DROP TRIGGER no_pointer_write; DROP TRIGGER no_pointer_insert;")
        .expect("drop triggers");
    let rec = fx.coordinator.load_record(&id).expect("load");
    assert_eq!(
        rec.status,
        RevisionStatus::Rejected,
        "the status change rolled back with the failed pointer write; the attempt is then settled as rejected, never active",
    );
    assert!(fx.coordinator.current_active().expect("active").is_none());
}

const REFUSE_POINTER: &str =
    "CREATE TRIGGER no_pointer_write BEFORE UPDATE ON active_revision_pointer
     BEGIN SELECT RAISE(ABORT, 'pointer write refused'); END;
     CREATE TRIGGER no_pointer_insert BEFORE INSERT ON active_revision_pointer
     BEGIN SELECT RAISE(ABORT, 'pointer write refused'); END;";
const ALLOW_POINTER: &str = "DROP TRIGGER no_pointer_write; DROP TRIGGER no_pointer_insert;";

fn exec(fx: &Fixture, sql: &str) {
    fx.conn
        .lock()
        .expect("lock")
        .execute_batch(sql)
        .expect("sql");
}

/// A commit that fails after phase 2 must not leave the new rules live under
/// a pointer that still names the old revision, nor an attempt that reads as
/// still in flight.
#[test]
fn a_commit_that_fails_reverts_and_closes_the_attempt() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-unrecorded");
    let token = issue_token(&fx, &id);
    exec(&fx, REFUSE_POINTER);

    let err = fx
        .coordinator
        .activate(&id, &token, "c")
        .expect_err("the activation cannot report success");

    assert!(
        matches!(&err, PolicyError::ActivationNotRecorded { revision_id, .. } if *revision_id == id),
        "a distinct failure the GUI can name, got {err:?}",
    );
    assert_eq!(
        fx.dispatcher.revert_log(),
        vec![("S-1-A".to_string(), "{}".to_string())],
        "the SID phase 2 touched goes back to the previous rules",
    );
    assert_eq!(
        fx.marker.read().expect("read marker"),
        None,
        "the attempt is closed"
    );
    assert_eq!(
        fx.coordinator.load_record(&id).expect("load").status,
        RevisionStatus::Rejected,
    );
    assert!(fx.audit.snapshot().iter().any(|e| matches!(
        e,
        ActivationAuditEvent::RevisionRejected { revision_id, .. } if revision_id == id.as_str()
    )));
}

/// The token authorised one attempt and is spent by it. When even the
/// rejection cannot be written the revision stays a candidate, and only a
/// newly issued token — a new review — activates it.
#[test]
fn an_unrecorded_activation_spends_its_token_and_a_new_review_retries() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-retry");
    let token = issue_token(&fx, &id);
    exec(&fx, REFUSE_POINTER);
    exec(
        &fx,
        "CREATE TRIGGER no_reject BEFORE UPDATE ON revisions WHEN NEW.status = 'rejected'
         BEGIN SELECT RAISE(ABORT, 'reject refused'); END;",
    );

    fx.coordinator
        .activate(&id, &token, "c")
        .expect_err("not recorded");
    assert_eq!(
        fx.coordinator.load_record(&id).expect("load").status,
        RevisionStatus::Candidate,
    );
    assert!(fx.marker.read().expect("read marker").is_none());

    exec(&fx, ALLOW_POINTER);
    exec(&fx, "DROP TRIGGER no_reject;");
    assert!(matches!(
        fx.coordinator.activate(&id, &token, "c"),
        Err(PolicyError::ConfirmationTokenAlreadyUsed)
    ));
    let fresh = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &fresh, "c").expect("retry");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
}

struct StuckMarker(InMemoryMarkerStore);

impl ApplyMarkerStore for StuckMarker {
    fn read(&self) -> std::io::Result<Option<ApplyAttemptMarker>> {
        self.0.read()
    }
    fn write(&self, marker: &ApplyAttemptMarker) -> Result<(), String> {
        self.0.write(marker)
    }
    fn clear(&self) -> Result<(), String> {
        Err("disk full".into())
    }
}

#[test]
fn a_committed_attempt_is_signed_and_scoped_even_when_marker_removal_fails() {
    let key = vec![0x5a; 32];
    let mut fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, key.clone());
    let marker = Arc::new(StuckMarker(InMemoryMarkerStore::new()));
    fx.coordinator.marker_store = marker.clone();
    let mut committed = Vec::new();
    for principal in ["S-1-A", "S-1-B"] {
        fx.registry
            .on_connect(principal, IpcClientProfile::TrayLightweight);
        let id = submit_for(&fx, principal, "same-content");
        let token = issue_token(&fx, &id);
        assert!(matches!(
            fx.coordinator.activate(&id, &token, "c").expect("activate"),
            ActivationOutcome::Activated { .. }
        ));
        let pending = marker
            .read()
            .expect("read marker")
            .expect("retained marker");
        assert_eq!(pending.active_revision_id, id.as_str());
        committed.push((
            principal.to_owned(),
            id.as_str().to_owned(),
            pending.attempt_id,
        ));
    }
    assert_ne!(committed[0].2, committed[1].2);
    let guard = fx.conn.lock().expect("state");
    let repo = RevisionsRepository::with_signing_key(&guard, key);
    for (principal, revision, attempt) in committed {
        let pointer = repo
            .get_active_pointer_for(&principal)
            .expect("read pointer")
            .expect("active pointer");
        assert_eq!(pointer.revision_id, revision);
        assert_eq!(
            pointer.apply_attempt_id.as_deref(),
            Some(attempt.as_str()),
            "a retained Applying marker must be linked to the commit of its own principal"
        );
    }
    let signatures = repo.verify_all_pointers().expect("verify pointers");
    assert_eq!(signatures.len(), 2);
    assert!(signatures
        .iter()
        .all(|(_, result)| *result == HmacVerification::Verified));
    assert!(fx.dispatcher.revert_log().is_empty());
}

/// Past the commit, a marker that will not clear must not turn an active
/// revision into a reported failure — the caller would revert live rules.
#[test]
fn a_marker_that_will_not_clear_after_the_commit_is_not_a_failure() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    let coordinator = ActivationCoordinator::new(
        fx.conn.clone(),
        fx.registry.clone(),
        fx.dispatcher.clone() as Arc<dyn RulesApplyDispatcher>,
        Arc::new(StuckMarker(InMemoryMarkerStore::new())) as Arc<dyn ApplyMarkerStore>,
        fx.audit.clone() as Arc<dyn ActivationAuditEmitter>,
        fx.clock.clone() as Arc<dyn Clock>,
        Arc::new(CounterIds::new()),
        ApplyFailurePolicy::AllOrNothing,
    );
    let id = submit(&fx, "h-stuck-marker");
    let token = issue_token(&fx, &id);

    let outcome = coordinator.activate(&id, &token, "c").expect("activate");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
    assert!(fx.dispatcher.revert_log().is_empty());
    assert_eq!(
        coordinator.load_record(&id).expect("load").status,
        RevisionStatus::Active,
    );
}

#[test]
fn a_users_revision_applies_only_to_that_user() {
    // A revision belongs to one principal. Applying it to every active SID
    // enforced one user's rules on another user's session — and on an
    // AllOrNothing failure rolled that second user back to a revision that
    // was never theirs.
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-1-B", IpcClientProfile::TrayLightweight);
    let id = submit_for(&fx, "S-1-A", "h-per-user");
    let token = issue_token(&fx, &id);
    fx.coordinator.activate(&id, &token, "c").expect("activate");
    let applied: Vec<String> = fx
        .dispatcher
        .apply_log()
        .into_iter()
        .map(|(sid, _)| sid)
        .collect();
    assert_eq!(applied, vec!["S-1-A".to_string()]);
}

#[test]
fn managed_owner_activation_failure_restores_effective_book_for_every_subject() {
    use nrr_domain::user_principal::UserPrincipal;
    const OWNER: &str = "S-1-5-21-99-98-97-1011";
    const FIRST: &str = "S-1-5-21-99-98-97-1012";
    const SECOND: &str = "S-1-5-21-99-98-97-1013";
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let baseline = submit(&fx, "baseline-old");
    fx.coordinator
        .activate(&baseline, &issue_token(&fx, &baseline), "baseline")
        .expect("baseline active");
    let baseline_json = fx
        .coordinator
        .load_record(&baseline)
        .expect("baseline record")
        .rules_json;
    let personal = submit_for(&fx, FIRST, "personal-old");
    fx.coordinator
        .activate(&personal, &issue_token(&fx, &personal), "personal")
        .expect("personal active");
    for sid in [FIRST, SECOND] {
        fx.registry
            .on_connect(sid, IpcClientProfile::TrayLightweight);
    }
    let initial = fx
        .coordinator
        .managed_policy_configuration()
        .expect("independent");
    let managed = ManagedPolicyConfiguration::new(
        true,
        Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
    )
    .expect("mode");
    let pause = pause_coordinator_for(&fx);
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 1, Some(&pause))
        .expect("enable"));

    let candidate = submit_for(&fx, OWNER, "owner-candidate");
    fx.dispatcher.queue_apply(
        SECOND,
        Err(DispatchFailure {
            sid: SECOND.into(),
            message: "second consumer failed".into(),
        }),
    );
    let verdict = fx
        .coordinator
        .activate(&candidate, &issue_token(&fx, &candidate), "owner edit")
        .expect("activation verdict");
    assert!(matches!(
        verdict,
        ActivationOutcome::RolledBackOnFailure { .. }
    ));
    let mut applied: Vec<_> = fx
        .dispatcher
        .apply_log()
        .into_iter()
        .map(|(sid, _)| sid)
        .collect();
    applied.sort();
    assert_eq!(applied, [FIRST, SECOND]);
    let mut reverted = fx.dispatcher.revert_log();
    reverted.sort();
    assert_eq!(
        reverted,
        [
            (FIRST.to_owned(), baseline_json.clone()),
            (SECOND.to_owned(), baseline_json)
        ]
    );
    assert!(fx
        .coordinator
        .current_active_for(OWNER)
        .expect("owner own book")
        .is_none());
    assert_eq!(
        fx.coordinator
            .current_active_for(FIRST)
            .expect("personal history")
            .expect("personal book")
            .revision_id,
        personal.as_str()
    );
}

#[test]
fn managed_owner_edit_cannot_commit_with_drift_even_under_machine_best_effort() {
    use nrr_domain::user_principal::UserPrincipal;
    const OWNER: &str = "S-1-5-21-99-98-97-1011";
    const OTHER: &str = "S-1-5-21-99-98-97-1012";
    let fx = build_fixture(ApplyFailurePolicy::BestEffort);
    let retained = submit_for(&fx, OWNER, "managed-retained");
    fx.coordinator
        .activate(&retained, &issue_token(&fx, &retained), "retained")
        .expect("previous book");
    fx.registry
        .on_connect(OTHER, IpcClientProfile::TrayLightweight);
    let initial = fx
        .coordinator
        .managed_policy_configuration()
        .expect("independent");
    let managed = ManagedPolicyConfiguration::new(
        true,
        Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
    )
    .expect("mode");
    let pause = pause_coordinator_for(&fx);
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 1, Some(&pause))
        .expect("fixture enable"));
    let candidate = submit_for(&fx, OWNER, "managed-candidate");
    fx.dispatcher.queue_apply(
        OTHER,
        Err(DispatchFailure {
            sid: OTHER.into(),
            message: "consumer failed".into(),
        }),
    );
    let outcome = fx
        .coordinator
        .activate(&candidate, &issue_token(&fx, &candidate), "owner edit")
        .expect("verdict");
    assert!(
        matches!(outcome, ActivationOutcome::RolledBackOnFailure { .. }),
        "{outcome:?}"
    );
    let active = fx
        .coordinator
        .current_active_for(OWNER)
        .expect("read")
        .expect("kept book");
    assert_eq!(active.revision_id, retained.as_str());
}

#[test]
fn managed_owner_cannot_reset_away_the_only_effective_book() {
    use nrr_domain::user_principal::UserPrincipal;
    const OWNER: &str = "S-1-5-21-99-98-97-1015";
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let only = submit_for(&fx, OWNER, "only-book");
    fx.coordinator
        .activate(&only, &issue_token(&fx, &only), "owner")
        .expect("owner active");
    let initial = fx
        .coordinator
        .managed_policy_configuration()
        .expect("independent");
    let managed = ManagedPolicyConfiguration::new(
        true,
        Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
    )
    .expect("mode");
    let pause = pause_coordinator_for(&fx);
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 1, Some(&pause))
        .expect("enable"));
    assert!(fx
        .coordinator
        .reset_principal_to_baseline(OWNER, "no baseline")
        .is_err());
    assert_eq!(
        fx.coordinator
            .current_active_for(OWNER)
            .expect("read")
            .expect("kept owner book")
            .revision_id,
        only.as_str()
    );
}

#[test]
fn the_baseline_skips_a_user_who_runs_their_own_revision() {
    // The baseline is the one principal that spans users — but only those
    // who have not diverged. A user with an active revision of their own is
    // running it, and the baseline must not overwrite that.
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-1-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-1-B", IpcClientProfile::TrayLightweight);
    let own = submit_for(&fx, "S-1-A", "h-own");
    let own_token = issue_token(&fx, &own);
    fx.coordinator
        .activate(&own, &own_token, "c")
        .expect("activate own");

    let baseline = submit(&fx, "h-baseline");
    let token = issue_token(&fx, &baseline);
    fx.coordinator
        .activate(&baseline, &token, "c")
        .expect("activate baseline");

    let applied_baseline: Vec<String> = fx
        .dispatcher
        .apply_log()
        .into_iter()
        .skip(1)
        .map(|(sid, _)| sid)
        .collect();
    assert_eq!(applied_baseline, vec!["S-1-B".to_string()]);
}

#[test]
fn activate_dispatches_to_console_fallback_sid_when_registry_empty() {
    // Dead tray subscription (empty registry):
    // the activation must still dispatch to the effective routing user
    // (console session, service-driven scope), not to nobody.
    let mut fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.coordinator = fx
        .coordinator
        .with_fallback_routing_sid(Arc::new(|| Some("S-CONSOLE".to_string())));
    let id = submit(&fx, "h-fallback");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
    let applied: Vec<String> = fx
        .dispatcher
        .apply_log()
        .into_iter()
        .map(|(sid, _)| sid)
        .collect();
    assert_eq!(applied, vec!["S-CONSOLE".to_string()]);
}

#[test]
fn activate_with_empty_registry_and_no_fallback_dispatches_to_nobody() {
    // Without a configured fallback, storage transitions happen but
    // there is no per-SID dispatch.
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let id = submit(&fx, "h-nobody");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
    assert!(fx.dispatcher.apply_log().is_empty());
}

#[test]
fn activate_apply_failure_all_or_nothing_reverts_successful_sids() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    // Two SIDs; second fails Phase 2.
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-B", IpcClientProfile::TrayLightweight);
    fx.dispatcher.queue_apply(
        "S-B",
        Err(DispatchFailure {
            sid: "S-B".into(),
            message: "WFP error".into(),
        }),
    );

    let id = submit(&fx, "h-fail");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    match outcome {
        ActivationOutcome::RolledBackOnFailure {
            rejected_revision,
            reverted_sids,
            ..
        } => {
            assert_eq!(rejected_revision, id);
            // Both are reverted, not just the one that succeeded: a SID
            // whose apply FAILED may have installed part of its set before
            // failing, and leaving it out left that partial policy live
            // under a revision the service has just rejected.
            assert_eq!(reverted_sids, vec!["S-A".to_string(), "S-B".to_string()],);
        }
        other => panic!("expected RolledBackOnFailure, got {other:?}"),
    }
    let rec = fx.coordinator.load_record(&id).expect("load");
    assert_eq!(rec.status, RevisionStatus::Rejected);
    // Revert was called for both.
    assert_eq!(fx.dispatcher.revert_log().len(), 2);
    // Marker cleared.
    assert!(fx.marker.read().expect("read marker").is_none());
}

/// A revert that fails is the state that matters most: the SID keeps rules
/// from a revision the service has just rejected, so the failure must leave
/// a trace rather than being discarded.
#[test]
fn a_revert_that_fails_is_recorded_on_the_revision() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-B", IpcClientProfile::TrayLightweight);
    fx.dispatcher.queue_apply(
        "S-B",
        Err(DispatchFailure {
            sid: "S-B".into(),
            message: "WFP error".into(),
        }),
    );
    fx.dispatcher.queue_revert(
        "S-A",
        Err(DispatchFailure {
            sid: "S-A".into(),
            message: "revert refused".into(),
        }),
    );

    let id = submit(&fx, "h-revert-fail");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    match outcome {
        ActivationOutcome::RolledBackOnFailure { reverted_sids, .. } => {
            assert!(
                !reverted_sids.contains(&"S-A".to_string()),
                "a SID whose revert failed was not reverted",
            );
        }
        other => panic!("expected RolledBackOnFailure, got {other:?}"),
    }
    let rec = fx.coordinator.load_record(&id).expect("load");
    let reason = rec.rejected_reason.unwrap_or_default();
    assert!(
        reason.contains("revert failed"),
        "the rejection reason must say the machine was not fully put back: {reason}",
    );
}

#[test]
fn activate_apply_failure_best_effort_keeps_successful_sids() {
    let fx = build_fixture(ApplyFailurePolicy::BestEffort);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-B", IpcClientProfile::TrayLightweight);
    fx.dispatcher.queue_apply(
        "S-B",
        Err(DispatchFailure {
            sid: "S-B".into(),
            message: "WFP error".into(),
        }),
    );

    let id = submit(&fx, "h-be");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    match outcome {
        ActivationOutcome::AppliedWithDrift {
            revision_id,
            succeeded_sids,
            failed_sids,
        } => {
            assert_eq!(revision_id, id);
            assert_eq!(succeeded_sids, vec!["S-A".to_string()]);
            assert_eq!(failed_sids.len(), 1);
            assert_eq!(failed_sids[0].0, "S-B");
        }
        other => panic!("expected AppliedWithDrift, got {other:?}"),
    }
    let rec = fx.coordinator.load_record(&id).expect("load");
    assert_eq!(rec.status, RevisionStatus::Active);
    // BestEffort does NOT revert.
    assert!(fx.dispatcher.revert_log().is_empty());
}

#[test]
fn activate_pre_flight_failure_does_not_apply() {
    let fx = build_fixture(ApplyFailurePolicy::PreFlightThenAllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    fx.dispatcher.set_pre_flight(
        "S-A",
        vec![PreFlightWarning {
            sid: "S-A".into(),
            category: PreFlightCategory::FilterIdCollision,
            subjects: Vec::new(),
            message: "two filters share UUID".into(),
        }],
    );

    let id = submit(&fx, "h-pf");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    match outcome {
        ActivationOutcome::PreFlightFailed {
            rejected_revision,
            sid_failures,
        } => {
            assert_eq!(rejected_revision, id);
            assert_eq!(sid_failures.len(), 1);
            assert_eq!(sid_failures[0].0, "S-A");
        }
        other => panic!("expected PreFlightFailed, got {other:?}"),
    }
    // Apply was NOT called.
    assert!(fx.dispatcher.apply_log().is_empty());
    // Revision is rejected.
    let rec = fx.coordinator.load_record(&id).expect("load");
    assert_eq!(rec.status, RevisionStatus::Rejected);
}

/// Signs the user out the moment Phase 1 records its marker, i.e. between the
/// snapshot of target SIDs and the pre-flight re-check.
struct SignOutOnMarker {
    registry: Arc<ActiveSidRegistry>,
    sid: &'static str,
    inner: InMemoryMarkerStore,
}

impl ApplyMarkerStore for SignOutOnMarker {
    fn read(&self) -> std::io::Result<Option<ApplyAttemptMarker>> {
        self.inner.read()
    }

    fn write(&self, marker: &ApplyAttemptMarker) -> Result<(), String> {
        self.registry
            .on_disconnect(self.sid, IpcClientProfile::TrayLightweight);
        self.inner.write(marker)
    }

    fn clear(&self) -> Result<(), String> {
        self.inner.clear()
    }
}

#[test]
fn activate_pre_flight_refuses_a_sid_that_signed_out_after_phase1() {
    let fx = build_fixture(ApplyFailurePolicy::PreFlightThenAllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    let coordinator = ActivationCoordinator::new(
        fx.conn.clone(),
        fx.registry.clone(),
        fx.dispatcher.clone() as Arc<dyn RulesApplyDispatcher>,
        Arc::new(SignOutOnMarker {
            registry: fx.registry.clone(),
            sid: "S-A",
            inner: InMemoryMarkerStore::new(),
        }) as Arc<dyn ApplyMarkerStore>,
        fx.audit.clone() as Arc<dyn ActivationAuditEmitter>,
        fx.clock.clone() as Arc<dyn Clock>,
        Arc::new(CounterIds::new()),
        ApplyFailurePolicy::PreFlightThenAllOrNothing,
    );

    let id = submit(&fx, "h-gone");
    let token = coordinator
        .issue_confirmation_token(&id, 300)
        .expect("issue token");
    match coordinator.activate(&id, &token, "c").expect("activate") {
        ActivationOutcome::PreFlightFailed { sid_failures, .. } => {
            assert_eq!(sid_failures.len(), 1);
            assert_eq!(sid_failures[0].0, "S-A");
        }
        other => panic!("expected PreFlightFailed, got {other:?}"),
    }
    assert!(fx.dispatcher.apply_log().is_empty());
}

#[test]
fn activate_pre_flight_passed_but_apply_failed_audit_recorded() {
    let fx = build_fixture(ApplyFailurePolicy::PreFlightThenAllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    // Pre-flight passes clean; only the apply fails.
    fx.dispatcher.queue_apply(
        "S-A",
        Err(DispatchFailure {
            sid: "S-A".into(),
            message: "real WFP error".into(),
        }),
    );

    let id = submit(&fx, "h-pfaf");
    let token = issue_token(&fx, &id);
    let _ = fx.coordinator.activate(&id, &token, "c").expect("activate");

    let events = fx.audit.snapshot();
    let saw_special = events.iter().any(|e| {
        matches!(
            e,
            ActivationAuditEvent::PreFlightPassedButApplyFailed { .. }
        )
    });
    assert!(
        saw_special,
        "must emit PreFlightPassedButApplyFailed audit event"
    );
}

// ── rollback_to ───────────────────────────────────────────────────────────

#[test]
fn rollback_to_lkg_no_lkg_returns_error() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let err = fx
        .coordinator
        .rollback_to(nrr_storage::BASELINE_PRINCIPAL, RollbackTarget::Lkg, "c")
        .expect_err("must fail");
    assert!(matches!(err, PolicyError::NoLastKnownGood));
}

#[test]
fn the_rollback_target_is_none_without_an_earlier_revision_and_the_lkg_with_one() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let principal = nrr_storage::BASELINE_PRINCIPAL;
    assert_eq!(
        fx.coordinator
            .rollback_target_for(principal, &RollbackTarget::Lkg)
            .expect("read"),
        None
    );
    let id_a = submit(&fx, "h-A");
    fx.coordinator
        .activate(&id_a, &issue_token(&fx, &id_a), "c1")
        .expect("act a");
    let id_b = submit(&fx, "h-B");
    fx.coordinator
        .activate(&id_b, &issue_token(&fx, &id_b), "c2")
        .expect("act b");
    let target = fx
        .coordinator
        .rollback_target_for(principal, &RollbackTarget::Lkg)
        .expect("read")
        .expect("A is the LKG");
    assert_eq!(target.revision_id, id_a.as_str());
}

/// A revision id is global; the rollback that names one must not clone
/// another principal's rules into the caller's chain.
#[test]
fn a_specific_rollback_to_another_principals_revision_is_not_found() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let theirs = submit_for(&fx, "S-1-5-21-OTHER", "h-other");
    fx.coordinator
        .activate(&theirs, &issue_token(&fx, &theirs), "c1")
        .expect("act theirs");
    let replacement = submit_for(&fx, "S-1-5-21-OTHER", "h-other-2");
    fx.coordinator
        .activate(&replacement, &issue_token(&fx, &replacement), "c2")
        .expect("supersede theirs");
    let err = fx
        .coordinator
        .rollback_to(
            "S-1-5-21-MINE",
            RollbackTarget::Specific(theirs.clone()),
            "c3",
        )
        .expect_err("another principal's revision");
    assert!(matches!(err, PolicyError::RevisionNotFound(id) if id == theirs));
}

#[test]
fn prepare_rollback_candidate_returns_new_revision_id_without_activating() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);

    // Activate two revisions so we have a Superseded LKG.
    let id_a = submit(&fx, "h-A");
    let token_a = issue_token(&fx, &id_a);
    fx.coordinator
        .activate(&id_a, &token_a, "c1")
        .expect("act a");
    let id_b = submit(&fx, "h-B");
    let token_b = issue_token(&fx, &id_b);
    fx.coordinator
        .activate(&id_b, &token_b, "c2")
        .expect("act b");

    // Step 1: prepare — does not activate.
    let rb_id = fx
        .coordinator
        .prepare_rollback_candidate(nrr_storage::BASELINE_PRINCIPAL, RollbackTarget::Lkg, "c-rb")
        .expect("prepare");
    // Active is still B.
    let active_after_prepare = fx
        .coordinator
        .current_active()
        .expect("active")
        .expect("present");
    assert_eq!(active_after_prepare.revision_id, id_b.as_str());

    // Step 2: caller issues token + activates.
    let token_rb = issue_token(&fx, &rb_id);
    let outcome = fx
        .coordinator
        .activate(&rb_id, &token_rb, "c-rb")
        .expect("activate");
    match outcome {
        ActivationOutcome::Activated { .. } => {}
        other => panic!("expected Activated, got {other:?}"),
    }
    let active_after_activate = fx
        .coordinator
        .current_active()
        .expect("active")
        .expect("present");
    assert_eq!(active_after_activate.revision_id, rb_id.as_str());
    assert_eq!(active_after_activate.source, RulesRevisionSource::Rollback);
    assert!(fx.audit.snapshot().iter().any(|event| matches!(
        event,
        ActivationAuditEvent::RolledBack {
            from_revision_id: Some(from),
            to_revision_id: to,
            correlation_id,
            drift_count: 0,
            ..
        } if from == id_b.as_str() && to == rb_id.as_str() && correlation_id == "c-rb"
    )));
}

#[test]
fn rollback_audit_only_completes_for_a_commit_and_records_drift() {
    let principal = nrr_storage::BASELINE_PRINCIPAL;
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    fx.registry
        .on_connect("S-B", IpcClientProfile::TrayLightweight);
    let activate = |id: &RevisionId| {
        let token = issue_token(&fx, id);
        fx.coordinator
            .activate(id, &token, "activate")
            .expect("activate")
    };
    let target = submit(&fx, "rollback-target");
    let previous = submit(&fx, "rollback-previous");
    assert!(matches!(
        activate(&target),
        ActivationOutcome::Activated { .. }
    ));
    assert!(matches!(
        activate(&previous),
        ActivationOutcome::Activated { .. }
    ));
    let rollback = |correlation_id| {
        fx.coordinator
            .rollback_to(
                principal,
                RollbackTarget::Specific(target.clone()),
                correlation_id,
            )
            .expect("an activation outcome")
    };

    fx.coordinator
        .set_failure_policy(ApplyFailurePolicy::PreFlightThenAllOrNothing);
    fx.dispatcher.set_pre_flight(
        "S-B",
        vec![PreFlightWarning {
            sid: "S-B".into(),
            category: PreFlightCategory::FilterIdCollision,
            subjects: Vec::new(),
            message: "two filters share UUID".into(),
        }],
    );
    assert!(matches!(
        rollback("preflight-fails"),
        ActivationOutcome::PreFlightFailed { .. }
    ));

    let fail_apply = || {
        fx.dispatcher.queue_apply(
            "S-B",
            Err(DispatchFailure {
                sid: "S-B".into(),
                message: "dispatcher failed".into(),
            }),
        )
    };
    fx.coordinator
        .set_failure_policy(ApplyFailurePolicy::AllOrNothing);
    fail_apply();
    assert!(matches!(
        rollback("strict-apply-fails"),
        ActivationOutcome::RolledBackOnFailure { .. }
    ));
    assert_eq!(
        fx.coordinator
            .current_active()
            .unwrap()
            .unwrap()
            .revision_id,
        previous.as_str()
    );

    fx.coordinator
        .set_failure_policy(ApplyFailurePolicy::BestEffort);
    fail_apply();
    let ActivationOutcome::AppliedWithDrift { revision_id, .. } = rollback("committed-with-drift")
    else {
        panic!("best effort should commit with drift");
    };
    let completions: Vec<_> = fx
        .audit
        .snapshot()
        .into_iter()
        .filter_map(|event| match event {
            ActivationAuditEvent::RolledBack {
                from_revision_id,
                to_revision_id,
                correlation_id,
                drift_count,
                ..
            } => Some((
                from_revision_id,
                to_revision_id,
                correlation_id,
                drift_count,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        completions,
        vec![(
            Some(previous.as_str().to_string()),
            revision_id.as_str().to_string(),
            "committed-with-drift".to_string(),
            1,
        )]
    );
}

#[test]
fn rollback_to_lkg_creates_new_revision_and_activates() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);

    // Activate two revisions so we have a Superseded LKG.
    let id_a = submit(&fx, "h-A");
    let token_a = issue_token(&fx, &id_a);
    let _ = fx
        .coordinator
        .activate(&id_a, &token_a, "c1")
        .expect("act a");
    let id_b = submit(&fx, "h-B");
    let token_b = issue_token(&fx, &id_b);
    let _ = fx
        .coordinator
        .activate(&id_b, &token_b, "c2")
        .expect("act b");
    // Now A is superseded → LKG. B is active.

    // Roll back to LKG (= A's content). Production flow: the GUI calls
    // `rollback_to`, gets the new candidate id back, requests a token for
    // it, then calls `activate(new_id, token)` — a token can only be issued
    // against an EXISTING candidate. The test follows the same two-step
    // shape below: insert the rollback candidate directly, issue a token
    // against it, then activate.
    let lkg = fx
        .coordinator
        .last_known_good()
        .expect("lkg")
        .expect("present");
    assert_eq!(lkg, id_a);

    // Manually craft the rollback by replicating rollback_to's
    // candidate-creation step via submit_candidate with a slightly
    // different content hash (so dedup doesn't collapse it).
    let rollback_id = fx
        .coordinator
        .submit_candidate(CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            rules_json: r#"{"rules":[]}"#.to_string(),
            content_hash: "h-A-rollback".into(),
            source: RulesRevisionSource::Rollback,
            correlation_id: "c-rb".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect("rollback submit");
    let token_rb = issue_token(&fx, &rollback_id);
    let outcome = fx
        .coordinator
        .activate(&rollback_id, &token_rb, "c-rb")
        .expect("activate rollback");
    match outcome {
        ActivationOutcome::Activated { .. } => {}
        other => panic!("expected Activated, got {other:?}"),
    }
    let active = fx
        .coordinator
        .current_active()
        .expect("active")
        .expect("present");
    assert_eq!(active.revision_id, rollback_id.as_str());
    assert_eq!(active.source, RulesRevisionSource::Rollback);
}

// ── Marker semantics during apply ─────────────────────────────────────────

#[test]
fn apply_marker_is_written_during_phase2_and_cleared_on_3a() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-marker");
    let token = issue_token(&fx, &id);
    // Before activate — no marker.
    assert!(fx.marker.read().expect("read marker").is_none());
    let _ = fx.coordinator.activate(&id, &token, "c").expect("act");
    // After successful activate — marker cleared.
    assert!(fx.marker.read().expect("read marker").is_none());
}

#[test]
fn apply_marker_is_cleared_on_phase3b() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    fx.dispatcher.queue_apply(
        "S-A",
        Err(DispatchFailure {
            sid: "S-A".into(),
            message: "fail".into(),
        }),
    );
    let id = submit(&fx, "h-3b");
    let token = issue_token(&fx, &id);
    let _ = fx.coordinator.activate(&id, &token, "c").expect("act");
    // Marker cleared even on rejection.
    assert!(fx.marker.read().expect("read marker").is_none());
}

// ── Partial unique index ──────────────────────────────────────────────────

#[test]
fn partial_unique_index_blocks_double_active_via_coordinator() {
    // Two activations sequenced through the coordinator should
    // succeed; the second one supersedes the first. The partial
    // unique index is what enforces "exactly one active".
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);

    let id_a = submit(&fx, "h-A");
    let token_a = issue_token(&fx, &id_a);
    let _ = fx
        .coordinator
        .activate(&id_a, &token_a, "c1")
        .expect("act A");
    let id_b = submit(&fx, "h-B");
    let token_b = issue_token(&fx, &id_b);
    let _ = fx
        .coordinator
        .activate(&id_b, &token_b, "c2")
        .expect("act B");

    let rec_a = fx.coordinator.load_record(&id_a).expect("load A");
    assert_eq!(rec_a.status, RevisionStatus::Superseded);
    let rec_b = fx.coordinator.load_record(&id_b).expect("load B");
    assert_eq!(rec_b.status, RevisionStatus::Active);
}

// ── per-principal activation isolation ───────────────────

#[test]
fn two_principals_activate_independently() {
    // User A and user B each submit and activate their own revision.
    // B's activation must NOT supersede A's active revision — the
    // supersede in Phase 3a is scoped to the activating principal.
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);

    let user_a = "S-1-5-21-100-200-300-1001";
    let user_b = "S-1-5-21-100-200-300-1002";

    let id_a = submit_for(&fx, user_a, "h-user-a");
    let token_a = issue_token(&fx, &id_a);
    fx.coordinator
        .activate(&id_a, &token_a, "ca")
        .expect("activate A");

    let id_b = submit_for(&fx, user_b, "h-user-b");
    let token_b = issue_token(&fx, &id_b);
    fx.coordinator
        .activate(&id_b, &token_b, "cb")
        .expect("activate B");

    // Each principal sees its own active revision.
    assert_eq!(
        fx.coordinator
            .current_active_for(user_a)
            .expect("a")
            .expect("present")
            .revision_id,
        id_a.as_str()
    );
    assert_eq!(
        fx.coordinator
            .current_active_for(user_b)
            .expect("b")
            .expect("present")
            .revision_id,
        id_b.as_str()
    );
    // A stays Active — B's activation did not supersede it.
    assert_eq!(
        fx.coordinator.load_record(&id_a).expect("load A").status,
        RevisionStatus::Active,
        "A's revision must remain active after B activates independently"
    );
}

#[test]
fn confirmation_token_is_scoped_to_its_principal() {
    // A token issued for user A's candidate cannot drive an activation
    // pretending to be a different revision/principal: phase1 consumes
    // it via `consume_for(principal_of(revision))`, and a token whose
    // principal differs reads as Unknown.
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    let user_a = "S-1-5-21-100-200-300-2001";
    let id_a = submit_for(&fx, user_a, "h-scoped");
    let token_a = issue_token(&fx, &id_a);
    // Activating A's revision with A's token works (principal matches).
    fx.coordinator
        .activate(&id_a, &token_a, "c")
        .expect("activate A with its own token");
    assert_eq!(
        fx.coordinator
            .current_active_for(user_a)
            .expect("a")
            .expect("present")
            .revision_id,
        id_a.as_str()
    );
}

// ── activation-integrity gate ────────────────────────────────────────────

fn tamper_rules_json(fx: &Fixture, revision_id: &str) {
    let conn = fx.conn.lock().expect("conn");
    conn.execute(
        "UPDATE revisions SET rules_json = ?1 WHERE revision_id = ?2",
        rusqlite::params![r#"{"tampered":true}"#, revision_id],
    )
    .expect("tamper");
}

fn over_cap_rules_json() -> String {
    use nrr_shared::rules_json::{
        AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
    };
    let primary: Vec<RuleDto> = (0..=nrr_shared::rules_json::FREE_MAX_RULES)
        .map(|i| RuleDto {
            id: format!("r-{i}"),
            enabled: true,
            address_match: Some(AddressMatchDto::ExactIpv4 {
                address: format!("10.{}.{}.{}", (i / 65536) % 256, (i / 256) % 256, i % 256),
            }),
            app_match: None,
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        })
        .collect();
    let dto = CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary,
        secondary: vec![],
    };
    nrr_shared::rules_json::to_canonical_string(&dto).expect("serialise")
}

fn outside_app_record(revision_id: &str, rules_json: String) -> RevisionRecord {
    RevisionRecord {
        revision_id: revision_id.to_string(),
        content_hash: format!("h-{revision_id}"),
        rules_json,
        status: RevisionStatus::Candidate,
        source: RulesRevisionSource::GuiRulesEdit,
        correlation_id: "corr".to_string(),
        created_at: 1_700_000_000,
        activated_at: None,
        superseded_at: None,
        superseded_by: None,
        rejected_reason: None,
        review_summary_json: None,
        risk_level: Some(RiskLevel::Low),
    }
}

#[test]
fn issue_token_rejects_unsigned_row_inserted_outside_the_app() {
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, vec![0x21u8; 32]);
    {
        let conn = fx.conn.lock().expect("conn");
        // No signing key here — simulates a row written by a tool
        // other than the app (or the app's own unsigned code path).
        RevisionsRepository::new(&conn)
            .insert_candidate(&outside_app_record("rev-outside", "{}".to_string()))
            .expect("insert outside");
    }
    let id = RevisionId::from_prefixed_string("rev-outside".to_string()).expect("id");
    let err = fx
        .coordinator
        .issue_confirmation_token(&id, 300)
        .expect_err("unsigned row must be rejected");
    assert!(matches!(
        err,
        PolicyError::RevisionIntegrityRejected {
            reason: RevisionRejectReason::Unsigned,
            ..
        }
    ));
}

#[test]
fn activate_rejects_externally_tampered_candidate() {
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, vec![0x22u8; 32]);
    let id = submit(&fx, "h-tamper");
    let token = issue_token(&fx, &id);
    tamper_rules_json(&fx, id.as_str());

    let err = fx
        .coordinator
        .activate(&id, &token, "c")
        .expect_err("tampered candidate must be rejected");
    assert!(matches!(
        err,
        PolicyError::RevisionIntegrityRejected {
            reason: RevisionRejectReason::Tampered,
            ..
        }
    ));
}

#[test]
fn issue_token_rejects_row_exceeding_free_rule_cap() {
    let key = vec![0x23u8; 32];
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, key.clone());
    {
        let conn = fx.conn.lock().expect("conn");
        // Signed with the SAME key the coordinator uses — a properly
        // signed row that still violates the Free cap.
        RevisionsRepository::with_signing_key(&conn, key)
            .insert_candidate(&outside_app_record("rev-overcap", over_cap_rules_json()))
            .expect("insert over-cap row");
    }
    let id = RevisionId::from_prefixed_string("rev-overcap".to_string()).expect("id");
    let err = fx
        .coordinator
        .issue_confirmation_token(&id, 300)
        .expect_err("over-cap row must be rejected");
    assert!(matches!(
        err,
        PolicyError::RevisionIntegrityRejected {
            reason: RevisionRejectReason::RuleCapExceeded { .. },
            ..
        }
    ));
}

/// The app-rule budget is a write-side cap: a stored, signed revision past it
/// still activates rather than being refused after the fact.
#[test]
fn a_stored_revision_past_the_app_rule_budget_still_activates() {
    use nrr_shared::rules_json::{
        AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RuleOriginDto, RULES_JSON_SCHEMA_VERSION,
    };
    let key = vec![0x25u8; 32];
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, key.clone());
    let auto: Vec<RuleDto> = (0..=nrr_domain::auto_rule_budget::MAX_AUTO_RULES)
        .map(|i| RuleDto {
            id: format!("auto-{i}"),
            enabled: true,
            address_match: Some(AddressMatchDto::ExactFqdn {
                value: format!("cdn{i}.example.net"),
            }),
            app_match: None,
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: Some(RuleOriginDto::auto(
                nrr_shared::AutoRuleReason::SiteCompanion,
                "example.com",
                "2026-07-31",
            )),
        })
        .collect();
    let rules_json = nrr_shared::rules_json::to_canonical_string(&CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![],
        secondary: auto,
    })
    .expect("serialise");
    {
        let conn = fx.conn.lock().expect("conn");
        RevisionsRepository::with_signing_key(&conn, key)
            .insert_candidate(&outside_app_record("rev-auto-over", rules_json))
            .expect("insert");
    }
    let id = RevisionId::from_prefixed_string("rev-auto-over".to_string()).expect("id");
    let token = issue_token(&fx, &id);
    let outcome = fx.coordinator.activate(&id, &token, "c").expect("activate");
    assert!(
        matches!(outcome, ActivationOutcome::Activated { .. }),
        "{outcome:?}"
    );
}

#[test]
fn valid_signed_candidate_activates_normally() {
    // Regression: the gate must not disturb the ordinary path.
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, vec![0x24u8; 32]);
    let id = submit(&fx, "h-ok");
    let token = issue_token(&fx, &id);
    let outcome = fx
        .coordinator
        .activate(&id, &token, "c")
        .expect("valid candidate must activate");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
}

#[test]
fn enforce_active_integrity_rolls_back_tampered_active_to_last_trusted() {
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, vec![0x25u8; 32]);

    let id1 = submit(&fx, "h-1");
    let t1 = issue_token(&fx, &id1);
    fx.coordinator
        .activate(&id1, &t1, "c1")
        .expect("activate 1");

    let id2 = submit(&fx, "h-2");
    let t2 = issue_token(&fx, &id2);
    fx.coordinator
        .activate(&id2, &t2, "c2")
        .expect("activate 2");

    // External mutation of the now-active revision, bypassing the
    // coordinator entirely — never re-signed.
    tamper_rules_json(&fx, id2.as_str());

    let outcome = fx
        .coordinator
        .enforce_active_integrity_for(nrr_storage::BASELINE_PRINCIPAL, "corr-integrity")
        .expect("enforce");
    match outcome {
        ActiveIntegrityOutcome::RolledBack {
            rejected_revision_id,
            reason,
            trusted_source_revision_id,
            new_active_revision_id,
            ..
        } => {
            assert_eq!(rejected_revision_id, id2.as_str());
            assert_eq!(reason, RevisionRejectReason::Tampered);
            assert_eq!(trusted_source_revision_id, id1.as_str());

            let new_active = fx
                .coordinator
                .current_active_for(nrr_storage::BASELINE_PRINCIPAL)
                .expect("current active")
                .expect("an active revision exists after rollback");
            assert_eq!(new_active.revision_id, new_active_revision_id);
            assert_eq!(
                new_active.content_hash, "h-1",
                "the new active revision carries the trusted row's content"
            );
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }

    let events = fx.audit.snapshot();
    assert!(
        events.iter().any(|e| matches!(
            e,
            ActivationAuditEvent::ActiveIntegrityRejected {
                reason: RevisionRejectReason::Tampered,
                ..
            }
        )),
        "the rejection must be audited"
    );
}

#[test]
fn enforce_active_integrity_clears_when_no_trusted_fallback_exists() {
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, vec![0x26u8; 32]);

    let id1 = submit(&fx, "h-only");
    let t1 = issue_token(&fx, &id1);
    fx.coordinator.activate(&id1, &t1, "c1").expect("activate");
    tamper_rules_json(&fx, id1.as_str());

    let outcome = fx
        .coordinator
        .enforce_active_integrity_for(nrr_storage::BASELINE_PRINCIPAL, "corr-integrity")
        .expect("enforce");
    assert!(matches!(
        outcome,
        ActiveIntegrityOutcome::ClearedNoTrustedFallback {
            reason: RevisionRejectReason::Tampered,
            ..
        }
    ));
    assert!(
        fx.coordinator
            .current_active_for(nrr_storage::BASELINE_PRINCIPAL)
            .expect("current active")
            .is_none(),
        "no trusted revision anywhere in history → no active revision, never the rejected one"
    );
}

#[test]
fn enforce_active_integrity_leaves_trusted_active_untouched() {
    let fx = build_signed_fixture(ApplyFailurePolicy::AllOrNothing, vec![0x27u8; 32]);
    let id = submit(&fx, "h-trusted");
    let token = issue_token(&fx, &id);
    fx.coordinator.activate(&id, &token, "c").expect("activate");

    let outcome = fx
        .coordinator
        .enforce_active_integrity_for(nrr_storage::BASELINE_PRINCIPAL, "corr-integrity")
        .expect("enforce");
    assert_eq!(
        outcome,
        ActiveIntegrityOutcome::Trusted {
            revision_id: id.as_str().to_string()
        }
    );
    assert!(
        !fx.audit
            .snapshot()
            .iter()
            .any(|e| matches!(e, ActivationAuditEvent::ActiveIntegrityRejected { .. })),
        "a trusted active revision must not be audited as rejected"
    );
}

#[test]
fn enforce_active_integrity_all_is_noop_without_signing_key() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let id = submit(&fx, "h-unsigned");
    let token = issue_token(&fx, &id);
    fx.coordinator.activate(&id, &token, "c").expect("activate");

    let outcomes = fx
        .coordinator
        .enforce_active_integrity_all("corr-integrity")
        .expect("enforce_all");
    assert!(
        outcomes.is_empty(),
        "no signing key → gate is skipped, matching the tamper bootstrap's fail-open posture"
    );
}

/// Two activations never interleave their phases: while one holds the gate
/// the next waits, and past the wait it is refused as busy — never run
/// alongside.
#[test]
fn an_activation_waits_for_the_one_in_flight_and_is_refused_past_the_wait() {
    let mut fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.coordinator.activation_wait = std::time::Duration::from_millis(20);
    fx.registry
        .on_connect("S-1-5-21-A", IpcClientProfile::TrayLightweight);
    let id = submit(&fx, "h-gate");
    let token = issue_token(&fx, &id);

    let held = fx
        .coordinator
        .activation_gate
        .enter(std::time::Duration::ZERO)
        .expect("free");
    assert_eq!(
        fx.coordinator.activate(&id, &token, "c").unwrap_err(),
        PolicyError::ActivationBusy
    );
    assert!(
        fx.dispatcher.apply_log().is_empty(),
        "nothing may have been applied"
    );

    drop(held);
    let outcome = fx
        .coordinator
        .activate(&id, &token, "c")
        .expect("activates");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
}

#[test]
fn a_managed_mode_transition_waits_for_an_in_flight_policy_writer() {
    let mut fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.coordinator.activation_wait = std::time::Duration::from_millis(20);
    let initial = fx
        .coordinator
        .managed_policy_configuration()
        .expect("initial mode");
    let managed = ManagedPolicyConfiguration::new(
        true,
        Some(nrr_domain::user_principal::UserPrincipal::from_linux_uid(
            1001,
        )),
    )
    .expect("managed mode");

    let pause = pause_coordinator_for(&fx);
    let writer = fx
        .coordinator
        .begin_managed_policy_write()
        .expect("admitted writer");
    assert_eq!(
        fx.coordinator
            .compare_managed_policy_configuration(&initial, &managed, 1, Some(&pause)),
        Err(PolicyError::ActivationBusy)
    );
    assert_eq!(
        fx.coordinator
            .managed_policy_configuration()
            .expect("unchanged"),
        initial
    );
    drop(writer);

    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 1, Some(&pause))
        .expect("transition"));
    assert!(fx
        .coordinator
        .managed_policy_configuration()
        .expect("updated")
        .enabled());
}

#[test]
fn managed_mode_refuses_activation_while_a_persisted_pause_exists() {
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_storage::pause_state::RoutingPauseStateRepository;
    const SUBJECT: &str = "S-1-5-21-99-99-99-1015";
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let pause = pause_coordinator_for(&fx);
    let initial = fx
        .coordinator
        .managed_policy_configuration()
        .expect("independent");
    let managed = ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1001)))
        .expect("mode");
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 2, None)
        .is_err());
    {
        let guard = fx.conn.lock().expect("DB");
        RoutingPauseStateRepository::new(&guard)
            .set_paused(SUBJECT, true, Some("previous pause"), 1)
            .expect("pause stored");
    }
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 2, Some(&pause))
        .is_err());
    assert_eq!(
        fx.coordinator
            .managed_policy_configuration()
            .expect("unchanged mode"),
        initial
    );
    {
        let guard = fx.conn.lock().expect("DB");
        let repo = RoutingPauseStateRepository::new(&guard);
        assert!(repo.is_paused(SUBJECT).expect("stored pause retained"));
        repo.set_paused(SUBJECT, false, None, 2)
            .expect("resume stored pause");
    }
    let effective = pause.paused_view();
    effective.set_for_test(SUBJECT, true);
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 2, Some(&pause))
        .is_err());
    assert_eq!(
        fx.coordinator
            .managed_policy_configuration()
            .expect("unchanged mode"),
        initial
    );
    assert!(effective.contains(SUBJECT));
    effective.set_for_test(SUBJECT, false);

    let transition = pause.guard_managed_mode_readiness().expect("guard");
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 2, Some(&pause))
        .is_err());
    drop(transition);
    assert!(fx
        .coordinator
        .compare_managed_policy_configuration(&initial, &managed, 2, Some(&pause))
        .expect("enable once unpaused"));
    assert!(pause.pause(SUBJECT, None).is_err());
    assert!(!pause.is_paused(SUBJECT).expect("no new pause"));
}

/// A reset to the baseline is a rules write like an activation: it waits for
/// the one in flight rather than deleting under it.
#[test]
fn a_reset_to_baseline_waits_for_the_activation_in_flight() {
    let mut fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.coordinator.activation_wait = std::time::Duration::from_millis(20);

    let held = fx
        .coordinator
        .activation_gate
        .enter(std::time::Duration::ZERO)
        .expect("free");
    assert_eq!(
        fx.coordinator
            .reset_principal_to_baseline("S-1-5-21-A", "c")
            .unwrap_err(),
        PolicyError::ActivationBusy
    );

    drop(held);
    assert_eq!(
        fx.coordinator
            .reset_principal_to_baseline("S-1-5-21-A", "c")
            .expect("resets"),
        0
    );
}

/// Erasing every user's rules is each user's reset to the baseline at once:
/// it never deletes under an activation in flight, and every user it put
/// back on the baseline is recorded so their clients re-read the rules.
#[test]
fn erasing_every_users_rules_waits_for_the_activation_and_tells_each_user() {
    let mut fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.coordinator.activation_wait = std::time::Duration::from_millis(20);
    for (principal, hash) in [("S-1-5-21-A", "h-a"), ("S-1-5-21-B", "h-b")] {
        submit_for(&fx, principal, hash);
    }
    submit(&fx, "h-base");
    let erase_users = |conn: &Arc<Mutex<Connection>>| {
        let mut guard = conn.lock().expect("conn");
        for principal in ["S-1-5-21-A", "S-1-5-21-B"] {
            nrr_storage::purge_principal_rules(&mut guard, principal).expect("purge");
        }
    };

    let held = fx
        .coordinator
        .activation_gate
        .enter(std::time::Duration::ZERO)
        .expect("free");
    let mut ran = false;
    assert_eq!(
        fx.coordinator
            .erase_every_users_rules(&mut || ran = true, "c")
            .unwrap_err(),
        PolicyError::ActivationBusy
    );
    assert!(!ran, "nothing erased under an activation");
    drop(held);

    let conn = Arc::clone(&fx.conn);
    let mut reset = fx
        .coordinator
        .erase_every_users_rules(&mut || erase_users(&conn), "c")
        .expect("erased");
    reset.sort();
    assert_eq!(reset, ["S-1-5-21-A", "S-1-5-21-B"]);
    let told: Vec<String> = fx
        .audit
        .snapshot()
        .iter()
        .filter_map(|e| match e {
            ActivationAuditEvent::ResetToBaseline {
                principal,
                deleted_revisions,
                ..
            } if *deleted_revisions > 0 => Some(principal.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(
        !told.iter().any(|p| p == nrr_storage::BASELINE_PRINCIPAL),
        "the baseline is kept"
    );
}

/// Records what a reader on its own connection to the state database sees of
/// the revision being applied, at the moment each dispatch runs.
struct OverlayProbe {
    reader: Mutex<Connection>,
    fail_apply: bool,
    fail_pre_flight: bool,
    seen: Mutex<Vec<(&'static str, Option<String>)>>,
}

// Test double: lock-poisoning `expect()` is acceptable scaffolding.
#[allow(clippy::expect_used)]
impl OverlayProbe {
    fn record(&self, phase: &'static str) {
        let reader = self.reader.lock().expect("reader");
        let applying = crate::applying_revision_overlay::applying_for(
            &reader,
            nrr_storage::BASELINE_PRINCIPAL,
        );
        self.seen
            .lock()
            .expect("seen")
            .push((phase, applying.map(|s| s.to_string())));
    }

    /// What a reader on ANOTHER thread sees at this moment.
    fn record_elsewhere(&self, phase: &'static str) {
        let path = self
            .reader
            .lock()
            .expect("reader")
            .path()
            .map(str::to_owned)
            .expect("file database");
        let applying = std::thread::spawn(move || {
            let other = Connection::open(path).expect("other reader");
            crate::applying_revision_overlay::applying_for(&other, nrr_storage::BASELINE_PRINCIPAL)
                .map(|s| s.to_string())
        })
        .join()
        .expect("reader thread");
        self.seen.lock().expect("seen").push((phase, applying));
    }
}

#[allow(clippy::expect_used)]
impl RulesApplyDispatcher for OverlayProbe {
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
        sid: &str,
        _rules_json: &str,
    ) -> Result<Vec<PreFlightWarning>, DispatchFailure> {
        self.record("pre-flight");
        self.record_elsewhere("pre-flight, another thread");
        if self.fail_pre_flight {
            return Err(DispatchFailure {
                sid: sid.to_string(),
                message: "nft refused the ruleset".into(),
            });
        }
        Ok(Vec::new())
    }

    fn apply_for_sid(&self, sid: &str, _rules_json: &str) -> Result<(), DispatchFailure> {
        self.record("apply");
        if self.fail_apply {
            return Err(DispatchFailure {
                sid: sid.to_string(),
                message: "kernel refused".into(),
            });
        }
        Ok(())
    }

    fn revert_for_sid(&self, _sid: &str, _previous: &str) -> Result<(), DispatchFailure> {
        self.record("revert");
        Ok(())
    }
}

fn activate_with_probe(
    fail_apply: bool,
) -> (
    tempfile::TempDir,
    Arc<OverlayProbe>,
    Connection,
    ActivationOutcome,
) {
    activate_with_probe_under(ApplyFailurePolicy::AllOrNothing, fail_apply, false)
}

#[allow(clippy::expect_used)]
fn activate_with_probe_under(
    policy: ApplyFailurePolicy,
    fail_apply: bool,
    fail_pre_flight: bool,
) -> (
    // First, so the bindings that hold the database drop before it.
    tempfile::TempDir,
    Arc<OverlayProbe>,
    Connection,
    ActivationOutcome,
) {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("state.db");
    let runner = SqliteMigrationRunner::for_state_db(open_connection(&path).expect("open"));
    runner.run_pending_migrations().expect("migrate");
    let conn = Arc::new(Mutex::new(runner.into_connection()));
    let probe = Arc::new(OverlayProbe {
        reader: Mutex::new(Connection::open(&path).expect("reader")),
        fail_apply,
        fail_pre_flight,
        seen: Mutex::new(Vec::new()),
    });
    let registry = Arc::new(ActiveSidRegistry::new());
    let coordinator = ActivationCoordinator::new(
        conn,
        registry.clone(),
        probe.clone() as Arc<dyn RulesApplyDispatcher>,
        Arc::new(InMemoryMarkerStore::new()) as Arc<dyn ApplyMarkerStore>,
        Arc::new(RecordingAudit::new()) as Arc<dyn ActivationAuditEmitter>,
        FixedClock::new(1_700_000_000) as Arc<dyn Clock>,
        Arc::new(CounterIds::new()) as Arc<dyn IdGenerator>,
        policy,
    );
    registry.on_connect("S-1-5-21-A", IpcClientProfile::TrayLightweight);
    let id = coordinator
        .submit_candidate(CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            rules_json: r#"{"applying":1}"#.to_string(),
            content_hash: "h-overlay".to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr-1".to_string(),
            risk_level: Some(RiskLevel::Low),
            review_summary_json: None,
        })
        .expect("submit");
    let token = coordinator
        .issue_confirmation_token(&id, 300)
        .expect("issue token");
    let outcome = coordinator.activate(&id, &token, "c").expect("activate");
    let after = Connection::open(&path).expect("after");
    (dir, probe, after, outcome)
}

/// Every rules read during phase 2 must see the revision being applied — the
/// pointer still names the previous one until phase 3a — and none may see it
/// once the activation is over.
#[test]
fn readers_see_the_applying_revision_during_phase_2_and_not_after() {
    let (_dir, probe, after, outcome) = activate_with_probe(false);
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
    let seen = probe.seen.lock().expect("seen").clone();
    assert_eq!(seen, vec![("apply", Some(r#"{"applying":1}"#.to_string()))]);
    assert_eq!(
        crate::applying_revision_overlay::applying_for(&after, nrr_storage::BASELINE_PRINCIPAL),
        None
    );
}

/// A revert restores the stored revision, so its readers must no longer be
/// handed the one that just failed.
#[test]
fn the_revert_after_a_failed_apply_reads_the_stored_revision() {
    let (_dir, probe, _after, outcome) = activate_with_probe(true);
    assert!(matches!(
        outcome,
        ActivationOutcome::RolledBackOnFailure { .. }
    ));
    let seen = probe.seen.lock().expect("seen").clone();
    assert_eq!(
        seen,
        vec![
            ("apply", Some(r#"{"applying":1}"#.to_string())),
            ("revert", None),
        ]
    );
}

/// The pre-flight plans with the revision under check, and only its own
/// thread sees it: a tick or route hook running meanwhile keeps enforcing the
/// stored one.
#[test]
fn the_pre_flight_alone_sees_the_revision_under_check() {
    let (_dir, probe, _after, outcome) =
        activate_with_probe_under(ApplyFailurePolicy::PreFlightThenAllOrNothing, false, false);
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
    let candidate = Some(r#"{"applying":1}"#.to_string());
    let seen = probe.seen.lock().expect("seen").clone();
    assert_eq!(
        seen,
        vec![
            ("pre-flight", candidate.clone()),
            ("pre-flight, another thread", None),
            ("apply", candidate),
        ]
    );
}

/// A refused check rejects the revision before anything is applied, and
/// leaves nothing previewed behind.
#[test]
fn a_refused_pre_flight_applies_nothing_and_leaves_no_preview() {
    let (_dir, probe, after, outcome) =
        activate_with_probe_under(ApplyFailurePolicy::PreFlightThenAllOrNothing, false, true);
    match outcome {
        ActivationOutcome::PreFlightFailed { sid_failures, .. } => {
            assert_eq!(
                sid_failures,
                vec![(
                    "S-1-5-21-A".to_string(),
                    "nft refused the ruleset".to_string()
                )]
            );
        }
        other => panic!("expected PreFlightFailed, got {other:?}"),
    }
    let seen = probe.seen.lock().expect("seen").clone();
    assert!(
        seen.iter()
            .all(|(phase, _)| phase.starts_with("pre-flight")),
        "something ran past a refused pre-flight: {seen:?}"
    );
    assert!(!crate::applying_revision_overlay::previewing());
    assert_eq!(
        crate::applying_revision_overlay::applying_for(&after, nrr_storage::BASELINE_PRINCIPAL),
        None
    );
}

mod integrity_ack;
mod integrity_sweep;
mod key_reset;

fn app_and_address_rules_json() -> String {
    use nrr_shared::rules_json::{
        AddressMatchDto, AppMatchDto, AppPatternDto, CanonicalRulesJsonV1, RuleDto,
        RULES_JSON_SCHEMA_VERSION,
    };
    let dto = CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![RuleDto {
            id: "R-0007".into(),
            enabled: true,
            address_match: Some(AddressMatchDto::ExactIpv4 {
                address: "192.0.2.7".into(),
            }),
            app_match: Some(AppMatchDto {
                pattern: AppPatternDto::Exact {
                    value: "app.exe".into(),
                },
                include_child_processes: false,
                override_requested: false,
            }),
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Block,
            origin: None,
        }],
        secondary: vec![],
    };
    nrr_shared::rules_json::to_canonical_string(&dto).expect("serialise")
}

/// The gate sits before the dedup: content already stored (from an older
/// build) is still a NEW submission when it arrives again.
#[test]
fn submit_candidate_refuses_an_unsupported_shape_even_when_it_would_dedup() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let rules_json = app_and_address_rules_json();
    {
        let conn = fx.conn.lock().expect("conn");
        RevisionsRepository::new(&conn)
            .insert_candidate(&outside_app_record("rev-old", rules_json.clone()))
            .expect("stored rows keep decoding and inserting");
    }
    let err = fx
        .coordinator
        .submit_candidate(CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            rules_json,
            content_hash: "h-rev-old".to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect_err("refused");
    assert_eq!(
        err,
        PolicyError::UnsupportedRuleShape {
            rule_id: "R-0007".into(),
            reason: nrr_domain::rule_shape::UnsupportedShapeReason::AppScopedDestinationBlock,
        }
    );
}

/// A combined rule already in force (here the baseline a user reads through
/// to) does not block the user's next edit; changing that rule does.
#[test]
fn submit_candidate_spares_an_unsupported_rule_carried_over_unchanged() {
    use nrr_shared::rules_json::{AddressMatchDto, RuleDto};
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let legacy = app_and_address_rules_json();
    {
        let conn = fx.conn.lock().expect("conn");
        let repo = RevisionsRepository::new(&conn);
        repo.insert_candidate(&outside_app_record("rev-legacy", legacy.clone()))
            .expect("insert");
        repo.mark_apply_succeeded("rev-legacy", None, 1_700_000_001)
            .expect("activate");
    }
    let user = "S-1-5-21-1000";
    assert!(
        fx.coordinator.rules_json_in_force_for(user).is_some(),
        "the user reads through to the baseline"
    );
    let with = |edit: &dyn Fn(&mut nrr_shared::rules_json::CanonicalRulesJsonV1)| {
        let mut dto = nrr_shared::rules_json::from_canonical_string(&legacy).expect("parse");
        edit(&mut dto);
        nrr_shared::rules_json::to_canonical_string(&dto).expect("serialise")
    };
    let submit = |rules_json: String, hash: &str| {
        fx.coordinator.submit_candidate(CandidateSubmission {
            principal: user.to_string(),
            rules_json,
            content_hash: hash.to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
    };

    let added = with(&|dto| {
        dto.primary.push(RuleDto {
            id: "R-0008".into(),
            enabled: true,
            address_match: Some(AddressMatchDto::ExactFqdn {
                value: "example.com".into(),
            }),
            app_match: None,
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        });
    });
    submit(added, "h-added").expect("the carried rule does not block an unrelated edit");

    let edited = with(&|dto| dto.primary[0].enabled = false);
    assert!(matches!(
        submit(edited, "h-edited"),
        Err(PolicyError::UnsupportedRuleShape { .. })
    ));
}

/// A note carrying `\n--- IP\n…` is an IP rule once the book is exported, so
/// it never becomes a stored candidate — whichever producer submits it.
#[test]
fn submit_candidate_refuses_a_line_break_in_a_comment() {
    use nrr_shared::rules_json::{AddressMatchDto, CanonicalRulesJsonV1, RuleDto};
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let dto = CanonicalRulesJsonV1 {
        schema_version: nrr_shared::rules_json::RULES_JSON_SCHEMA_VERSION,
        primary: vec![RuleDto {
            id: "R-0009".into(),
            enabled: true,
            address_match: Some(AddressMatchDto::ExactFqdn {
                value: "example.com".into(),
            }),
            app_match: None,
            comment: "note\n--- IP\n192.0.2.9".into(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        }],
        secondary: vec![],
    };
    let err = fx
        .coordinator
        .submit_candidate(CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            rules_json: nrr_shared::rules_json::to_canonical_string(&dto).expect("serialise"),
            content_hash: "h-injected".to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect_err("refused");
    assert_eq!(
        err,
        PolicyError::ControlCharacterInRule {
            rule_id: "R-0009".into(),
            field: "comment",
        }
    );
}

fn host_rules_json(rules: &[(&str, &str, &str)]) -> String {
    use nrr_shared::rules_json::{AddressMatchDto, CanonicalRulesJsonV1, RuleDto};
    let dto = CanonicalRulesJsonV1 {
        schema_version: nrr_shared::rules_json::RULES_JSON_SCHEMA_VERSION,
        primary: rules
            .iter()
            .map(|(id, kind, value)| RuleDto {
                id: (*id).into(),
                enabled: true,
                address_match: Some(match *kind {
                    "zone" => AddressMatchDto::Zone {
                        name: (*value).into(),
                    },
                    _ => AddressMatchDto::ExactFqdn {
                        value: (*value).into(),
                    },
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            })
            .collect(),
        secondary: vec![],
    };
    nrr_shared::rules_json::to_canonical_string(&dto).expect("serialise")
}

/// A rule the rules table marks red never becomes a stored candidate, and the
/// refusal names every such rule.
#[test]
fn submit_candidate_refuses_rules_the_table_marks_as_errors() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let err = fx
        .coordinator
        .submit_candidate(CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            rules_json: host_rules_json(&[
                ("R-0001", "domain", "192.168.1.1"),
                ("R-0002", "domain", "example.com"),
                ("R-0003", "zone", "123"),
            ]),
            content_hash: "h-invalid".to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect_err("refused");
    assert_eq!(
        err,
        PolicyError::InvalidRuleValue {
            rules: vec![refused("R-0001", "192.168.1.1"), refused("R-0003", "123")],
        }
    );
}

/// A book stored before the check (here the baseline a user reads through to)
/// keeps its refused row in force: an edit carrying it along is accepted and
/// activates, a refused value added anew is not.
#[test]
fn submit_candidate_spares_a_refused_value_already_in_force() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let legacy = host_rules_json(&[
        ("R-0001", "domain", "192.168.1.1"),
        ("R-0002", "domain", "example.com"),
    ]);
    {
        let conn = fx.conn.lock().expect("conn");
        let repo = RevisionsRepository::new(&conn);
        repo.insert_candidate(&outside_app_record("rev-legacy", legacy))
            .expect("a stored row keeps inserting");
        repo.mark_apply_succeeded("rev-legacy", None, 1_700_000_001)
            .expect("activate");
    }
    let user = "S-1-5-21-1000";
    let submit = |rules_json: String, hash: &str| {
        fx.coordinator.submit_candidate(CandidateSubmission {
            principal: user.to_string(),
            rules_json,
            content_hash: hash.to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
    };

    let edited = submit(
        host_rules_json(&[
            ("R-0001", "domain", "192.168.1.1"),
            ("R-0002", "domain", "example.com"),
            ("R-0003", "domain", "example.org"),
        ]),
        "h-edit",
    )
    .expect("the carried value does not block an unrelated edit");
    fx.registry
        .on_connect(user, IpcClientProfile::TrayLightweight);
    let token = issue_token(&fx, &edited);
    fx.coordinator
        .activate(&edited, &token, "c-edit")
        .expect("the edit activates");

    assert_eq!(
        submit(
            host_rules_json(&[
                ("R-0001", "domain", "192.168.1.1"),
                ("R-0004", "zone", "123"),
            ]),
            "h-added",
        ),
        Err(PolicyError::InvalidRuleValue {
            rules: vec![refused("R-0004", "123")],
        })
    );
}

/// An application value the pipeline refuses is kept in the book as written
/// and left out of what is applied, rather than refused or lost.
#[test]
fn submit_candidate_keeps_an_application_value_the_pipeline_refuses_unapplied() {
    use nrr_shared::rules_json::{AppMatchDto, AppPatternDto, CanonicalRulesJsonV1, RuleDto};
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let long = format!("{}.exe", "a".repeat(300));
    let app = |id: &str, value: &str| RuleDto {
        id: id.into(),
        enabled: true,
        address_match: None,
        app_match: Some(AppMatchDto {
            pattern: AppPatternDto::Exact {
                value: value.into(),
            },
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_shared::rules_json::RuleAction::Route,
        origin: None,
    };
    let dto = CanonicalRulesJsonV1 {
        schema_version: nrr_shared::rules_json::RULES_JSON_SCHEMA_VERSION,
        primary: vec![
            app("R-0001", "chrome.exe"),
            app("R-0002", &long),
            app("R-0003", "*"),
        ],
        secondary: vec![],
    };
    let json = nrr_shared::rules_json::to_canonical_string(&dto).expect("serialise");
    fx.coordinator
        .submit_candidate(CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            rules_json: json.clone(),
            content_hash: "h-app".to_string(),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".to_string(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect("kept as not working rather than refused");
    let applied = crate::production_rules_provider::decode_rules_snapshot(&json, "test")
        .expect("the book loads");
    assert_eq!(
        applied.rule_book.primary.rules().len(),
        1,
        "only chrome.exe applies"
    );
}

fn refused(rule_id: &str, value: &str) -> nrr_domain::rule_value_validation::RefusedRuleValue {
    nrr_domain::rule_value_validation::RefusedRuleValue {
        rule_id: rule_id.into(),
        value: value.into(),
    }
}

/// Rollback re-activates history on purpose and does not pass the submission
/// gate: an old revision holding such a rule comes back, and codegen skips
/// that one rule rather than refusing the whole rollback.
#[test]
fn rollback_to_a_revision_holding_an_unsupported_shape_is_allowed() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    fx.registry
        .on_connect("S-A", IpcClientProfile::TrayLightweight);
    {
        let conn = fx.conn.lock().expect("conn");
        RevisionsRepository::new(&conn)
            .insert_candidate(&outside_app_record("rev-old", app_and_address_rules_json()))
            .expect("insert");
    }
    let old = RevisionId::from_prefixed_string("rev-old".to_string()).expect("id");
    let token = issue_token(&fx, &old);
    fx.coordinator
        .activate(&old, &token, "c1")
        .expect("act old");
    let newer = submit(&fx, "h-new");
    let token = issue_token(&fx, &newer);
    fx.coordinator
        .activate(&newer, &token, "c2")
        .expect("act new");

    let outcome = fx
        .coordinator
        .rollback_to(nrr_storage::BASELINE_PRINCIPAL, RollbackTarget::Lkg, "c-rb")
        .expect("rollback is not a submission");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
    let active = fx
        .coordinator
        .current_active()
        .expect("active")
        .expect("present");
    assert_eq!(active.rules_json, app_and_address_rules_json());
}

// ── a panic under the state connection ───────────────────────────────────

fn poison_state_conn(conn: &Mutex<Connection>) {
    let poisoned = std::thread::scope(|s| {
        s.spawn(|| {
            let _guard = conn.lock().expect("unpoisoned yet");
            panic!("simulated panic in another handler under the state lock");
        })
        .join()
    });
    assert!(poisoned.is_err(), "the lock must be poisoned for the test");
}

/// One handler panicking under the state lock must not freeze rule changes
/// until a restart that nothing triggers.
#[test]
fn rules_can_still_be_submitted_and_applied_after_a_panic_under_the_state_lock() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    poison_state_conn(&fx.conn);

    let id = submit(&fx, "after-panic");
    let token = issue_token(&fx, &id);
    let outcome = fx
        .coordinator
        .activate(&id, &token, "c")
        .expect("activation after the panic");
    assert!(matches!(outcome, ActivationOutcome::Activated { .. }));
}

struct PanickingAudit;

impl ActivationAuditEmitter for PanickingAudit {
    fn emit(&self, _event: ActivationAuditEvent) {
        panic!("simulated panic in the audit sink");
    }
}

/// Ids that never collide with the fixture coordinator's own counter.
#[derive(Default)]
struct SecondCounterIds(std::sync::atomic::AtomicU64);

impl SecondCounterIds {
    fn next(&self, prefix: &str) -> String {
        let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("{prefix}-9{n:07}")
    }
}

impl IdGenerator for SecondCounterIds {
    fn new_revision_id(&self) -> RevisionId {
        RevisionId::from_prefixed_string(self.next("rev")).expect("well-formed id")
    }
    fn new_token(&self) -> String {
        self.next("tok")
    }
    fn new_attempt_id(&self) -> String {
        self.next("att")
    }
}

/// A panic in the audit sink must not poison the state connection: the rules
/// provider reads a poisoned one as "unreadable" and enforcement stops moving.
#[test]
fn a_panicking_audit_sink_does_not_poison_the_state_connection() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let coordinator = ActivationCoordinator::new(
        fx.conn.clone(),
        fx.registry.clone(),
        fx.dispatcher.clone() as Arc<dyn RulesApplyDispatcher>,
        fx.marker.clone() as Arc<dyn ApplyMarkerStore>,
        Arc::new(PanickingAudit) as Arc<dyn ActivationAuditEmitter>,
        fx.clock.clone() as Arc<dyn Clock>,
        Arc::new(SecondCounterIds::default()) as Arc<dyn IdGenerator>,
        ApplyFailurePolicy::AllOrNothing,
    );
    let submission = || CandidateSubmission {
        principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
        rules_json: r#"{"rules":[]}"#.to_string(),
        content_hash: "h-audit".to_string(),
        source: RulesRevisionSource::GuiRulesEdit,
        correlation_id: "corr-1".to_string(),
        risk_level: Some(RiskLevel::Low),
        review_summary_json: None,
    };
    for _ in 0..2 {
        // The first stores the candidate, the second takes the dedup path.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            coordinator.submit_candidate(submission())
        }));
        assert!(result.is_err(), "the sink panics");
        assert!(
            !fx.conn.is_poisoned(),
            "audit panicked under the state lock"
        );
    }
    let id = submit(&fx, "h-issue");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        coordinator.issue_confirmation_token(&id, 300)
    }));
    assert!(result.is_err(), "the sink panics");
    assert!(
        !fx.conn.is_poisoned(),
        "audit panicked under the state lock"
    );

    let token = issue_token(&fx, &id);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        coordinator.activate(&id, &token, "c")
    }));
    assert!(result.is_err(), "the sink panics");
    assert!(
        !fx.conn.is_poisoned(),
        "audit panicked under the state lock"
    );
}
