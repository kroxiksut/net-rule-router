//! Unit tests for [`super`] — ProductionMutationExecutor.
//!
//! 1049 of the module's lines were this block. Moved out verbatim (one
//! level of indentation removed and nothing else) so the file one reads to
//! understand the code is the code.

use super::*;

#[test]
fn parse_rules_payload_round_trip() {
    let raw = serde_json::json!({
        "rules-json": "{\"rules\":[]}",
        "content-hash": "abc",
        "correlation-id": "corr-1",
    });
    let parsed = ProductionMutationExecutor::parse_rules_payload(&raw).unwrap();
    assert_eq!(parsed.rules_json, "{\"rules\":[]}");
    assert_eq!(parsed.content_hash, "abc");
    assert_eq!(parsed.correlation_id.as_deref(), Some("corr-1"));
}

#[test]
fn parse_rules_payload_rejects_missing_fields() {
    let raw = serde_json::json!({"rules-json": "{}"});
    let err = ProductionMutationExecutor::parse_rules_payload(&raw).unwrap_err();
    assert_eq!(err.code, "malformed-payload");
}

#[test]
fn a_submitted_rule_this_build_cannot_read_is_refused() {
    let submit = |rule: &str| {
        let rules_json = format!(r#"{{"schema-version":3,"primary":[{rule}],"secondary":[]}}"#);
        ProductionMutationExecutor::parse_rules_payload(&serde_json::json!({
            "rules-json": rules_json,
            "content-hash": "abc",
        }))
    };
    for rule in [
        r#"{"id":"r-1","enabled":true,"address-match":{"kind":"port-range","from":1}}"#,
        r#"{"id":"r-1","enabled":true,"action":"throttle","address-match":{"kind":"zone","name":"test"}}"#,
    ] {
        let err = submit(rule).unwrap_err();
        assert_eq!(err.code, unrecognized::RULE_KIND_UNKNOWN_CODE, "{rule}");
    }
    // A known kind with wrong fields keeps its own refusal further on.
    assert!(
        submit(r#"{"id":"r-1","enabled":true,"address-match":{"kind":"subnet","net":"x"}}"#)
            .is_ok()
    );
    assert!(
        submit(r#"{"id":"r-1","enabled":true,"address-match":{"kind":"zone","name":"test"}}"#)
            .is_ok()
    );
}

#[test]
fn a_rule_written_into_both_route_sets_is_reported_with_the_preview() {
    // Neither copy is wrong on its own; together they claim the same
    // traffic for two different routes, and the service cannot pick.
    let both = serde_json::json!({
        "schema-version": 1,
        "primary": [{
            "id": "r-1",
            "enabled": true,
            "address-match": { "kind": "exact-fqdn", "value": "example.com" },
            "comment": "",
            "action": "route",
        }],
        "secondary": [{
            "id": "r-2",
            "enabled": true,
            "address-match": { "kind": "exact-fqdn", "value": "example.com" },
            "comment": "",
            "action": "route",
        }],
    })
    .to_string();
    let found = cross_set_duplicates_of(&both, HostPlatform::Windows);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].primary_rule_id, "r-1");
    assert_eq!(found[0].secondary_rule_id, "r-2");
    assert_eq!(found[0].match_summary, "example.com");

    // Undecodable input says nothing here — the malformed path speaks for
    // it, and inventing a duplicate report would be worse than silence.
    assert!(cross_set_duplicates_of("{", HostPlatform::Windows).is_empty());
}

/// One rule book, two spellings of the same application name: after
/// canonicalization both payloads are byte-identical and carry the same
/// content hash, which is what stops the revision churn that made the same
/// rule look added and removed on every pass.
#[test]
fn two_spellings_of_one_app_rule_become_one_payload() {
    fn payload(app: &str) -> RulesUpdatePayload {
        let rules_json = serde_json::json!({
            "schema-version": 1,
            "primary": [{
                "id": "r-1",
                "enabled": true,
                "app-match": { "pattern": { "kind": "exact", "value": app },
                               "include-child-processes": false },
                "comment": "",
                "action": "route",
            }],
            "secondary": [],
        })
        .to_string();
        let mut p = RulesUpdatePayload {
            rules_json,
            content_hash: "client-supplied".into(),
            correlation_id: None,
        };
        ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Windows);
        p
    }

    let typed = payload("ExampleVPN 3.0.exe");
    let stored = payload("examplevpn 3.0.exe");
    assert_eq!(typed.rules_json, stored.rules_json);
    assert_eq!(typed.content_hash, stored.content_hash);
    assert_ne!(
        typed.content_hash, "client-supplied",
        "the hash must be recomputed from the canonical form, not trusted"
    );
    assert!(typed.rules_json.contains("examplevpn 3.0.exe"));
}

/// The GUI table re-sorted is the same rule book: rules sharing one address
/// must not keep their arrival order, or the dedup that says "no change"
/// never fires. What does distinguish them still moves the hash.
#[test]
fn one_rule_book_in_two_orders_hashes_once() {
    fn rule(id: &str, app: Option<&str>, enabled: bool, action: &str) -> serde_json::Value {
        let mut r = serde_json::json!({
            "id": id,
            "enabled": enabled,
            "address-match": { "kind": "exact-fqdn", "value": "example.com" },
            "action": action,
        });
        if let Some(app) = app {
            r["app-match"] = serde_json::json!({
                "pattern": { "kind": "exact", "value": app },
                "include-child-processes": false,
            });
        }
        r
    }
    fn hash(primary: Vec<serde_json::Value>) -> String {
        let mut p = RulesUpdatePayload {
            rules_json: serde_json::json!({
                "schema-version": 1, "primary": primary, "secondary": [],
            })
            .to_string(),
            content_hash: "client-supplied".into(),
            correlation_id: None,
        };
        ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Windows);
        p.content_hash
    }
    let book = vec![
        rule("r-1", None, true, "route"),
        rule("r-2", Some("chrome.exe"), true, "route"),
        rule("r-3", None, true, "block"),
        rule("r-4", None, false, "route"),
    ];
    let mut reversed = book.clone();
    reversed.reverse();
    assert_eq!(hash(book.clone()), hash(reversed));

    let mut other_action = book.clone();
    other_action[0]["action"] = "block".into();
    let mut other_enabled = book.clone();
    other_enabled[0]["enabled"] = false.into();
    let mut other_app = book.clone();
    other_app[1]["app-match"]["pattern"]["value"] = "firefox.exe".into();
    for changed in [other_action, other_enabled, other_app] {
        assert_ne!(hash(book.clone()), hash(changed));
    }
}

/// A Linux service stores the name the process has; appending the Windows
/// suffix there wrote a spelling no file on the machine carries.
#[test]
fn a_linux_service_re_spells_an_app_rule_without_the_windows_suffix() {
    let mut p = RulesUpdatePayload {
        rules_json: serde_json::json!({
            "schema-version": 1,
            "primary": [{
                "id": "r-1",
                "enabled": true,
                "app-match": { "pattern": { "kind": "exact", "value": "Messenger-Desktop" },
                               "include-child-processes": false },
                "comment": "",
                "action": "route",
            }],
            "secondary": [],
        })
        .to_string(),
        content_hash: "client-supplied".into(),
        correlation_id: None,
    };
    ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Linux);
    assert!(
        p.rules_json.contains("\"messenger-desktop\""),
        "{}",
        p.rules_json
    );
    assert!(!p.rules_json.contains(".exe"), "{}", p.rules_json);
}

#[test]
fn an_undecodable_payload_is_left_alone_for_the_validator_to_reject() {
    let mut p = RulesUpdatePayload {
        rules_json: "not json at all".into(),
        content_hash: "h".into(),
        correlation_id: None,
    };
    ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Windows);
    assert_eq!(p.rules_json, "not json at all");
    assert_eq!(
        p.content_hash,
        format!("{:x}", Sha256::digest(b"not json at all"))
    );
}

/// Stored revisions dedupe on this hash and clients send it in the same
/// spelling, so its format must not move with the crypto crate.
#[test]
fn the_content_hash_is_pinned() {
    let mut p = RulesUpdatePayload {
        rules_json: "not json at all".into(),
        content_hash: String::new(),
        correlation_id: None,
    };
    ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Windows);
    assert_eq!(
        p.content_hash,
        "92628a747890d02d1459c6eb45fd13cfa63bbb6d346412cff190297cf9c33d39"
    );
    // A leading zero nibble stays: the hex is fixed-width.
    p.rules_json = "not json 19".into();
    ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Windows);
    assert_eq!(
        p.content_hash,
        "0b4447295187b5a8357ab3aa6cb10dd0911a9bc45a613f7e40411b7626a3e0a4"
    );
}

/// A canonical book under a wrong hash must not dedupe to the active revision
/// and pass for "already active".
#[test]
fn a_wrong_hash_on_canonical_bytes_is_replaced() {
    let (exec, conn) = build_test_executor();
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    assert!(matches!(
        exec.execute(rules_update_of(&gui_book("a.example")), baseline),
        MutationOutcome::Completed(_)
    ));
    let active = active_rules_json(&conn);
    let active_hash = {
        let g = conn.lock().unwrap();
        nrr_storage::revisions::RevisionsRepository::new(&g)
            .get_active()
            .unwrap()
            .expect("active")
            .content_hash
    };
    let mut p = RulesUpdatePayload {
        rules_json: active.replace("a.example", "b.example"),
        content_hash: active_hash.clone(),
        correlation_id: None,
    };
    ProductionMutationExecutor::canonicalize_rules_payload(&mut p, HostPlatform::Windows);
    assert_ne!(p.content_hash, active_hash);
    assert_eq!(
        p.content_hash,
        format!("{:x}", Sha256::digest(p.rules_json.as_bytes()))
    );

    let outcome = exec.execute(
        StoredMutation {
            kind: MutationKind::RulesUpdate,
            payload: serde_json::json!({
                "rules-json": active.replace("a.example", "b.example"),
                "content-hash": active_hash,
            }),
            correlation_id: None,
            issuer_sid: String::new(),
            caller_is_elevated: false,
        },
        baseline,
    );
    assert!(
        matches!(&outcome, MutationOutcome::Completed(v) if v["outcome"] != "already-active"),
        "{outcome:?}"
    );
    assert!(active_rules_json(&conn).contains("b.example"));
}

#[test]
fn classify_risk_low_for_few_changes() {
    assert!(matches!(
        classify_risk_heuristic(2, 1, &[]),
        ReviewRiskLevel::Low
    ));
}

#[test]
fn classify_risk_medium_for_dozen_changes() {
    assert!(matches!(
        classify_risk_heuristic(15, 0, &[]),
        ReviewRiskLevel::Medium
    ));
}

#[test]
fn classify_risk_high_when_warnings_present() {
    let warnings = vec![PreFlightWarning {
        sid: "S".into(),
        category: crate::activation_coordinator::PreFlightCategory::FilterIdCollision,
        subjects: Vec::new(),
        message: "test".into(),
    }];
    assert!(matches!(
        classify_risk_heuristic(0, 0, &warnings),
        ReviewRiskLevel::High
    ));
}

#[test]
fn pre_flight_findings_reach_the_review_as_one_signal_per_kind() {
    let warning = |category, subjects: &[&str]| PreFlightWarning {
        sid: "S".into(),
        category,
        subjects: subjects.iter().map(|s| s.to_string()).collect(),
        message: String::new(),
    };
    let signals = pre_flight_signals(
        &[
            warning(PreFlightCategory::AppRuleUnenforceable, &["b.exe", "a.exe"]),
            warning(PreFlightCategory::AppRuleUnenforceable, &["a.exe"]),
            warning(PreFlightCategory::BindingUnresolved, &[]),
            warning(PreFlightCategory::BatchOverflow, &[]),
            warning(PreFlightCategory::FilterIdCollision, &[]),
        ],
        ApplyFailurePolicy::PreFlightThenAllOrNothing,
    );
    assert_eq!(
        signals,
        vec![
            RiskSignalDto::ApplyWillBeRefused,
            RiskSignalDto::AdditionalAdapterUnresolved,
            RiskSignalDto::AppRuleUnenforceable {
                executables: vec!["a.exe".into(), "b.exe".into()],
            },
        ]
    );
    assert!(pre_flight_signals(&[], ApplyFailurePolicy::AllOrNothing).is_empty());
}

const POLICIES: [ApplyFailurePolicy; 3] = [
    ApplyFailurePolicy::AllOrNothing,
    ApplyFailurePolicy::BestEffort,
    ApplyFailurePolicy::PreFlightThenAllOrNothing,
];

/// The review promises a refusal for exactly the findings the coordinator
/// refuses on under the policy in force.
#[test]
fn the_review_says_refused_for_exactly_what_the_policy_refuses() {
    for policy in POLICIES {
        for category in [
            PreFlightCategory::FilterIdCollision,
            PreFlightCategory::BatchOverflow,
            PreFlightCategory::InvalidRulesContent,
            PreFlightCategory::AppRuleUnenforceable,
            PreFlightCategory::BindingUnresolved,
        ] {
            let signals = pre_flight_signals(
                &[PreFlightWarning {
                    sid: "S".into(),
                    category,
                    subjects: Vec::new(),
                    message: String::new(),
                }],
                policy,
            );
            assert_eq!(
                signals.contains(&RiskSignalDto::ApplyWillBeRefused),
                category.refuses_activation(policy),
                "{category:?} under {policy:?}"
            );
        }
    }
}

/// A rule pack past one transaction is refused only by the strict policy;
/// under the others it applies, in several steps.
#[test]
fn a_batch_overflow_is_a_refusal_only_under_the_strict_policy() {
    for policy in POLICIES {
        let signals = pre_flight_signals(
            &[PreFlightWarning {
                sid: "S".into(),
                category: PreFlightCategory::BatchOverflow,
                subjects: Vec::new(),
                message: String::new(),
            }],
            policy,
        );
        let expected = if policy == ApplyFailurePolicy::PreFlightThenAllOrNothing {
            RiskSignalDto::ApplyWillBeRefused
        } else {
            RiskSignalDto::ApplyInSeveralBatches
        };
        assert_eq!(signals, vec![expected], "{policy:?}");
    }
}

// ── Real risk-scoring path ────────────────────────────────────────────

/// `score_candidate_for_payload` returns `None` when no state DB
/// connection is wired (older test fixtures). The dry-run falls
/// back to the count-based heuristic via `classify_risk_heuristic`.
#[test]
fn score_candidate_returns_none_without_state_conn() {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use std::sync::Arc;

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator(Arc::clone(&state_conn));

    // No `with_state_conn` — score_candidate_for_payload short-circuits
    // to None.
    let executor = ProductionMutationExecutor::new(Arc::clone(&coord));
    let scored = executor
        .score_candidate_for_payload(&minimal_rules_json(), nrr_storage::BASELINE_PRINCIPAL);
    assert!(scored.is_none(), "no state_conn → None");
}

/// With `with_state_conn` and a candidate that adds a high-risk
/// SuffixDomain rule (TLD), real scoring should fire
/// `BroadSuffixScope` and return `High`.
#[test]
fn score_candidate_emits_broad_suffix_scope_for_tld_addition() {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use std::sync::Arc;

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator(Arc::clone(&state_conn));
    let executor = ProductionMutationExecutor::new(Arc::clone(&coord))
        .with_state_conn(Arc::clone(&state_conn));

    let rules_json = build_rules_json_with_suffix("com");
    let scored = executor.score_candidate_for_payload(&rules_json, nrr_storage::BASELINE_PRINCIPAL);
    let scored = scored.expect("real scoring must produce Some");
    assert_eq!(scored.level, ReviewRiskLevel::High);
    assert!(scored.signals.iter().any(|s| matches!(
        s,
        RiskSignalDto::BroadSuffixScope { label } if label == "com"
    )));
}

/// `RuleSetEmptied` fires when prev had rules and next has zero.
/// Requires an active revision in storage; we seed one then call
/// `score_candidate_for_payload` with empty rules.
#[test]
fn score_candidate_emits_rule_set_emptied_when_clearing_rules() {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use std::sync::Arc;

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    // Seed an active revision with 2 ExactFqdn rules.
    seed_active_revision_with_two_fqdn_rules(&state_conn);
    let coord = build_test_coordinator(Arc::clone(&state_conn));
    let executor = ProductionMutationExecutor::new(Arc::clone(&coord))
        .with_state_conn(Arc::clone(&state_conn));

    let scored = executor
        .score_candidate_for_payload(&minimal_rules_json(), nrr_storage::BASELINE_PRINCIPAL)
        .expect("scoring produced Some");
    assert_eq!(scored.level, ReviewRiskLevel::High);
    assert!(scored
        .signals
        .iter()
        .any(|s| matches!(s, RiskSignalDto::RuleSetEmptied { prev_total: 2 })));
}

/// A process-unique apply-marker subdir, so parallel
/// test coordinators never share a marker file. Lives UNDER the cargo
/// target dir (the test binary's own directory), not the system temp
/// dir, so `cargo clean` reclaims it and test runs never litter
/// `%TEMP%` with `nrr-test-markers-*` folders.
fn unique_test_marker_dir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let root = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_else(std::env::temp_dir);
    let dir = root.join(format!(
        "nrr-test-markers-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn build_test_coordinator(
    state_conn: Arc<std::sync::Mutex<rusqlite::Connection>>,
) -> Arc<ActivationCoordinator> {
    build_test_coordinator_opt(state_conn, None)
}

/// Signed coordinator for the ack-heal test.
fn build_test_coordinator_signed(
    state_conn: Arc<std::sync::Mutex<rusqlite::Connection>>,
    key: Vec<u8>,
) -> Arc<ActivationCoordinator> {
    build_test_coordinator_opt(state_conn, Some(key))
}

fn build_test_coordinator_opt(
    state_conn: Arc<std::sync::Mutex<rusqlite::Connection>>,
    key: Option<Vec<u8>>,
) -> Arc<ActivationCoordinator> {
    build_test_coordinator_with_audit(state_conn, key, Arc::new(TestActivationAuditEmitter))
}

fn build_test_coordinator_with_audit(
    state_conn: Arc<std::sync::Mutex<rusqlite::Connection>>,
    key: Option<Vec<u8>>,
    audit_emitter: Arc<dyn crate::activation_coordinator::ActivationAuditEmitter>,
) -> Arc<ActivationCoordinator> {
    use crate::activation_coordinator::{ApplyFailurePolicy, IdGenerator};
    use crate::active_sid_registry::ActiveSidRegistry;
    use crate::production_coordinator::{
        NoopRulesApplyDispatcher, ProductionApplyMarkerStore, ProductionIdGenerator,
    };

    let id_gen = Arc::new(ProductionIdGenerator::new());
    // Unique per-coordinator marker dir — a single shared apply-marker
    // file in the system temp dir would let two tests running
    // `activate` in parallel race on it.
    let marker_store = Arc::new(ProductionApplyMarkerStore::new(&unique_test_marker_dir()));
    let sid_registry = Arc::new(ActiveSidRegistry::new());
    let dispatcher = Arc::new(NoopRulesApplyDispatcher)
        as Arc<dyn crate::activation_coordinator::RulesApplyDispatcher>;
    let mut coordinator = ActivationCoordinator::new(
        state_conn,
        sid_registry,
        dispatcher,
        marker_store,
        audit_emitter,
        Arc::new(crate::production_settings::SystemClock),
        Arc::clone(&id_gen) as Arc<dyn IdGenerator>,
        ApplyFailurePolicy::AllOrNothing,
    );
    if let Some(k) = key {
        coordinator = coordinator.with_signing_key(k);
    }
    Arc::new(coordinator)
}

#[test]
fn ack_of_tamper_alert_re_signs_the_shown_row_and_lifts_gate() {
    use crate::tamper_bootstrap::mutations_blocked_by_alert;
    use nrr_diagnostics::audit::alert::{
        InMemorySecurityAlertsRepository, SecurityAlert, SecurityAlertState,
        SecurityAlertsRepository,
    };
    use nrr_domain::revision::RiskLevel;
    use nrr_domain::rules_revision::{RevisionStatus, RulesRevisionSource};
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use nrr_storage::revision_hmac::HmacVerification;
    use nrr_storage::revisions::{RevisionRecord, RevisionsRepository};

    let key = vec![0x9Au8; 32];
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));

    // Seed a signed revision, then tamper it externally so it fails
    // verification — exactly what the bootstrap would have flagged.
    {
        let g = state_conn.lock().unwrap();
        let repo = RevisionsRepository::with_signing_key(&g, key.clone());
        repo.insert_candidate(&RevisionRecord {
            revision_id: "rev-1".into(),
            content_hash: "h-1".into(),
            rules_json: "{}".into(),
            status: RevisionStatus::Candidate,
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "corr".into(),
            created_at: 1_700_000_000,
            activated_at: None,
            superseded_at: None,
            superseded_by: None,
            rejected_reason: None,
            review_summary_json: None,
            risk_level: Some(RiskLevel::Low),
        })
        .unwrap();
        g.execute(
            "UPDATE revisions SET rules_json = '{\"x\":1}' WHERE revision_id = 'rev-1'",
            [],
        )
        .unwrap();
        assert_eq!(
            repo.verify_row_hmac("rev-1").unwrap(),
            Some(HmacVerification::Tampered),
        );
    }

    let alert_id = {
        let g = state_conn.lock().unwrap();
        let scan = RevisionsRepository::with_signing_key(&g, key.clone())
            .integrity_scan()
            .unwrap();
        crate::integrity_review::tamper_alert_id(
            scan.iter().find(|r| r.revision_id() == "rev-1").unwrap(),
        )
    };

    let coord = build_test_coordinator_signed(Arc::clone(&state_conn), key.clone());
    let alerts: Arc<dyn SecurityAlertsRepository> =
        Arc::new(InMemorySecurityAlertsRepository::new());
    alerts
        .insert(&SecurityAlert {
            alert_id: alert_id.clone(),
            kind: "db_tamper_detected".into(),
            state: SecurityAlertState::Active,
            raised_event_seq: 0,
            raised_file: "scan".into(),
            ack_event_seq: None,
            ack_file: None,
            resolved_event_seq: None,
            resolved_file: None,
            created_at: 1,
            updated_at: 1,
            reason_code: "integrity.db_row_hmac_mismatch".into(),
        })
        .unwrap();
    assert!(
        mutations_blocked_by_alert(alerts.as_ref()),
        "gate blocks pre-ack"
    );

    let exec =
        ProductionMutationExecutor::new(Arc::clone(&coord)).with_alerts_repo(Arc::clone(&alerts));

    // Acknowledge through the real dry-run + execute() path.
    let payload = serde_json::json!({ "alert-id": alert_id });
    let shown: Vec<_> = exec
        .unverified_rows(MutationKind::SecurityAlertAck, &payload)
        .into_iter()
        .map(|r| r.row)
        .collect();
    assert_eq!(shown.len(), 1, "the dialog lists the tampered row");
    let stored = StoredMutation {
        kind: MutationKind::SecurityAlertAck,
        payload: serde_json::json!({ "alert-id": alert_id, "adopt-rows": shown }),
        correlation_id: None,
        issuer_sid: String::new(),
        caller_is_elevated: false,
    };
    assert!(matches!(
        exec.execute(stored, nrr_storage::BASELINE_PRINCIPAL),
        MutationOutcome::Completed(_)
    ));

    // The ack re-signed the table: the previously-tampered row now
    // verifies clean.
    {
        let g = state_conn.lock().unwrap();
        let repo = RevisionsRepository::with_signing_key(&g, key);
        assert_eq!(
            repo.verify_row_hmac("rev-1").unwrap(),
            Some(HmacVerification::Verified),
            "ack must re-sign the row",
        );
    }
    // Alert moved to Acknowledged → the live gate lifts.
    let alert = alerts.find_by_id(&alert_id).unwrap().unwrap();
    assert_eq!(alert.state, SecurityAlertState::Acknowledged);
    assert!(
        !mutations_blocked_by_alert(alerts.as_ref()),
        "gate lifts post-ack"
    );
}

#[test]
fn reapplying_historical_content_reports_the_actual_revision_transition() {
    use crate::ipc_handlers::event_bus::EventBus;
    use crate::production_coordinator::{ProductionActivationAuditEmitter, ProductionIdGenerator};
    use nrr_diagnostics::audit::writer::{AuditWriter, AuditWriterConfig};
    use nrr_diagnostics::audit::{AuditQueryFilter, AuditReader};
    use nrr_domain::rules_revision::RevisionStatus;
    use nrr_shared::diagnostics_dto::DiagnosticsAudience;
    use nrr_shared::ipc_payloads::StatusUpdateEvent;
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use nrr_storage::revisions::RevisionsRepository;

    const SID: &str = "S-1-5-21-9000-1";
    let audit_dir = tempfile::tempdir().expect("audit directory");
    let bus = Arc::new(EventBus::new());
    let emitter = ProductionActivationAuditEmitter::new(
        Arc::new(AuditWriter::open(AuditWriterConfig::new(audit_dir.path()))),
        Arc::new(ProductionIdGenerator::new()),
    )
    .with_event_bus(Arc::clone(&bus));
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator_with_audit(Arc::clone(&state_conn), None, Arc::new(emitter));
    let exec = ProductionMutationExecutor::new(Arc::clone(&coord));

    let apply = |body: &str, correlation: &str| {
        let request = StoredMutation {
            kind: MutationKind::RulesUpdate,
            payload: serde_json::json!({
                "rules-json": body,
                "content-hash": "client-supplied",
                "base-revision": coord.base_revision_for(SID).unwrap(),
                "correlation-id": correlation,
            }),
            correlation_id: Some(correlation.to_owned()),
            issuer_sid: SID.to_owned(),
            caller_is_elevated: false,
        };
        let outcome = exec.execute(request, SID);
        assert!(
            matches!(outcome, MutationOutcome::Completed(_)),
            "{correlation}: {outcome:?}"
        );
        coord
            .current_active_for(SID)
            .unwrap()
            .expect("active revision")
    };
    let (a, b) = (r#"{"v":"a"}"#, r#"{"v":"b"}"#);
    let original = apply(a, "original-a");
    let previous = apply(b, "replace-with-b");
    let subscriber = bus.subscribe_as("gui".to_owned(), Some(SID.to_owned()), None);
    let unchanged = apply(b, "repeat-active-b");
    assert_eq!(unchanged.revision_id, previous.revision_id);
    let restored = apply(a, "reapply-a");
    assert_eq!(restored.content_hash, original.content_hash);
    assert_ne!(restored.revision_id, original.revision_id);
    assert_ne!(restored.revision_id, previous.revision_id);

    let payloads: Vec<serde_json::Value> = AuditReader::new(audit_dir.path())
        .scan(
            &AuditQueryFilter::new(),
            &DiagnosticsAudience::Principal(SID.to_owned()),
        )
        .into_iter()
        .map(|entry| serde_json::from_str(&entry.payload_summary_json.unwrap()).unwrap())
        .collect();
    let audit_steps = |step: &str| {
        payloads
            .iter()
            .filter(|payload| payload["event"] == step)
            .collect::<Vec<_>>()
    };
    let requested = audit_steps("rollback_requested");
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["target"], original.revision_id);
    assert_eq!(requested[0]["correlation_id"], "reapply-a");

    let completed = audit_steps("rolled_back");
    assert_eq!(completed.len(), 1);
    assert_eq!(
        completed[0]["from"], previous.revision_id,
        "rollback must name the revision active before the new commit"
    );
    assert_eq!(completed[0]["to"], restored.revision_id);
    assert_eq!(completed[0]["correlation_id"], "reapply-a");
    assert_eq!(completed[0]["drift"], 0);

    let conn = state_conn.lock().unwrap();
    let previous_row = RevisionsRepository::new(&conn)
        .get_by_id_for(SID, &previous.revision_id)
        .unwrap()
        .expect("previous revision");
    assert_eq!(previous_row.status, RevisionStatus::Superseded);
    assert_eq!(restored.status, RevisionStatus::Active);
    let mut changes: Vec<_> = bus
        .peek_pending_for(&subscriber.subscription_id, 16)
        .into_iter()
        .filter_map(|pending| match pending.event {
            StatusUpdateEvent::RevisionStatusChanged {
                revision_id,
                status,
                ..
            } => Some((revision_id, status)),
            _ => None,
        })
        .collect();
    changes.sort();
    let mut expected = vec![
        (previous.revision_id, "superseded".to_owned()),
        (restored.revision_id, "active".to_owned()),
    ];
    expected.sort();
    assert_eq!(
        changes, expected,
        "each push status must match the committed revision exactly once"
    );
}

#[test]
fn reset_to_baseline_clears_principal_divergence() {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    const SID_A: &str = "S-1-5-21-9000-1";

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator(Arc::clone(&state_conn));
    let exec = ProductionMutationExecutor::new(Arc::clone(&coord));

    let reset = || StoredMutation {
        kind: MutationKind::RulesResetToBaseline,
        payload: serde_json::json!({}),
        correlation_id: None,
        issuer_sid: SID_A.to_string(),
        caller_is_elevated: false,
    };

    // No divergence yet → preview reports the benign no-op, execute is
    // a clean Completed with zero deleted.
    let pre = exec.preview(
        MutationKind::RulesResetToBaseline,
        &serde_json::json!({}),
        SID_A,
    );
    assert!(!pre.requires_review, "no divergence → no review needed");
    assert!(pre.diff_summary.contains("already on baseline"));
    match exec.execute(reset(), SID_A) {
        MutationOutcome::Completed(p) => {
            assert_eq!(p.get("deleted-revisions").and_then(|v| v.as_u64()), Some(0));
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    // A diverges with its own active revision.
    let rules_update = StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: serde_json::json!({
            "rules-json": r#"{"v":"a"}"#,
            "content-hash": "hash-A",
        }),
        correlation_id: None,
        issuer_sid: SID_A.to_string(),
        caller_is_elevated: false,
    };
    assert!(matches!(
        exec.execute(rules_update, SID_A),
        MutationOutcome::Completed(_)
    ));
    assert!(
        coord.current_active_for(SID_A).unwrap().is_some(),
        "A must now have its own active revision"
    );

    // Preview now reports divergence (review required).
    let div = exec.preview(
        MutationKind::RulesResetToBaseline,
        &serde_json::json!({}),
        SID_A,
    );
    assert!(div.requires_review);
    assert!(div.diff_summary.contains("discard"));

    // Reset → A's revisions gone, read-through resumes (no own active).
    match exec.execute(reset(), SID_A) {
        MutationOutcome::Completed(p) => {
            assert_eq!(
                p.get("outcome").and_then(|v| v.as_str()),
                Some("reset-to-baseline")
            );
            assert!(p.get("deleted-revisions").and_then(|v| v.as_u64()).unwrap() >= 1);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(
        coord.current_active_for(SID_A).unwrap().is_none(),
        "after reset A has no own revision → provider read-through to baseline"
    );
}

/// A user's rules change is that user's news; the baseline's reaches every
/// session, since every un-diverged user runs it.
#[test]
fn mutation_progress_reaches_only_the_owner_of_the_changed_rules() {
    const SID_A: &str = "S-1-5-21-9000-1";
    const SID_B: &str = "S-1-5-21-9000-2";
    let (exec, _conn) = build_test_executor();
    let bus = Arc::new(EventBus::new());
    let exec = exec.with_event_bus(Arc::clone(&bus));
    let a = bus.subscribe_as("gui-a".into(), Some(SID_A.into()), None);
    let b = bus.subscribe_as("gui-b".into(), Some(SID_B.into()), None);
    let update = |correlation: &str| StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: serde_json::json!({
            "rules-json": r#"{"schema-version":1,"primary":[],"secondary":[]}"#,
            "content-hash": "h",
        }),
        correlation_id: Some(correlation.into()),
        issuer_sid: SID_A.to_string(),
        caller_is_elevated: true,
    };
    let progress = |sub: &str| -> Vec<String> {
        bus.peek_pending_for(sub, 64)
            .into_iter()
            .filter_map(|e| match e.event {
                StatusUpdateEvent::MutationProgress {
                    correlation_id,
                    phase,
                    ..
                } => Some(format!("{correlation_id}:{phase}")),
                _ => None,
            })
            .collect()
    };

    exec.execute(update("corr-own"), SID_A);
    assert_eq!(progress(&a.subscription_id).len(), 2, "started + terminal");
    assert!(
        progress(&b.subscription_id).is_empty(),
        "another user must not see this user's rules change"
    );

    exec.execute(update("corr-baseline"), nrr_storage::BASELINE_PRINCIPAL);
    for sub in [&a.subscription_id, &b.subscription_id] {
        assert_eq!(
            progress(sub)
                .iter()
                .filter(|p| p.starts_with("corr-baseline:"))
                .count(),
            2,
            "the baseline change reaches every session"
        );
    }
}

/// Alerts and the audit chain are the machine's, whoever confirmed them.
#[test]
fn machine_wide_mutations_are_not_addressed_to_their_confirmer() {
    const SID_A: &str = "S-1-5-21-9000-1";
    assert_eq!(
        progress_addressee(MutationKind::RulesUpdate, SID_A).as_deref(),
        Some(SID_A)
    );
    for kind in [
        MutationKind::AuditChainRestart,
        MutationKind::SecurityAlertAck,
    ] {
        assert_eq!(progress_addressee(kind, SID_A), None, "{kind:?}");
    }
}

/// An acknowledgement changes the alert list every session shows, and only a
/// change does: a refused transition announces nothing.
#[test]
fn an_alert_state_change_tells_every_session_to_reread_the_list() {
    use nrr_diagnostics::audit::alert::{InMemorySecurityAlertsRepository, SecurityAlert};

    const SID_A: &str = "S-1-5-21-9000-1";
    const SID_B: &str = "S-1-5-21-9000-2";
    let alerts: Arc<dyn SecurityAlertsRepository> =
        Arc::new(InMemorySecurityAlertsRepository::new());
    alerts
        .insert(&SecurityAlert {
            alert_id: "alt-audit-1".into(),
            kind: "tamper_alert_raised".into(),
            state: SecurityAlertState::Active,
            raised_event_seq: 0,
            raised_file: "scan".into(),
            ack_event_seq: None,
            ack_file: None,
            resolved_event_seq: None,
            resolved_file: None,
            created_at: 1,
            updated_at: 1,
            reason_code: "r".into(),
        })
        .unwrap();
    let (exec, _conn) = build_test_executor();
    let bus = Arc::new(EventBus::new());
    let exec = exec
        .with_alerts_repo(Arc::clone(&alerts))
        .with_event_bus(Arc::clone(&bus));
    let a = bus.subscribe_as("gui-a".into(), Some(SID_A.into()), None);
    let b = bus.subscribe_as("gui-b".into(), Some(SID_B.into()), None);
    let announced = |sub: &str| {
        bus.peek_pending_for(sub, 64)
            .into_iter()
            .filter(|e| matches!(e.event, StatusUpdateEvent::SecurityAlertsChanged))
            .count()
    };
    let ack = || StoredMutation {
        kind: MutationKind::SecurityAlertAck,
        payload: serde_json::json!({ "alert-id": "alt-audit-1" }),
        correlation_id: None,
        issuer_sid: SID_A.to_string(),
        caller_is_elevated: false,
    };

    assert!(matches!(
        exec.execute(ack(), SID_A),
        MutationOutcome::Completed(_)
    ));
    for sub in [&a.subscription_id, &b.subscription_id] {
        assert_eq!(announced(sub), 1, "{sub}");
    }

    assert!(matches!(
        exec.execute(ack(), SID_A),
        MutationOutcome::Failed(_)
    ));
    assert_eq!(
        announced(&a.subscription_id),
        1,
        "a refused ack changed nothing"
    );
}

/// Acknowledging and resolving an alert each leave their own event in the
/// audit trail, and the alert points at that exact line.
#[test]
fn an_alert_state_change_is_audited_and_the_alert_points_at_the_line() {
    use nrr_diagnostics::audit::alert::{InMemorySecurityAlertsRepository, SecurityAlert};
    use nrr_diagnostics::audit::AuditReader;
    use nrr_diagnostics::facade::dto::DiagnosticsAudience;
    use nrr_diagnostics::{AuditWriter, AuditWriterConfig};

    const SID_A: &str = "S-1-5-21-9000-1";
    let dir = tempfile::tempdir().expect("tempdir");
    let alerts: Arc<dyn SecurityAlertsRepository> =
        Arc::new(InMemorySecurityAlertsRepository::new());
    alerts
        .insert(&SecurityAlert {
            alert_id: "alt-audit-2".into(),
            kind: "tamper_alert_raised".into(),
            state: SecurityAlertState::Active,
            raised_event_seq: 0,
            raised_file: "scan".into(),
            ack_event_seq: None,
            ack_file: None,
            resolved_event_seq: None,
            resolved_file: None,
            created_at: 1,
            updated_at: 1,
            reason_code: "r".into(),
        })
        .unwrap();
    let (exec, _conn) = build_test_executor();
    let exec = exec
        .with_alerts_repo(Arc::clone(&alerts))
        .with_audit_writer(Arc::new(AuditWriter::open(AuditWriterConfig::new(
            dir.path(),
        ))));
    let change = |kind| StoredMutation {
        kind,
        payload: serde_json::json!({ "alert-id": "alt-audit-2" }),
        correlation_id: None,
        issuer_sid: SID_A.to_string(),
        caller_is_elevated: false,
    };

    for kind in [
        MutationKind::SecurityAlertAck,
        MutationKind::SecurityAlertResolve,
    ] {
        assert!(matches!(
            exec.execute(change(kind), SID_A),
            MutationOutcome::Completed(_)
        ));
    }

    let events = AuditReader::new(dir.path()).scan(
        &nrr_diagnostics::audit::AuditQueryFilter::new(),
        &DiagnosticsAudience::Machine,
    );
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec!["tamper_alert_acknowledged", "tamper_alert_resolved"]
    );
    assert!(events.iter().all(|e| e.actor_kind == "user"));
    let alert = alerts
        .find_by_id("alt-audit-2")
        .unwrap()
        .expect("alert kept");
    let kind_at = |seq: Option<u64>| {
        events
            .iter()
            .find(|e| Some(e.seq) == seq)
            .map(|e| e.kind.as_str())
    };
    assert_eq!(
        kind_at(alert.ack_event_seq),
        Some("tamper_alert_acknowledged")
    );
    assert_eq!(
        kind_at(alert.resolved_event_seq),
        Some("tamper_alert_resolved")
    );
    let files = AuditReader::new(dir.path()).list_files();
    let file_name = files[0]
        .file_name()
        .and_then(|n| n.to_str())
        .expect("file name")
        .to_string();
    assert_eq!(alert.ack_file.as_deref(), Some(file_name.as_str()));
    assert_eq!(alert.resolved_file.as_deref(), Some(file_name.as_str()));
}

/// An administrative acknowledgement without an audit writer must leave both
/// the alert and the protected rules record untouched.
#[test]
fn ctl_ack_without_audit_writer_cannot_accept_rules() {
    use nrr_diagnostics::audit::alert::{InMemorySecurityAlertsRepository, SecurityAlert};
    use nrr_platform_api::key_store::{InMemKeyStore, KeyStore};

    let (_, conn) = build_test_executor();
    let store = Arc::new(InMemKeyStore::new());
    let anchor = Arc::new(crate::rules_anchor::RulesAnchor::new(
        store.clone(),
        vec![0x42; 32],
        None,
    ));
    let coordinator = Arc::try_unwrap(build_test_coordinator(Arc::clone(&conn)))
        .ok()
        .expect("sole coordinator")
        .with_rules_anchor(anchor);
    let review = coordinator.ctl_active_rules().expect("complete review");
    let alerts = Arc::new(InMemorySecurityAlertsRepository::new());
    alerts
        .insert(&SecurityAlert {
            alert_id: "alt-rollback".into(),
            kind: "rules_store_rolled_back".into(),
            state: SecurityAlertState::Active,
            raised_event_seq: 0,
            raised_file: "scan".into(),
            ack_event_seq: None,
            ack_file: None,
            resolved_event_seq: None,
            resolved_file: None,
            created_at: 1,
            updated_at: 1,
            reason_code: "rollback".into(),
        })
        .expect("alert");
    let exec =
        ProductionMutationExecutor::new(Arc::new(coordinator)).with_alerts_repo(alerts.clone());
    let outcome = exec.execute(
        StoredMutation {
            kind: MutationKind::SecurityAlertAck,
            payload: serde_json::json!({"alert-id": "alt-rollback", "ctl-reviewed-active": review}),
            correlation_id: None,
            issuer_sid: "S-1".into(),
            caller_is_elevated: true,
        },
        "S-1",
    );
    assert!(matches!(outcome, MutationOutcome::Failed(ref e) if e.code == "audit-write-failed"));
    assert!(store.load_rules_anchor().expect("read anchor").is_none());
    assert_eq!(
        alerts
            .find_by_id("alt-rollback")
            .expect("read alert")
            .expect("alert")
            .state,
        SecurityAlertState::Active
    );
}

/// A failed audit after the anchor was saved must leave the alert open. A
/// subsequent confirmation of the same, still-current review can complete.
#[test]
fn ctl_ack_audit_failure_keeps_alert_open_and_retry_rechecks_rules() {
    use crate::production_security_alerts::ProductionSecurityAlertsRepository;
    use nrr_diagnostics::audit::alert::SecurityAlert;
    use nrr_diagnostics::{AuditReader, AuditWriter, AuditWriterConfig};
    use nrr_platform_api::key_store::{InMemKeyStore, KeyStore};
    use nrr_shared::diagnostics_dto::DiagnosticsAudience;
    use sha2::{Digest, Sha256};

    let (unused_executor, conn) = build_test_executor();
    drop(unused_executor);
    let book = minimal_rules_json();
    let hash = format!("{:x}", Sha256::digest(book.as_bytes()));
    conn.lock()
        .expect("database")
        .execute(
            "INSERT INTO revisions (principal, revision_id, content_hash, rules_json, status, source, correlation_id, created_at, activated_at)
             VALUES ('S-1', 'rev-1', ?1, ?2, 'active', 'gui-rules-edit', 'corr-1', 1, 1)",
            rusqlite::params![hash, book],
        )
        .expect("active rules");
    let store = Arc::new(InMemKeyStore::new());
    let anchor = Arc::new(crate::rules_anchor::RulesAnchor::new(
        store.clone(),
        vec![0x42; 32],
        None,
    ));
    let coordinator = Arc::try_unwrap(build_test_coordinator(Arc::clone(&conn)))
        .ok()
        .expect("sole coordinator")
        .with_rules_anchor(anchor);
    let coordinator = Arc::new(coordinator);
    let review = coordinator.ctl_active_rules().expect("complete review");
    let alerts = Arc::new(ProductionSecurityAlertsRepository::new(Arc::clone(&conn)));
    alerts
        .insert(&SecurityAlert {
            alert_id: "alt-rollback".into(),
            kind: "rules_store_rolled_back".into(),
            state: SecurityAlertState::Active,
            raised_event_seq: 0,
            raised_file: "scan".into(),
            ack_event_seq: None,
            ack_file: None,
            resolved_event_seq: None,
            resolved_file: None,
            created_at: 1,
            updated_at: 1,
            reason_code: "rollback".into(),
        })
        .expect("alert");
    let dir = tempfile::tempdir().expect("tempdir");
    let blocked = dir.path().join("not-a-directory");
    std::fs::write(&blocked, b"blocked").expect("fixture file");
    let executor = |path: std::path::PathBuf| {
        ProductionMutationExecutor::new(Arc::clone(&coordinator))
            .with_alerts_repo(alerts.clone())
            .with_audit_writer(Arc::new(AuditWriter::open(AuditWriterConfig::new(path))))
    };
    let ack = || StoredMutation {
        kind: MutationKind::SecurityAlertAck,
        payload: serde_json::json!({"alert-id": "alt-rollback", "ctl-reviewed-active": review}),
        correlation_id: None,
        issuer_sid: "S-1".into(),
        caller_is_elevated: true,
    };
    let outcome = executor(blocked.join("audit")).execute(ack(), "S-1");
    assert!(matches!(outcome, MutationOutcome::Failed(ref e) if e.code == "audit-write-failed"));
    assert!(store.load_rules_anchor().expect("read anchor").is_some());
    assert_eq!(
        alerts
            .find_by_id("alt-rollback")
            .expect("read alert")
            .expect("alert")
            .state,
        SecurityAlertState::Active,
    );
    // A changed book must not be accepted by retrying the old review.
    conn.lock()
        .expect("database")
        .execute(
            "UPDATE revisions SET revision_id = 'rev-2' WHERE revision_id = 'rev-1'",
            [],
        )
        .expect("change revision");
    let stale = executor(dir.path().join("audit")).execute(ack(), "S-1");
    assert!(matches!(stale, MutationOutcome::Failed(ref e) if e.code == "rules-record-not-saved"));
    assert_eq!(
        alerts
            .find_by_id("alt-rollback")
            .expect("read alert")
            .expect("alert")
            .state,
        SecurityAlertState::Active,
    );
    conn.lock()
        .expect("database")
        .execute(
            "UPDATE revisions SET revision_id = 'rev-1' WHERE revision_id = 'rev-2'",
            [],
        )
        .expect("restore reviewed revision");
    conn.lock()
        .expect("database")
        .execute_batch(
            "CREATE TEMP TRIGGER fail_ack_update BEFORE UPDATE OF state ON security_alerts \
             WHEN NEW.state = 'acknowledged' BEGIN SELECT RAISE(ABORT, 'fixture failed'); END;",
        )
        .expect("inject alert storage failure");
    let audit_dir = dir.path().join("audit");
    let failed = executor(audit_dir.clone()).execute(ack(), "S-1");
    assert!(matches!(failed, MutationOutcome::Failed(ref e) if e.code == "alerts-storage-failure"));
    assert_eq!(
        alerts
            .find_by_id("alt-rollback")
            .expect("read alert")
            .expect("alert")
            .state,
        SecurityAlertState::Active,
    );
    let audit_events = || {
        AuditReader::new(&audit_dir).scan(
            &nrr_diagnostics::audit::AuditQueryFilter::new(),
            &DiagnosticsAudience::Machine,
        )
    };
    assert!(audit_events()
        .iter()
        .all(|event| event.kind != "tamper_alert_acknowledged" || event.result != "success"));
    conn.lock()
        .expect("database")
        .execute_batch("DROP TRIGGER fail_ack_update")
        .expect("restore storage writes");
    assert!(matches!(
        executor(audit_dir.clone()).execute(ack(), "S-1"),
        MutationOutcome::Completed(_)
    ));
    let completed = audit_events()
        .into_iter()
        .filter(|event| event.kind == "tamper_alert_acknowledged" && event.result == "success")
        .count();
    assert_eq!(completed, 1);
    let close = || StoredMutation {
        kind: MutationKind::SecurityAlertResolve,
        payload: serde_json::json!({"alert-id":"alt-rollback","verify-rollback-fingerprint":true}),
        correlation_id: None,
        issuer_sid: "S-1".into(),
        caller_is_elevated: true,
    };
    let saved_anchor = store.load_rules_anchor().expect("read anchor");
    let close_exec = executor(audit_dir.clone());
    assert!(close_exec.rollback_close_verified("alt-rollback"));
    let mut ordinary = close();
    ordinary.caller_is_elevated = false;
    assert!(matches!(
        close_exec.execute(ordinary, "S-1"),
        MutationOutcome::Failed(_)
    ));
    conn.lock()
        .expect("database")
        .execute(
            "UPDATE revisions SET rules_json='{}' WHERE revision_id='rev-1'",
            [],
        )
        .expect("change after preview");
    assert!(matches!(
        close_exec.execute(close(), "S-1"),
        MutationOutcome::Failed(_)
    ));
    assert!(!close_exec.rollback_close_verified("alt-rollback"));
    assert_eq!(
        store.load_rules_anchor().expect("read anchor"),
        saved_anchor
    );
    conn.lock()
        .expect("database")
        .execute(
            "UPDATE revisions SET rules_json=?1 WHERE revision_id='rev-1'",
            [&book],
        )
        .expect("restore confirmed rules");
    let mut second = alerts
        .find_by_id("alt-rollback")
        .expect("read alert")
        .expect("alert");
    assert_eq!(second.state, SecurityAlertState::Acknowledged);

    second.alert_id = "alt-rollback-2".into();
    second.state = SecurityAlertState::Active;
    second.ack_event_seq = None;
    second.ack_file = None;
    alerts.insert(&second).expect("second active alert");
    let exec = executor(audit_dir.clone());
    let err = exec
        .commit_reviewed_alert_ack(alerts.as_ref(), &second, &review, 5, |receipt| {
            if receipt.is_some() {
                Err(OperationError {
                    args: Default::default(),
                    code: "audit-write-failed".into(),
                    message: "fixture completion audit failure".into(),
                })
            } else {
                exec.record_reviewed_alert_ack(&second, "S-1", 5, None)
            }
        })
        .expect_err("failed completion audit must report uncertainty");
    assert_eq!(err.code, "confirmation-result-unknown");
    drop(exec);

    let committed = ProductionSecurityAlertsRepository::new(Arc::clone(&conn))
        .find_by_id(&second.alert_id)
        .expect("read committed alert")
        .expect("committed alert");
    assert_eq!(committed.state, SecurityAlertState::Acknowledged);
    // A second acknowledged incident with no completed review cannot borrow the
    // first incident's receipt, even though the global rules record is identical.
    assert!(!close_exec.rollback_close_verified(&second.alert_id));
    let mut unverified = close();
    unverified.payload["alert-id"] = serde_json::json!(&second.alert_id);
    assert!(matches!(
        close_exec.execute(unverified, "S-1"),
        MutationOutcome::Failed(_)
    ));
    assert!(!alerts
        .acknowledge_if_active(&second.alert_id, 999, "duplicate", 6)
        .expect("compare-and-set"));
    let unchanged = alerts
        .find_by_id(&second.alert_id)
        .expect("read alert")
        .expect("alert");
    assert_eq!(unchanged.ack_file, committed.ack_file);
    assert_eq!(unchanged.ack_event_seq, committed.ack_event_seq);
    let events = audit_events();
    let prepared = events.last().expect("durable review receipt");
    assert_eq!(prepared.kind, "tamper_alert_acknowledgement_prepared");
    assert_eq!(Some(prepared.seq), committed.ack_event_seq);
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "tamper_alert_acknowledged")
            .count(),
        1
    );
    // Refreshing the machine's signed record after a legitimate change must not
    // replace the fingerprint that this particular administrator acknowledged.
    let set_revision = |revision: &str| {
        conn.lock()
            .expect("database")
            .execute(
                "UPDATE revisions SET revision_id=?1 WHERE principal='S-1' AND status='active'",
                [revision],
            )
            .expect("change revision");
        coordinator
            .re_record_rules_anchor()
            .expect("refresh signed rules");
    };
    set_revision("rev-new");
    assert!(!close_exec.rollback_close_verified("alt-rollback"));
    assert!(matches!(
        close_exec.execute(close(), "S-1"),
        MutationOutcome::Failed(_)
    ));
    set_revision("rev-1");
    let before_close = store.load_rules_anchor().expect("anchor");
    assert!(matches!(
        close_exec.execute(close(), "S-1"),
        MutationOutcome::Completed(_)
    ));
    assert_eq!(store.load_rules_anchor().expect("anchor"), before_close);
    assert!(matches!(
        close_exec.execute(close(), "S-1"),
        MutationOutcome::Failed(_)
    ));
    assert_eq!(
        alerts
            .find_by_id("alt-rollback")
            .expect("read")
            .expect("alert")
            .state,
        SecurityAlertState::Resolved
    );
}

struct TestActivationAuditEmitter;
impl crate::activation_coordinator::ActivationAuditEmitter for TestActivationAuditEmitter {
    fn emit(&self, _event: crate::activation_coordinator::ActivationAuditEvent) {}
}

fn minimal_rules_json() -> String {
    use nrr_shared::rules_json::{
        to_canonical_string, CanonicalRulesJsonV1, RULES_JSON_SCHEMA_VERSION,
    };
    to_canonical_string(&CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![],
        secondary: vec![],
    })
    .unwrap()
}

fn build_rules_json_with_suffix(suffix: &str) -> String {
    use nrr_shared::rules_json::{
        to_canonical_string, AddressMatchDto, CanonicalRulesJsonV1, RuleDto,
        RULES_JSON_SCHEMA_VERSION,
    };
    to_canonical_string(&CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![RuleDto {
            id: "r-suf".into(),
            enabled: true,
            address_match: Some(AddressMatchDto::SuffixDomain {
                suffix: suffix.into(),
            }),
            app_match: None,
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        }],
        secondary: vec![],
    })
    .unwrap()
}

fn seed_active_revision_with_two_fqdn_rules(conn: &std::sync::Mutex<rusqlite::Connection>) {
    use nrr_shared::rules_json::{
        to_canonical_string, AddressMatchDto, CanonicalRulesJsonV1, RuleDto,
        RULES_JSON_SCHEMA_VERSION,
    };
    let dto = CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![
            RuleDto {
                id: "r-1".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::ExactFqdn {
                    value: "api.example.com".into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            },
            RuleDto {
                id: "r-2".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::ExactFqdn {
                    value: "www.example.com".into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            },
        ],
        secondary: vec![],
    };
    let rules_json = to_canonical_string(&dto).unwrap();
    let g = conn.lock().unwrap();
    // `revisions` is per-principal; seed under the
    // baseline sentinel the production read path uses via the shim.
    g.execute(
        "INSERT INTO revisions (
            principal, revision_id, content_hash, rules_json, status, source,
            correlation_id, created_at, activated_at
         ) VALUES (?1, ?2, ?3, ?4, 'active', 'gui-rules-edit', ?5, ?6, ?6)",
        rusqlite::params![
            nrr_storage::BASELINE_PRINCIPAL,
            "rev-prev-001",
            "abc",
            rules_json,
            "corr-1",
            1_700_000_000_i64
        ],
    )
    .expect("insert");
}

#[test]
fn dry_run_to_review_summary_aggregates_per_sid() {
    let summary = DryRunSummary {
        revision_id: Some(RevisionId::from_prefixed_string("rev-test".into()).unwrap()),
        action_plans: vec![
            crate::activation_coordinator::SidActionPlanSummary {
                sid: "S-1".into(),
                filter_additions: 3,
                filter_removals: 1,
                routing_actions: 0,
            },
            crate::activation_coordinator::SidActionPlanSummary {
                sid: "S-2".into(),
                filter_additions: 2,
                filter_removals: 0,
                routing_actions: 1,
            },
        ],
        pre_flight_warnings: Vec::new(),
        estimated_duration_ms: 50,
    };
    let review = dry_run_to_review_summary(&summary, None, ApplyFailurePolicy::AllOrNothing);
    assert!(review.diff_summary.contains("+5"));
    assert!(review.diff_summary.contains("-1"));
    assert_eq!(review.changed_fields.len(), 2);
    assert!(review.requires_review);
}

// ── PresetImport pipeline ───────────────────────────────────────────────

fn build_test_executor() -> (
    ProductionMutationExecutor,
    Arc<std::sync::Mutex<rusqlite::Connection>>,
) {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator(Arc::clone(&state_conn));
    let exec = ProductionMutationExecutor::new(Arc::clone(&coord))
        .with_state_conn(Arc::clone(&state_conn));
    (exec, state_conn)
}

fn b64(text: &str) -> String {
    BASE64_STANDARD.encode(text.as_bytes())
}

/// Minimal valid single-route preset: one Domains entry.
const SAMPLE_PRESET: &str = "--- Domains\nexample.com\n";

#[test]
fn preset_import_payload_with_no_bytes_is_rejected_as_malformed() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    assert!(matches!(
        outcome,
        MutationOutcome::Failed(OperationError { ref code, .. }) if code == "malformed-payload"
    ));
}

#[test]
fn preset_import_rejects_route_mismatch() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "route": "secondary",
        "primary-bytes-b64": b64(SAMPLE_PRESET),
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    let MutationOutcome::Failed(err) = outcome else {
        panic!("expected Failed, got {outcome:?}");
    };
    assert_eq!(err.code, "malformed-payload");
    assert!(err.message.contains("mismatches"));
}

#[test]
fn preset_import_rejects_invalid_base64() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "primary-bytes-b64": "!!!not-base64!!!",
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    let MutationOutcome::Failed(err) = outcome else {
        panic!("expected Failed");
    };
    assert_eq!(err.code, "malformed-payload");
}

#[test]
fn preset_import_rejects_invalid_utf8_bytes() {
    let (exec, _conn) = build_test_executor();
    // UTF-16 LE BOM is FF FE — not valid UTF-8.
    let invalid = BASE64_STANDARD.encode(b"\xFF\xFE--- Domains\n");
    let payload = serde_json::json!({
        "primary-bytes-b64": invalid,
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    let MutationOutcome::Failed(err) = outcome else {
        panic!("expected Failed");
    };
    assert_eq!(err.code, "file-encoding");
}

/// A preset the service cannot read previews as a refusal under the code its
/// execute fails with, not as a change set the window could offer to apply.
#[test]
fn an_unreadable_preset_previews_as_a_refusal() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "primary-bytes-b64": BASE64_STANDARD.encode(b"\xFF\xFE--- Domains\n"),
        "include-child-processes": false,
    });
    let review = exec.preview_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    assert_eq!(
        review.risk_signals,
        vec![RiskSignalDto::ChangeRefused {
            code: "file-encoding".into(),
            args: Default::default(),
        }]
    );
    assert!(
        review.changed_fields.is_empty(),
        "a refusal carries nothing to review: {:?}",
        review.changed_fields
    );
}

#[test]
fn preset_import_rejects_inline_comment_over_limit() {
    let (exec, _conn) = build_test_executor();
    let long = "a".repeat(201);
    let preset = format!("--- Domains\nexample.com  # {long}\n");
    let payload = serde_json::json!({
        "primary-bytes-b64": b64(&preset),
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    let MutationOutcome::Failed(err) = outcome else {
        panic!("expected Failed");
    };
    assert_eq!(err.code, "inline-comment-too-long");
}

/// A preset and a rules payload are refused under one code, so the window
/// shows one message for the same defect.
#[test]
fn preset_and_rules_payload_refuse_a_control_character_alike() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "primary-bytes-b64": b64("--- Domains\nexample.com  # note\r--- IP\n"),
        "include-child-processes": false,
    });
    let MutationOutcome::Failed(err) =
        exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL)
    else {
        panic!("expected Failed");
    };
    assert_eq!(err.code, "control-character");
    let review = exec.preview_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    assert_eq!(
        review.risk_signals,
        vec![RiskSignalDto::ChangeRefused {
            code: "control-character".into(),
            args: Default::default(),
        }]
    );

    let rules_json = serde_json::json!({
        "schema-version": 1,
        "primary": [{
            "id": "r-1",
            "enabled": true,
            "address-match": { "kind": "exact-fqdn", "value": "example.com" },
            "comment": "note\n--- IP\n192.0.2.9",
        }],
        "secondary": [],
    })
    .to_string();
    let payload = serde_json::json!({ "rules-json": rules_json, "content-hash": "h" });
    let MutationOutcome::Failed(err) =
        exec.execute_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL)
    else {
        panic!("expected Failed");
    };
    assert_eq!(err.code, "control-character");
    assert!(err.message.contains("r-1"), "{}", err.message);
    let review = exec.preview_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL);
    assert_eq!(
        review.risk_signals,
        vec![RiskSignalDto::ChangeRefused {
            code: "control-character".into(),
            args: Default::default(),
        }]
    );
}

/// A value the rules table marks as an error is refused under its own code;
/// the preview names the values (in canonical rule order), so the user learns
/// which rows to fix.
#[test]
fn a_refused_rule_value_has_its_own_code_and_the_preview_names_the_values() {
    let (exec, _conn) = build_test_executor();
    let rules_json = serde_json::json!({
        "schema-version": 1,
        "primary": [
            { "id": "r-1", "enabled": true,
              "address-match": { "kind": "zone", "name": "123" } },
            { "id": "r-2", "enabled": true,
              "address-match": { "kind": "exact-fqdn", "value": "example.com" } },
            { "id": "r-3", "enabled": true,
              "address-match": { "kind": "exact-fqdn", "value": "192.0.2.1" } },
        ],
        "secondary": [],
    })
    .to_string();
    let payload = serde_json::json!({ "rules-json": rules_json, "content-hash": "h" });

    let review = exec.preview_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL);
    assert_eq!(
        review.risk_signals,
        vec![RiskSignalDto::InvalidRuleValue {
            rules: vec!["192.0.2.1".into(), "123".into()],
        }]
    );

    let MutationOutcome::Failed(err) =
        exec.execute_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL)
    else {
        panic!("expected Failed");
    };
    assert_eq!(err.code, "invalid-rule-value");
    assert!(err.message.contains("r-3, r-1"), "{}", err.message);
}

/// A long list stops at the cap and says there is more.
#[test]
fn the_preview_names_a_bounded_number_of_refused_values() {
    let refused: Vec<RefusedRuleValue> = (0..REFUSED_VALUES_SHOWN + 3)
        .map(|i| RefusedRuleValue {
            rule_id: format!("r-{i}"),
            value: format!("{i}"),
        })
        .collect();
    let summary = invalid_rule_value_summary(&refused);
    let [RiskSignalDto::InvalidRuleValue { rules }] = summary.risk_signals.as_slice() else {
        panic!("one signal expected: {:?}", summary.risk_signals);
    };
    assert_eq!(rules.len(), REFUSED_VALUES_SHOWN + 1);
    assert_eq!(rules.last().map(String::as_str), Some("…"));
}

#[test]
fn preview_preset_import_single_route_succeeds_with_empty_db() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "primary-bytes-b64": b64(SAMPLE_PRESET),
        "include-child-processes": false,
    });
    let review = exec.preview_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    // The coordinator's preview may succeed or fail depending on
    // empty-DB state — either way the wire shape must be a valid
    // review summary, not a malformed/precondition stub.
    assert!(!review.diff_summary.is_empty());
    assert!(!review.diff_summary.starts_with("malformed payload"));
}

/// Editing rules changes neither the default route nor the bindings, so a
/// stored additional default route with its bound adapter must not read as a
/// change of either.
#[test]
fn the_stored_policy_reaches_the_risk_scorer_unchanged() {
    let (exec, conn) = build_test_executor();
    let sid = nrr_storage::BASELINE_PRINCIPAL;
    {
        let guard = conn.lock().expect("lock");
        let repo = nrr_storage::route_bindings::RouteBindingsRepository::new(&guard);
        let mut policy = repo.load_for_sid(sid).expect("load");
        policy.secondary = Some(nrr_storage::RouteBindingRecord {
            stable_id: "win-adapter:vpn".into(),
            display_name: "vpn".into(),
            user_confirmed: true,
            known_stable_ids: Vec::new(),
        });
        policy.mode = nrr_storage::route_bindings::BehaviorMode::PreferSecondaryWhenAvailable;
        policy.leak_protection = nrr_domain::LeakProtection::Everything;
        repo.update_for_sid(sid, &policy, 0).expect("store");
    }

    let scored = exec
        .score_candidate_for_payload(r#"{"schema-version":1,"primary":[],"secondary":[]}"#, sid)
        .expect("scored");
    assert!(
        !scored.signals.iter().any(|s| matches!(
            s,
            RiskSignalDto::DefaultBehaviorChanged | RiskSignalDto::UnstableInterfaceBinding
        )),
        "a rules edit changed no policy, got {:?}",
        scored.signals
    );
}

/// A preview is a READ. Submitting a candidate to get a plan would write a
/// revision row on every press — rows the user would then find in their
/// pending list as edits they never made.
#[test]
fn a_preview_writes_no_revision_row() {
    let (exec, conn) = build_test_executor();
    let count = |conn: &Arc<Mutex<rusqlite::Connection>>| -> i64 {
        let guard = conn.lock().expect("lock");
        guard
            .query_row("SELECT COUNT(*) FROM revisions", [], |r| r.get(0))
            .expect("count")
    };
    assert_eq!(count(&conn), 0, "empty to start with");

    let payload = serde_json::json!({
        "primary-bytes-b64": b64(SAMPLE_PRESET),
        "include-child-processes": false,
    });
    for _ in 0..3 {
        let _ = exec.preview_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    }
    assert_eq!(count(&conn), 0, "a preview stores nothing");
}

#[test]
fn rules_preview_writes_no_candidate_revision() {
    let (exec, conn) = build_test_executor();
    let payload = serde_json::json!({
        "rules-json": build_rules_json_with_suffix("example.test"),
        "content-hash": "preview",
        "base-revision": "",
    });
    for _ in 0..3 {
        let _ = exec.preview_rules_update(&payload, "S-1-5-21-preview-owner");
    }
    let guard = conn.lock().expect("lock");
    let count: i64 = guard
        .query_row("SELECT COUNT(*) FROM revisions", [], |row| row.get(0))
        .expect("count");
    assert_eq!(count, 0, "rules previews must not persist candidates");
}

#[test]
fn execute_preset_import_round_trips_to_completed_outcome() {
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "primary-bytes-b64": b64(SAMPLE_PRESET),
        "secondary-bytes-b64": b64("--- Domains\nsecondary.example\n"),
        "include-child-processes": true,
        "correlation-id": "test-corr-1",
    });
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    // With the test coordinator's NoopRulesApplyDispatcher, activation
    // succeeds and we get Completed. The point of the test is that
    // the full assemble → submit → token → activate chain runs end
    // to end without any "not-implemented" / "malformed" surfaces.
    match outcome {
        MutationOutcome::Completed(payload) => {
            let s = payload.to_string();
            assert!(
                s.contains("revision") || s.contains("outcome"),
                "completed payload should mention revision/outcome; got {s}"
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

#[test]
fn execute_preset_import_identical_to_active_is_noop_success() {
    // Regression (field bug): re-importing content identical to the
    // active revision — or clearing rules that are already empty (the
    // full-reset path) — dedups in `submit_candidate` to the already-
    // ACTIVE revision. Activating it then failed with
    // `RevisionNotInExpectedStatus { actual: Active, expected: candidate }`.
    // The executor must now short-circuit to a Completed no-op instead.
    let (exec, _conn) = build_test_executor();
    let payload = serde_json::json!({
        "primary-bytes-b64": b64(SAMPLE_PRESET),
        "secondary-bytes-b64": b64("--- Domains\nsecondary.example\n"),
        "include-child-processes": false,
        "correlation-id": "noop-corr-1",
    });
    // First import activates the revision.
    assert!(matches!(
        exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL),
        MutationOutcome::Completed(_)
    ));
    // Second, identical import dedups to the now-active revision.
    let outcome = exec.execute_preset_import(&payload, nrr_storage::BASELINE_PRINCIPAL);
    match outcome {
        MutationOutcome::Completed(p) => {
            assert_eq!(
                p.get("outcome").and_then(|v| v.as_str()),
                Some("already-active"),
                "second identical import should report the already-active no-op; got {p}"
            );
        }
        other => panic!("expected Completed already-active no-op, got {other:?}"),
    }
}

#[test]
fn preset_import_single_route_preserves_active_other_route() {
    let (exec, conn) = build_test_executor();
    // Seed an active revision whose SECONDARY has a distinctive rule.
    let active_secondary = "--- Domains\nkeep-secondary-on-import.example\n";
    // To seed, we exercise the executor's primary+secondary import
    // path first — that lands a revision with both routes populated.
    let seed = serde_json::json!({
        "primary-bytes-b64": b64("--- Domains\nseed-primary.example\n"),
        "secondary-bytes-b64": b64(active_secondary),
        "include-child-processes": false,
        "correlation-id": "seed",
    });
    let seed_outcome = exec.execute_preset_import(&seed, nrr_storage::BASELINE_PRINCIPAL);
    assert!(matches!(seed_outcome, MutationOutcome::Completed(_)));

    // Now do a single-route Primary import: secondary should be
    // preserved from the seed revision.
    let new_primary = "--- Domains\nnew-primary.example\n";
    let single = serde_json::json!({
        "primary-bytes-b64": b64(new_primary),
        "include-child-processes": false,
        "correlation-id": "single",
    });
    let single_outcome = exec.execute_preset_import(&single, nrr_storage::BASELINE_PRINCIPAL);
    assert!(matches!(single_outcome, MutationOutcome::Completed(_)));

    // Read back the active revision; secondary rules must still
    // reference the seeded host.
    let guard = conn.lock().unwrap();
    let repo = nrr_storage::revisions::RevisionsRepository::new(&guard);
    let active = repo
        .get_active()
        .expect("query")
        .expect("active revision present");
    assert!(
        active
            .rules_json
            .contains("keep-secondary-on-import.example"),
        "secondary route was lost on single-route import; rules_json={}",
        active.rules_json
    );
    assert!(
        active.rules_json.contains("new-primary.example"),
        "primary route was not applied; rules_json={}",
        active.rules_json
    );
    // Old primary must be replaced.
    assert!(
        !active.rules_json.contains("seed-primary.example"),
        "old primary leaked into post-import revision; rules_json={}",
        active.rules_json
    );
}

/// Both write paths of a Linux service — a preset import and a rules edit the
/// GUI sends unvalidated — store application names as the process carries
/// them: no `.exe`, and the inactive `--- Windows` section left out.
#[test]
fn a_linux_service_stores_app_names_without_the_windows_suffix() {
    let (exec, conn) = build_test_executor();
    let exec = exec.with_host_platform(HostPlatform::Linux);
    let active_rules_json = || {
        let guard = conn.lock().unwrap();
        nrr_storage::revisions::RevisionsRepository::new(&guard)
            .get_active()
            .expect("query")
            .expect("active revision present")
            .rules_json
    };

    let preset = "--- Linux\nmessenger-desktop\nCodex*\n--- Windows\nbrowser\n";
    let import = serde_json::json!({
        "secondary-bytes-b64": b64(preset),
        "include-child-processes": false,
        "correlation-id": "linux-import",
    });
    assert!(matches!(
        exec.execute_preset_import(&import, nrr_storage::BASELINE_PRINCIPAL),
        MutationOutcome::Completed(_)
    ));
    let stored = active_rules_json();
    assert!(stored.contains("\"messenger-desktop\""), "{stored}");
    assert!(stored.contains("\"codex*\""), "{stored}");
    assert!(
        !stored.contains(".exe") && !stored.contains("browser"),
        "{stored}"
    );

    let mut dto = nrr_shared::rules_json::from_canonical_string(&stored).expect("stored parses");
    dto.secondary.push(nrr_shared::rules_json::RuleDto {
        id: "R-0009".into(),
        enabled: true,
        address_match: None,
        app_match: Some(nrr_shared::rules_json::AppMatchDto {
            pattern: nrr_shared::rules_json::AppPatternDto::Exact {
                value: "Signal-Desktop".into(),
            },
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_shared::rules_json::RuleAction::Route,
        origin: None,
    });
    let edit = serde_json::json!({
        "rules-json": nrr_shared::rules_json::to_canonical_string(&dto).expect("serialize"),
        "content-hash": "client-supplied",
        "correlation-id": "linux-edit",
    });
    assert!(matches!(
        exec.execute_rules_update(&edit, nrr_storage::BASELINE_PRINCIPAL),
        MutationOutcome::Completed(_)
    ));
    let stored = active_rules_json();
    assert!(stored.contains("\"signal-desktop\""), "{stored}");
    assert!(stored.contains("\"messenger-desktop\""), "{stored}");
    assert!(!stored.contains(".exe"), "{stored}");
}

// ── Administrative rules lock (defence in depth) ─────────────────────

#[test]
fn managed_policy_refuses_background_rule_writes_for_other_principals() {
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_storage::managed_policy::ManagedPolicyRepository;

    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    const OTHER: &str = "S-1-5-21-1-2-3-1002";
    let (exec, conn) = build_test_executor();
    let mut previous = rules_update_of(&gui_book("personal.example"));
    previous.issuer_sid = OTHER.to_owned();
    assert!(matches!(
        exec.execute(previous, OTHER),
        MutationOutcome::Completed(_)
    ));
    let managed = ManagedPolicyConfiguration::new(
        true,
        Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
    )
    .expect("configuration");
    {
        let guard = conn.lock().expect("state DB");
        let repo = ManagedPolicyRepository::new(&guard);
        let initial = repo.get().expect("initial mode");
        assert!(repo
            .compare_and_set(&initial, &managed, 1)
            .expect("enable managed mode"));
    }
    for (issuer, target, elevated) in [
        (OTHER, OTHER, false),
        (OTHER, OWNER, false),
        (OTHER, OWNER, true),
        (OWNER, OTHER, false),
        (OWNER, nrr_storage::BASELINE_PRINCIPAL, true),
    ] {
        let mut mutation = rules_update_of(&gui_book("new.example"));
        mutation.issuer_sid = issuer.to_owned();
        mutation.caller_is_elevated = elevated;
        let result = exec.execute(mutation, target);
        assert!(
            matches!(&result, MutationOutcome::Failed(error) if error.code == "rules-locked"),
            "{issuer} -> {target} (elevated={elevated}): {result:?}"
        );
    }
    let mut mutation = rules_update_of(&gui_book("owner.example"));
    mutation.issuer_sid = OWNER.to_owned();
    mutation.caller_is_elevated = false;
    assert!(matches!(
        exec.execute(mutation, OWNER),
        MutationOutcome::Completed(_)
    ));
    for kind in [
        MutationKind::PresetImport,
        MutationKind::RulesResetToBaseline,
    ] {
        let denied = exec.execute(
            StoredMutation {
                kind,
                payload: serde_json::json!({}),
                correlation_id: None,
                issuer_sid: OTHER.to_owned(),
                caller_is_elevated: false,
            },
            OTHER,
        );
        assert!(
            matches!(&denied, MutationOutcome::Failed(error) if error.code == "rules-locked"),
            "{denied:?}"
        );
    }
    assert!(
        matches!(exec.rollback(OTHER, None), MutationOutcome::Failed(error) if error.code == "rules-locked")
    );
    let mut erased = false;
    assert_eq!(
        exec.erase_every_users_rules(&mut || erased = true)
            .expect_err("managed history must stay")
            .code,
        "rules-locked"
    );
    assert!(!erased);
    let guard = conn.lock().expect("state DB");
    let repo = nrr_storage::revisions::RevisionsRepository::new(&guard);
    assert!(repo
        .get_active_for(OTHER)
        .expect("query")
        .expect("retained book")
        .rules_json
        .contains("personal.example"));
    assert!(repo.get_active_for(OWNER).expect("query").is_some());
}

#[test]
fn pending_managed_transition_stops_background_author_before_any_revision_write() {
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_transition::{
        BeginManagedPolicyTransition, ManagedPolicyTransitionRepository, ManagedTransitionManifest,
        ManagedTransitionSubject,
    };
    let subject = UserPrincipal::from_linux_uid(1001);
    let (exec, conn) = build_test_executor();
    {
        let guard = conn.lock().expect("DB lock");
        let current = ManagedPolicyRepository::new(&guard)
            .get()
            .expect("independent");
        let next = ManagedPolicyConfiguration::new(true, Some(subject.clone())).expect("mode");
        let manifest = ManagedTransitionManifest::new(
            "test-v1".into(),
            vec![ManagedTransitionSubject {
                principal: subject.clone(),
                previous_plan: vec![1],
                proposed_plan: vec![2],
            }],
        )
        .expect("manifest");
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&guard)
                .prepare(
                    &UserPrincipal::from_linux_uid(0),
                    &current,
                    &next,
                    &manifest,
                    1
                )
                .expect("pending transition"),
            BeginManagedPolicyTransition::Prepared(_)
        ));
    }
    let mut mutation = rules_update_of(&gui_book("during-transition.example"));
    mutation.issuer_sid = subject.as_stored().to_string();
    let outcome = exec.execute(mutation, subject.as_stored());
    assert!(
        matches!(&outcome, MutationOutcome::Failed(error) if error.code == "recovery-required"),
        "{outcome:?}"
    );
    let guard = conn.lock().expect("DB");
    let revisions = nrr_storage::revisions::RevisionsRepository::new(&guard);
    assert!(revisions
        .get_active_for(subject.as_stored())
        .expect("no active rules")
        .is_none());
    assert!(revisions
        .revision_counts()
        .expect("no candidates")
        .is_empty());
}

/// A durable request can become accepted only after the actual owner book is
/// committed through the existing mutation executor. A retry never authors it again.
#[test]
fn managed_request_approval_uses_normal_activation_and_is_idempotent() {
    use crate::managed_policy_request_decision::{
        ApprovalPermit, ManagedPolicyApprovalGate, ManagedRequestDecisionService,
    };
    use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
    use nrr_domain::managed_policy_request::{
        ManagedRequestAddress, ManagedRequestDraft, ManagedRequestManualReason,
        ManagedRequestReason, ManagedRequestStatus,
    };
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_request_decisions::{
        ManagedRequestApprovalDraft, ManagedRequestDecisionOutcome,
    };
    use nrr_storage::managed_policy_requests::{
        ManagedPolicyRequestsRepository, SubmitManagedRequestOutcome,
    };

    struct FixturePermit;
    impl ApprovalPermit for FixturePermit {}
    struct FixtureGate(bool);
    impl ManagedPolicyApprovalGate for FixtureGate {
        fn enter(
            &self,
            _: &ManagedPolicySnapshot,
        ) -> Result<Box<dyn ApprovalPermit + '_>, OperationError> {
            if self.0 {
                Ok(Box::new(FixturePermit))
            } else {
                Err(OperationError {
                    args: Default::default(),
                    code: "recovery-required".into(),
                    message: "fixture has no verified lifecycle".into(),
                })
            }
        }
    }
    struct FaultedExecutor {
        inner: Arc<ProductionMutationExecutor>,
        crash_after_commit: bool,
    }
    impl MutationExecutor for FaultedExecutor {
        fn preview(
            &self,
            kind: MutationKind,
            payload: &serde_json::Value,
            principal: &str,
        ) -> ReviewSummaryResponse {
            self.inner.preview(kind, payload, principal)
        }
        fn execute(&self, payload: StoredMutation, principal: &str) -> MutationOutcome {
            self.inner.execute(payload, principal)
        }
        fn execute_managed_approval(
            &self,
            payload: StoredMutation,
            principal: &str,
            expected: &ManagedPolicySnapshot,
        ) -> MutationOutcome {
            if self.crash_after_commit {
                assert!(matches!(
                    self.inner
                        .execute_managed_approval(payload, principal, expected),
                    MutationOutcome::Completed(_)
                ));
                panic!("lost process after activation commit, before inbox commit");
            }
            MutationOutcome::Failed(OperationError {
                args: Default::default(),
                code: "storage-failure".into(),
                message: "unknown activation result".into(),
            })
        }
        fn rollback(&self, principal: &str, target: Option<&str>) -> MutationOutcome {
            self.inner.rollback(principal, target)
        }
        fn rollback_target(
            &self,
            principal: &str,
            target: Option<&str>,
        ) -> Result<Option<RollbackTargetDto>, OperationError> {
            self.inner.rollback_target(principal, target)
        }
        fn safe_disable(
            &self,
            principal: &str,
            reason: &str,
            term: nrr_shared::ipc_payloads::SafeDisableTerm,
        ) -> MutationOutcome {
            self.inner.safe_disable(principal, reason, term)
        }
    }
    let (executor, state) = build_test_executor();
    let owner = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("owner");
    let applicant = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1002").expect("applicant");
    let mut previous = rules_update_of(&gui_book("retained.example"));
    previous.issuer_sid = owner.as_stored().to_owned();
    assert!(matches!(
        executor.execute(previous, owner.as_stored()),
        MutationOutcome::Completed(_)
    ));
    let address = ManagedRequestAddress::parse("reviewed.example").expect("host");
    let draft = ManagedRequestDraft::new(
        address.clone(),
        RouteRole::Secondary,
        ManagedRequestReason::Manual(ManagedRequestManualReason::AccessNeeded),
    )
    .expect("draft");
    let (expected, approval) = {
        let conn = state.lock().expect("state");
        let repo = ManagedPolicyRepository::new(&conn);
        let old = repo.get().expect("initial");
        let configured =
            ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("owner mode");
        assert!(repo
            .compare_and_set(&old, &configured, 1)
            .expect("test configure"));
        let expected = repo.get().expect("managed");
        let SubmitManagedRequestOutcome::Queued(request) =
            ManagedPolicyRequestsRepository::new(&conn)
                .submit(&applicant, &expected, &draft, 2)
                .expect("submit")
        else {
            panic!("queued request expected");
        };
        let reviewed_base =
            crate::production_rules_provider::base_revision_for(&conn, owner.as_stored())
                .expect("base");
        let approval = ManagedRequestApprovalDraft {
            request_id: request.id,
            reviewed_base,
            address,
            route: RouteRole::Secondary,
        };
        (expected, approval)
    };
    let executor = Arc::new(executor);
    let unavailable = ManagedRequestDecisionService::new(
        Arc::clone(&state),
        executor.clone(),
        Arc::new(FixtureGate(false)),
    );
    assert_eq!(
        unavailable
            .approve(&owner, &expected, &approval, 3)
            .expect_err("unverified lifecycle")
            .code,
        "recovery-required"
    );
    let service = ManagedRequestDecisionService::new(
        Arc::clone(&state),
        executor.clone(),
        Arc::new(FixtureGate(true)),
    );
    assert_eq!(
        service
            .approve_reviewed(
                &applicant,
                &expected,
                approval.request_id,
                &approval.reviewed_base,
                3
            )
            .expect("non-owner review"),
        ManagedRequestDecisionOutcome::StalePolicy
    );
    assert_eq!(
        service
            .approve_reviewed(&owner, &expected, i64::MAX, &approval.reviewed_base, 3)
            .expect("missing request"),
        ManagedRequestDecisionOutcome::NotFound
    );
    assert_eq!(
        service
            .approve_reviewed(&owner, &expected, approval.request_id, "stale", 3)
            .expect("stale review"),
        ManagedRequestDecisionOutcome::StaleBook
    );
    let result = service
        .approve_reviewed(
            &owner,
            &expected,
            approval.request_id,
            &approval.reviewed_base,
            4,
        )
        .expect("approval");
    let ManagedRequestDecisionOutcome::Decided(record) = &result else {
        panic!("expected committed decision, got {result:?}");
    };
    assert_eq!(record.status, ManagedRequestStatus::Accepted);
    let before = {
        let conn = state.lock().expect("state");
        let revisions = nrr_storage::revisions::RevisionsRepository::new(&conn);
        let active = revisions
            .get_active_for(owner.as_stored())
            .expect("read")
            .expect("active");
        assert!(active.rules_json.contains("retained.example"));
        assert!(active.rules_json.contains("reviewed.example"));
        assert!(active.correlation_id.starts_with("managed-request-"));
        assert!(revisions
            .get_active_for(applicant.as_stored())
            .expect("subject unchanged")
            .is_none());
        active.revision_id
    };
    let restarted = ManagedRequestDecisionService::new(
        Arc::clone(&state),
        executor.clone(),
        Arc::new(FixtureGate(true)),
    );
    assert_eq!(
        restarted
            .approve(&owner, &expected, &approval, 5)
            .expect("retry"),
        result
    );
    {
        let conn = state.lock().expect("state");
        assert_eq!(
            nrr_storage::revisions::RevisionsRepository::new(&conn)
                .get_active_for(owner.as_stored())
                .expect("read")
                .expect("active")
                .revision_id,
            before
        );
    }
    let new_request = |host: &str, now: i64| {
        let address = ManagedRequestAddress::parse(host).expect("host");
        let draft = ManagedRequestDraft::new(
            address.clone(),
            RouteRole::Secondary,
            ManagedRequestReason::Manual(ManagedRequestManualReason::AccessNeeded),
        )
        .expect("draft");
        let conn = state.lock().expect("state");
        let SubmitManagedRequestOutcome::Queued(request) =
            ManagedPolicyRequestsRepository::new(&conn)
                .submit(&applicant, &expected, &draft, now)
                .expect("submit")
        else {
            panic!("queued request expected");
        };
        ManagedRequestApprovalDraft {
            request_id: request.id,
            reviewed_base: crate::production_rules_provider::base_revision_for(
                &conn,
                owner.as_stored(),
            )
            .expect("base"),
            address,
            route: RouteRole::Secondary,
        }
    };
    let crash = new_request("committed-before-crash.example", 6);
    let faulted = ManagedRequestDecisionService::new(
        Arc::clone(&state),
        Arc::new(FaultedExecutor {
            inner: executor.clone(),
            crash_after_commit: true,
        }),
        Arc::new(FixtureGate(true)),
    );
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || faulted.approve(&owner, &expected, &crash, 7)
    ))
    .is_err());
    let after_crash = {
        let conn = state.lock().expect("state");
        nrr_storage::revisions::RevisionsRepository::new(&conn)
            .get_active_for(owner.as_stored())
            .expect("read")
            .expect("committed")
            .revision_id
    };
    let result = restarted
        .approve(&owner, &expected, &crash, 8)
        .expect("reconcile after restart");
    assert!(
        matches!(&result, ManagedRequestDecisionOutcome::Decided(record) if record.status == ManagedRequestStatus::Accepted),
        "{result:?}"
    );
    {
        let conn = state.lock().expect("state");
        assert_eq!(
            nrr_storage::revisions::RevisionsRepository::new(&conn)
                .get_active_for(owner.as_stored())
                .expect("read")
                .expect("active")
                .revision_id,
            after_crash
        );
    }

    let unknown = new_request("unknown-activation.example", 9);
    let faulted = ManagedRequestDecisionService::new(
        Arc::clone(&state),
        Arc::new(FaultedExecutor {
            inner: executor,
            crash_after_commit: false,
        }),
        Arc::new(FixtureGate(true)),
    );
    assert!(matches!(
        faulted.approve(&owner, &expected, &unknown, 10),
        Ok(ManagedRequestDecisionOutcome::InFlight(_))
    ));
    assert!(
        matches!(
            restarted.approve(&owner, &expected, &unknown, 11),
            Ok(ManagedRequestDecisionOutcome::InFlight(_))
        ),
        "an unknown failure may not re-author the approval"
    );
}

#[test]
fn managed_approval_writer_refuses_stale_appointment_even_if_owner_returns() {
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    let (executor, state) = build_test_executor();
    let owner = UserPrincipal::from_linux_uid(1000);
    let another = UserPrincipal::from_linux_uid(1001);
    let reviewed = {
        let conn = state.lock().expect("state");
        let repo = ManagedPolicyRepository::new(&conn);
        let initial = repo.get().expect("initial");
        let configured =
            ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("owner mode");
        assert!(repo
            .compare_and_set(&initial, &configured, 1)
            .expect("first appointment"));
        let reviewed = repo.get().expect("reviewed epoch");
        assert!(repo
            .compare_and_set(
                &reviewed,
                &ManagedPolicyConfiguration::new(true, Some(another)).expect("other mode"),
                2
            )
            .expect("other appointment"));
        let changed = repo.get().expect("other epoch");
        assert!(repo
            .compare_and_set(&changed, &configured, 3)
            .expect("owner returns"));
        reviewed
    };
    let mut stale = rules_update_of(&gui_book("stale-review.example"));
    stale.issuer_sid = owner.as_stored().to_string();
    let result = executor.execute_managed_approval(stale, owner.as_stored(), &reviewed);
    assert!(
        matches!(&result, MutationOutcome::Failed(error) if error.code == "rules-locked"),
        "{result:?}"
    );
    let conn = state.lock().expect("state");
    assert!(nrr_storage::revisions::RevisionsRepository::new(&conn)
        .revision_counts()
        .expect("no stale write")
        .is_empty());
}

/// The IPC handler refuses a locked user's submission first, so this test
/// exists for everything that does not pass a handler: the
/// companion-domain rule author, and any future in-process caller. If
/// only the handler enforced the lock, that path would quietly keep
/// writing rules an administrator had frozen.
#[test]
fn locked_machine_refuses_a_non_elevated_execute_at_the_executor() {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    const SID_A: &str = "S-1-5-21-9000-7";

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator(Arc::clone(&state_conn));

    let submission = |elevated: bool| StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: serde_json::json!({
            "rules-json": r#"{"v":"locked"}"#,
            "content-hash": "hash-locked",
        }),
        correlation_id: None,
        issuer_sid: SID_A.to_string(),
        caller_is_elevated: elevated,
    };

    let locked = ProductionMutationExecutor::new(Arc::clone(&coord))
        .with_stability_provider(crate::ipc_handlers::test_fakes::FakeRulesLock::locked());
    match locked.execute(submission(false), SID_A) {
        MutationOutcome::Failed(e) => assert_eq!(e.code, "rules-locked"),
        other => panic!("expected a rules-locked refusal, got {other:?}"),
    }
    assert!(
        coord.current_active_for(SID_A).unwrap().is_none(),
        "nothing may have been persisted for the restricted principal"
    );

    // The same submission from an elevated caller goes through.
    assert!(matches!(
        locked.execute(submission(true), SID_A),
        MutationOutcome::Completed(_)
    ));
    assert!(coord.current_active_for(SID_A).unwrap().is_some());
}

/// An unwired provider must not become an accidental lockout — the
/// degraded-boot path keeps behaving exactly as it did before the lock
/// existed.
#[test]
fn executor_without_a_stability_provider_leaves_the_gate_open() {
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    const SID_A: &str = "S-1-5-21-9000-8";

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let runner = SqliteMigrationRunner::for_state_db(conn);
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coord = build_test_coordinator(Arc::clone(&state_conn));
    let exec = ProductionMutationExecutor::new(Arc::clone(&coord));

    assert!(matches!(
        exec.execute(
            StoredMutation {
                kind: MutationKind::RulesUpdate,
                payload: serde_json::json!({
                    "rules-json": r#"{"v":"open"}"#,
                    "content-hash": "hash-open",
                }),
                correlation_id: None,
                issuer_sid: SID_A.to_string(),
                caller_is_elevated: false,
            },
            SID_A
        ),
        MutationOutcome::Completed(_)
    ));
}

// ── Tamper gate at the executor ──────────────────────────────────────

/// Any principal's rule book is empty: enough for the author to append to.
/// What is stored, read like production does, or an empty book before the first write.
struct StoredOrEmpty(crate::production_rules_provider::ProductionRulesProvider);

impl crate::per_sid_orchestrator::RulesProvider for StoredOrEmpty {
    fn active_rules(&self) -> Option<crate::per_sid_orchestrator::ActiveRulesSnapshot> {
        Some(crate::per_sid_orchestrator::ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook::default(),
        })
    }

    fn stored_rules_for(
        &self,
        principal: &str,
    ) -> Option<crate::per_sid_orchestrator::ActiveRulesSnapshot> {
        self.0
            .stored_rules_for(principal)
            .or_else(|| self.active_rules())
    }

    fn base_revision_for(&self, principal: &str) -> Option<String> {
        self.0.base_revision_for(principal)
    }
}

/// The tray's "route this blocked host" and companion-domain acceptance reach
/// the executor through the rule author, never through the IPC handler, so an
/// unacknowledged tamper or key-reset alert must stop them here.
#[test]
fn an_active_blocking_alert_refuses_auto_authored_rules_until_acknowledged() {
    use crate::auto_rules::{AuthoredMatchKind, AuthoredRule, AutoRuleAuthor};
    use crate::tamper_bootstrap::SECURITY_ALERT_GATE_CODE;
    use nrr_diagnostics::audit::alert::{InMemorySecurityAlertsRepository, SecurityAlert};
    use nrr_diagnostics::audit::kind::AuditEventKind;
    use nrr_shared::AutoRuleReason;
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    const SID_A: &str = "S-1-5-21-9000-9";

    let rule = |host: &str| AuthoredRule {
        route: RouteRole::Secondary,
        match_kind: AuthoredMatchKind::SuffixDomain,
        value: host.to_string(),
        anchor: host.to_string(),
    };
    for kind in [
        AuditEventKind::DbTamperDetected,
        AuditEventKind::KeyResetWithExistingData,
    ] {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().unwrap();
        let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
        let coord = build_test_coordinator(Arc::clone(&state_conn));
        let alerts: Arc<dyn SecurityAlertsRepository> =
            Arc::new(InMemorySecurityAlertsRepository::new());
        alerts
            .insert(&SecurityAlert {
                alert_id: "alt-1".into(),
                kind: kind.as_str().into(),
                state: SecurityAlertState::Active,
                raised_event_seq: 0,
                raised_file: "scan".into(),
                ack_event_seq: None,
                ack_file: None,
                resolved_event_seq: None,
                resolved_file: None,
                created_at: 1,
                updated_at: 1,
                reason_code: "r".into(),
            })
            .unwrap();
        let exec = ProductionMutationExecutor::new(Arc::clone(&coord))
            .with_alerts_repo(Arc::clone(&alerts));
        let author = crate::auto_rules::ProductionAutoRuleAuthor::new(
            Arc::new(StoredOrEmpty(
                crate::production_rules_provider::ProductionRulesProvider::new(Arc::clone(
                    &state_conn,
                )),
            )),
            Arc::new(exec) as Arc<dyn MutationExecutor>,
        );
        let now = SystemTime::now();

        let routed = author
            .author(
                SID_A,
                &AutoRuleReason::BlockNoticeRouted,
                &[rule("blocked.example")],
                now,
                "c-route",
            )
            .expect_err("route-blocked-host must be refused");
        assert_eq!(routed.code, SECURITY_ALERT_GATE_CODE, "{kind:?}");
        let accepted = author
            .author_with_outcome(
                SID_A,
                &AutoRuleReason::UserConfirmed,
                &[rule("cdn.example")],
                now,
                "c-accept",
            )
            .expect_err("companion acceptance must be refused");
        assert_eq!(accepted.code, SECURITY_ALERT_GATE_CODE, "{kind:?}");
        assert!(
            coord.current_active_for(SID_A).unwrap().is_none(),
            "no revision may be created while the alert is active ({kind:?})"
        );

        alerts
            .update_state("alt-1", SecurityAlertState::Acknowledged, 1, "ack", 2)
            .unwrap();
        assert_eq!(
            author
                .author(
                    SID_A,
                    &AutoRuleReason::BlockNoticeRouted,
                    &[rule("blocked.example")],
                    now,
                    "c-route-2",
                )
                .expect("route-blocked-host after acknowledgement"),
            1
        );
        let accepted = author
            .author_with_outcome(
                SID_A,
                &AutoRuleReason::UserConfirmed,
                &[rule("cdn.example")],
                now,
                "c-accept-2",
            )
            .expect("companion acceptance after acknowledgement");
        assert_eq!(accepted.authored, 1);
        let in_force = coord
            .current_active_for(SID_A)
            .unwrap()
            .expect("own rules")
            .rules_json;
        assert!(
            in_force.contains("blocked.example") && in_force.contains("cdn.example"),
            "the second rule never replaces the first: {in_force}"
        );
    }
}

/// A rollback writes rules too: an unacknowledged tamper alert holds it like
/// every other writer.
#[test]
fn an_active_blocking_alert_refuses_a_rollback() {
    use crate::tamper_bootstrap::SECURITY_ALERT_GATE_CODE;
    use nrr_diagnostics::audit::alert::{InMemorySecurityAlertsRepository, SecurityAlert};
    use nrr_diagnostics::audit::kind::AuditEventKind;

    let (exec, _conn) = build_test_executor();
    let alerts: Arc<dyn SecurityAlertsRepository> =
        Arc::new(InMemorySecurityAlertsRepository::new());
    alerts
        .insert(&SecurityAlert {
            alert_id: "alt-1".into(),
            kind: AuditEventKind::DbTamperDetected.as_str().into(),
            state: SecurityAlertState::Active,
            raised_event_seq: 0,
            raised_file: "scan".into(),
            ack_event_seq: None,
            ack_file: None,
            resolved_event_seq: None,
            resolved_file: None,
            created_at: 1,
            updated_at: 1,
            reason_code: "r".into(),
        })
        .unwrap();
    let exec = exec.with_alerts_repo(alerts);

    match exec.rollback(nrr_storage::BASELINE_PRINCIPAL, None) {
        MutationOutcome::Failed(e) => assert_eq!(e.code, SECURITY_ALERT_GATE_CODE),
        other => panic!("expected the tamper gate, got {other:?}"),
    }
}

/// A rollback puts stored rules back into force: they pass the content gates
/// an edit passes today, or a revision saved before a gate existed returns.
#[test]
fn a_rollback_to_rules_an_edit_would_refuse_is_refused() {
    const SID: &str = "S-1-5-21-1000-1000-1000-1002";
    let (exec, conn) = build_test_executor();
    let book = |comment: &str| {
        serde_json::json!({
            "schema-version": 1,
            "primary": [],
            "secondary": [{
                "id": "r-1",
                "enabled": true,
                "address-match": { "kind": "exact-fqdn", "value": "host.example" },
                "comment": comment,
                "action": "route",
            }],
        })
        .to_string()
    };
    seed_active_book(&exec, SID, book("old"));
    let old = exec
        .coordinator
        .current_active_for(SID)
        .unwrap()
        .expect("old")
        .revision_id;
    seed_active_book(&exec, SID, book("new"));
    conn.lock()
        .unwrap()
        .execute(
            "UPDATE revisions SET rules_json = ?1 WHERE revision_id = ?2",
            rusqlite::params![book("bell\u{7}"), old],
        )
        .unwrap();

    assert_eq!(
        refusal_code(exec.rollback(SID, None)),
        CONTROL_CHARACTER_CODE
    );
    let in_force = exec
        .coordinator
        .current_active_for(SID)
        .unwrap()
        .expect("active")
        .rules_json;
    assert!(in_force.contains("\"new\""), "{in_force}");
}

/// One rule with the given conditions, as a submitted `rules-update` payload.
fn shaped_rules_update(
    address: bool,
    app: bool,
    action: nrr_shared::rules_json::RuleAction,
    correlation: &str,
) -> serde_json::Value {
    use nrr_shared::rules_json::{
        to_canonical_string, AddressMatchDto, AppMatchDto, AppPatternDto, CanonicalRulesJsonV1,
        RuleDto, RULES_JSON_SCHEMA_VERSION,
    };
    let rules_json = to_canonical_string(&CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![],
        secondary: vec![RuleDto {
            id: "R-0001".into(),
            enabled: true,
            address_match: address.then(|| AddressMatchDto::ExactFqdn {
                value: "host.example".into(),
            }),
            app_match: app.then(|| AppMatchDto {
                pattern: AppPatternDto::Exact {
                    value: "app.exe".into(),
                },
                include_child_processes: false,
                override_requested: false,
            }),
            comment: String::new(),
            action,
            origin: None,
        }],
    })
    .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(rules_json.as_bytes());
    serde_json::json!({
        "rules-json": rules_json,
        "content-hash": format!("{:x}", hasher.finalize()),
        "correlation-id": correlation,
    })
}

/// Enforcement cannot limit an address to one application, so a revision
/// asking for it is refused at submission — for either action, before any row
/// is written, and the preview says the same.
#[test]
fn a_rule_naming_both_an_app_and_an_address_is_refused_at_submission() {
    use nrr_shared::rules_json::RuleAction as WireAction;
    let (exec, conn) = build_test_executor();
    for (action, slug) in [
        (WireAction::Route, "app-scoped-destination-route"),
        (WireAction::Block, "app-scoped-destination-block"),
    ] {
        let payload = shaped_rules_update(true, true, action.clone(), "corr-shape");
        match exec.execute_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL) {
            MutationOutcome::Failed(e) => {
                assert_eq!(e.code, "unsupported-rule-shape");
                assert!(e.message.contains("R-0001"), "{}", e.message);
                assert!(e.message.contains(slug), "{}", e.message);
            }
            other => panic!("{action:?}: expected a refusal, got {other:?}"),
        }
        let review = exec.preview_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL);
        assert!(
            review.diff_summary.contains(slug),
            "{}",
            review.diff_summary
        );
        assert_eq!(
            review.risk_signals,
            vec![RiskSignalDto::ChangeRefused {
                code: "unsupported-rule-shape".into(),
                args: Default::default(),
            }],
            "the refused preview must not read as an unchanged rule set"
        );
    }
    let rows: i64 = conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM revisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0, "a refused submission stores nothing");
}

/// Positive control: the shapes enforcement carries out still go through.
#[test]
fn address_only_and_app_only_rules_are_accepted() {
    use nrr_shared::rules_json::RuleAction as WireAction;
    for (address, app) in [(true, false), (false, true)] {
        for action in [WireAction::Route, WireAction::Block] {
            let (exec, _conn) = build_test_executor();
            let payload = shaped_rules_update(address, app, action.clone(), "corr-ok");
            assert!(
                matches!(
                    exec.execute_rules_update(&payload, nrr_storage::BASELINE_PRINCIPAL),
                    MutationOutcome::Completed(_)
                ),
                "address {address}, app {app}, {action:?} must be accepted"
            );
        }
    }
}

/// An old audit break is reported until an administrator restarts the chain;
/// the restart covers exactly the breaks it was shown, clears the status, and
/// names the administrator. A reader without the service's key still sees the
/// break: nothing but the key makes a restart count.
#[test]
fn an_administrator_restarts_a_broken_audit_chain_and_the_status_clears() {
    use crate::production_diagnostics::ProductionDiagnosticsFacade;
    use nrr_diagnostics::audit::alert::InMemorySecurityAlertsRepository;
    use nrr_diagnostics::audit::{
        ActorKind, AuditEventKind, AuditEventResult, AuditQueryFilter, AuditReader,
    };
    use nrr_diagnostics::facade::dto::DiagnosticsAudience;
    use nrr_diagnostics::facade::service::DiagnosticsFacade;
    use nrr_diagnostics::sink::AuditSink;
    use nrr_diagnostics::{AuditEventInput, AuditWriter, AuditWriterConfig};
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    const ADMIN: &str = "S-1-5-21-10-20-30-500";
    let dir = tempfile::tempdir().expect("temp");
    let audit_dir = dir.path().join("audit");
    let logs_dir = dir.path().join("logs");
    std::fs::create_dir_all(&logs_dir).expect("logs dir");
    for n in 0..3 {
        AuditWriter::open(AuditWriterConfig::new(&audit_dir))
            .append(AuditEventInput {
                event_id: format!("adt-{n}"),
                kind: AuditEventKind::RevisionActivated,
                created_at: 1_700_000_000_000,
                actor_kind: ActorKind::Service,
                actor_id_hash: None,
                revision_id: Some("rev-1".into()),
                risk_level: None,
                result: AuditEventResult::Success,
                reason_code: nrr_diagnostics::reason::review::APPROVED,
                payload_summary_json: None,
            })
            .expect("append");
    }
    let oldest = AuditReader::new(&audit_dir).list_files()[0].clone();
    let content = std::fs::read_to_string(&oldest).expect("read");
    std::fs::write(&oldest, content.replace("rev-1", "rev-9")).expect("tamper");

    let runner =
        SqliteMigrationRunner::for_state_db(rusqlite::Connection::open_in_memory().unwrap());
    runner.run_pending_migrations().unwrap();
    let state_conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let coordinator = build_test_coordinator_signed(state_conn, vec![0x5Cu8; 32]);
    let exec = ProductionMutationExecutor::new(Arc::clone(&coordinator)).with_audit_writer(
        Arc::new(AuditWriter::open(AuditWriterConfig::new(&audit_dir))),
    );
    let facade = |key| {
        ProductionDiagnosticsFacade::new(
            &logs_dir,
            &audit_dir,
            None,
            Arc::new(InMemorySecurityAlertsRepository::new()),
            None,
        )
        .with_chain_restart_key(key)
    };
    let chain_ok = |key| {
        facade(key)
            .get_status(&DiagnosticsAudience::Machine)
            .security_status
            .audit_chain_ok
    };
    assert!(
        !chain_ok(coordinator.audit_restart_key()),
        "positive control"
    );

    let preview = exec
        .audit_chain_preview(MutationKind::AuditChainRestart)
        .expect("preview");
    assert_eq!(preview.break_count, 1);
    assert_eq!(preview.breaks[0].kind, "hash-mismatch");
    let restart = |digest: &str| StoredMutation {
        kind: MutationKind::AuditChainRestart,
        payload: serde_json::json!({ "breaks-digest": digest }),
        correlation_id: None,
        issuer_sid: String::new(),
        caller_is_elevated: true,
    };
    match exec.execute(restart("not what was shown"), ADMIN) {
        MutationOutcome::Failed(e) => assert_eq!(e.code, "audit-chain-changed"),
        other => panic!("a stale digest restarts nothing: {other:?}"),
    }
    assert!(matches!(
        exec.execute(restart(&preview.breaks_digest), ADMIN),
        MutationOutcome::Completed(_)
    ));

    assert!(chain_ok(coordinator.audit_restart_key()));
    assert!(!chain_ok(None), "without the key the break still shows");
    let restarts = AuditReader::new(&audit_dir).scan(
        &AuditQueryFilter::new().kind("audit_chain_restarted"),
        &DiagnosticsAudience::Principal(ADMIN.into()),
    );
    assert_eq!(restarts.len(), 1, "the administrator's own record");
}

// ── Rule caps on the write path ─────────────────────────────────────────

fn book_json(user: usize, auto: usize) -> String {
    use nrr_shared::rules_json::{
        to_canonical_string, AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RuleOriginDto,
        RULES_JSON_SCHEMA_VERSION,
    };
    let rule = |id: String, value: String, origin: Option<RuleOriginDto>| RuleDto {
        id,
        enabled: true,
        address_match: Some(AddressMatchDto::ExactFqdn { value }),
        app_match: None,
        comment: String::new(),
        action: nrr_shared::rules_json::RuleAction::Route,
        origin,
    };
    let primary = (0..user)
        .map(|i| rule(format!("R-{i}"), format!("host{i}.example.com"), None))
        .collect();
    let secondary = (0..auto)
        .map(|i| {
            rule(
                format!("auto-{i}"),
                format!("cdn{i}.example.net"),
                Some(RuleOriginDto::auto(
                    nrr_shared::AutoRuleReason::SiteCompanion,
                    "example.com",
                    "2026-07-31",
                )),
            )
        })
        .collect();
    to_canonical_string(&CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary,
        secondary,
    })
    .unwrap()
}

/// Marking rules `auto` must not take a crafted payload past both caps: the
/// app's rules have a budget of their own on every write.
#[test]
fn a_rules_update_past_the_app_rule_budget_is_refused() {
    let (exec, _conn) = build_test_executor();
    let auto_cap = nrr_domain::auto_rule_budget::MAX_AUTO_RULES;
    let payload = |body: String| {
        serde_json::json!({
            "rules-json": body,
            "content-hash": "h-cap",
        })
    };
    let update = |body: String| StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: payload(body),
        correlation_id: None,
        issuer_sid: String::new(),
        caller_is_elevated: false,
    };

    let over = book_json(10, auto_cap + 1);
    let preview = exec.preview(
        MutationKind::RulesUpdate,
        &payload(over.clone()),
        nrr_storage::BASELINE_PRINCIPAL,
    );
    assert!(
        preview
            .risk_signals
            .contains(&RiskSignalDto::ChangeRefused {
                code: "auto-rule-cap-exceeded".into(),
                args: Default::default(),
            }),
        "{:?}",
        preview.risk_signals
    );
    match exec.execute(update(over), nrr_storage::BASELINE_PRINCIPAL) {
        MutationOutcome::Failed(e) => {
            assert_eq!(e.code, "auto-rule-cap-exceeded");
            assert!(
                e.message.contains(&(auto_cap + 1).to_string()),
                "{}",
                e.message
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }

    let at_budget = exec.execute(
        update(book_json(10, auto_cap)),
        nrr_storage::BASELINE_PRINCIPAL,
    );
    assert!(
        matches!(at_budget, MutationOutcome::Completed(_)),
        "{at_budget:?}"
    );
}

/// Stores `rules_json` as `principal`'s active book past the executor's write
/// cap, the way a book saved before the app's budget existed got there.
fn seed_active_book(exec: &ProductionMutationExecutor, principal: &str, rules_json: String) {
    let mut hasher = Sha256::new();
    hasher.update(rules_json.as_bytes());
    let id = exec
        .coordinator
        .submit_candidate(CandidateSubmission {
            principal: principal.to_string(),
            rules_json,
            content_hash: format!("{:x}", hasher.finalize()),
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "seed".into(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect("seed submit");
    let token = exec
        .coordinator
        .issue_confirmation_token(&id, COORDINATOR_TOKEN_TTL_SECS)
        .expect("seed token");
    exec.coordinator
        .activate(&id, &token, "seed")
        .expect("seed activate");
}

fn rules_update(body: String) -> StoredMutation {
    StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: serde_json::json!({ "rules-json": body, "content-hash": "h-cap" }),
        correlation_id: None,
        issuer_sid: String::new(),
        caller_is_elevated: false,
    }
}

/// `stored` as a client that read the rules first sends it: built on the
/// rules in force for `principal`.
fn read_first(
    exec: &ProductionMutationExecutor,
    principal: &str,
    mut stored: StoredMutation,
) -> StoredMutation {
    let base = exec.coordinator.base_revision_for(principal).expect("base");
    stored.payload[nrr_shared::ipc_payloads::BASE_REVISION_KEY] = serde_json::Value::from(base);
    stored
}

fn refusal_code(outcome: MutationOutcome) -> String {
    match outcome {
        MutationOutcome::Failed(e) => e.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A book saved before the app's budget stays editable: the user's own edit
/// goes through, and so does dropping app rules, but the app's share cannot
/// grow past what the book already held.
#[test]
fn a_book_past_the_app_budget_stays_editable_but_cannot_grow() {
    const SID: &str = "S-1-5-21-1000-1000-1000-1001";
    let (exec, _conn) = build_test_executor();
    seed_active_book(&exec, SID, book_json(10, 2_500));

    let own_edit = exec.execute(
        read_first(&exec, SID, rules_update(book_json(11, 2_500))),
        SID,
    );
    assert!(
        matches!(own_edit, MutationOutcome::Completed(_)),
        "{own_edit:?}"
    );
    assert_eq!(
        refusal_code(exec.execute(
            read_first(&exec, SID, rules_update(book_json(11, 2_501))),
            SID
        )),
        "auto-rule-cap-exceeded"
    );
    let preview = exec.preview(
        MutationKind::RulesUpdate,
        &rules_update(book_json(11, 2_501)).payload,
        SID,
    );
    assert!(
        preview
            .risk_signals
            .contains(&RiskSignalDto::ChangeRefused {
                code: "auto-rule-cap-exceeded".into(),
                args: Default::default(),
            }),
        "{:?}",
        preview.risk_signals
    );

    let shrunk = exec.execute(
        read_first(&exec, SID, rules_update(book_json(11, 2_400))),
        SID,
    );
    assert!(
        matches!(shrunk, MutationOutcome::Completed(_)),
        "{shrunk:?}"
    );
    assert_eq!(
        refusal_code(exec.execute(
            read_first(&exec, SID, rules_update(book_json(11, 2_450))),
            SID
        )),
        "auto-rule-cap-exceeded",
        "the allowance follows the book down, never back up"
    );
}

/// Under the budget, the budget is the ceiling — however close the book was.
#[test]
fn a_book_under_the_app_budget_cannot_cross_it() {
    const SID: &str = "S-1-5-21-1000-1000-1000-1002";
    let (exec, _conn) = build_test_executor();
    seed_active_book(&exec, SID, book_json(10, 1_999));
    assert_eq!(
        refusal_code(exec.execute(
            read_first(&exec, SID, rules_update(book_json(10, 2_001))),
            SID
        )),
        "auto-rule-cap-exceeded"
    );
}

/// The allowance is the caller's own book's: another user's pre-budget book
/// lends nothing.
#[test]
fn another_users_large_book_lends_no_allowance() {
    const OWNER: &str = "S-1-5-21-1000-1000-1000-1003";
    const OTHER: &str = "S-1-5-21-1000-1000-1000-1004";
    let (exec, _conn) = build_test_executor();
    seed_active_book(&exec, OWNER, book_json(10, 2_500));
    seed_active_book(&exec, OTHER, book_json(10, 5));
    assert_eq!(
        refusal_code(exec.execute(
            read_first(&exec, OTHER, rules_update(book_json(10, 2_500))),
            OTHER
        )),
        "auto-rule-cap-exceeded"
    );
}

/// An export of a pre-budget book imports back into that book; the user's
/// own cap still holds on the same path.
#[test]
fn an_exported_pre_budget_book_imports_back() {
    const SID: &str = "S-1-5-21-1000-1000-1000-1005";
    let (exec, _conn) = build_test_executor();
    seed_active_book(&exec, SID, book_json(10, 2_500));
    let file = |user: usize, auto: usize| {
        let mut text = String::from("--- Domains\n");
        for i in 0..user {
            text.push_str(&format!("host{i}.example.com\n"));
        }
        text.push_str("--- Auto\n");
        for i in 0..auto {
            text.push_str(&format!(
                "cdn{i}.example.net  # auto:site-companion anchor:example.com added:2026-07-31\n"
            ));
        }
        text
    };
    let import = |text: String| {
        serde_json::json!({
            "secondary-bytes-b64": b64(&text),
            "include-child-processes": false,
        })
    };
    let back = exec.execute_preset_import(&import(file(0, 2_500)), SID);
    assert!(matches!(back, MutationOutcome::Completed(_)), "{back:?}");
    assert_eq!(
        refusal_code(exec.execute_preset_import(&import(file(0, 2_501)), SID)),
        "auto-rule-cap-exceeded"
    );
}

/// The review names the channel a rules change came through, in the words its
/// revision will record; a kind with no channel keeps the service's own label.
#[test]
fn the_review_names_where_a_rules_change_came_from() {
    let (exec, _conn) = build_test_executor();
    let sid = nrr_storage::BASELINE_PRINCIPAL;
    let edit = exec.preview(
        MutationKind::RulesUpdate,
        &serde_json::json!({ "rules-json": "{}", "content-hash": "h" }),
        sid,
    );
    assert_eq!(edit.provenance, RulesRevisionSource::GuiRulesEdit.as_slug());
    let import = exec.preview(
        MutationKind::PresetImport,
        &serde_json::json!({
            "primary-bytes-b64": b64(SAMPLE_PRESET),
            "include-child-processes": false,
        }),
        sid,
    );
    assert_eq!(
        import.provenance,
        RulesRevisionSource::PresetImport.as_slug()
    );
    let reset = exec.preview(
        MutationKind::RulesResetToBaseline,
        &serde_json::json!({}),
        sid,
    );
    assert_eq!(reset.provenance, "service");
}

// ── Rules of an unknown kind, network screening ─────────────────────────

/// A book a newer build wrote: one rule this build reads, one it cannot.
fn book_with_unknown_kind(known_value: &str) -> String {
    serde_json::json!({
        "schema-version": 3,
        "primary": [
            {
                "id": "r-known",
                "enabled": true,
                "address-match": { "kind": "exact-fqdn", "value": known_value },
                "comment": "",
                "action": "route",
            },
            {
                "id": "r-future",
                "enabled": true,
                "address-match": { "kind": "port-span", "from": 8000, "to": 8100 },
                "comment": "",
                "action": "route",
            },
        ],
        "secondary": [],
    })
    .to_string()
}

/// A revision a newer build wrote: stored through the coordinator in canonical
/// bytes, as that build would, since a client of this one may not send it.
fn seed_from_a_newer_build(exec: &ProductionMutationExecutor, principal: &str, rules_json: &str) {
    let dto = nrr_shared::rules_json::from_canonical_string(rules_json).expect("book");
    let content = rules_json_codec::decode(dto, HostPlatform::compiled()).expect("decodes");
    let canonical =
        nrr_shared::rules_json::to_canonical_string(&rules_json_codec::encode(&content))
            .expect("encodes");
    seed_active_book(exec, principal, canonical);
}

fn rules_update_of(rules_json: &str) -> StoredMutation {
    StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: serde_json::json!({
            "rules-json": rules_json,
            "content-hash": "client-supplied",
        }),
        correlation_id: None,
        issuer_sid: String::new(),
        caller_is_elevated: false,
    }
}

fn active_rules_json(conn: &Arc<std::sync::Mutex<rusqlite::Connection>>) -> String {
    let g = conn.lock().unwrap();
    nrr_storage::revisions::RevisionsRepository::new(&g)
        .get_active()
        .unwrap()
        .expect("an active revision")
        .rules_json
}

/// What the GUI submits after an edit: the rules it was shown, which never
/// include a kind this build cannot read.
fn gui_book(value: &str) -> String {
    serde_json::json!({
        "schema-version": 1,
        "primary": [{
            "id": "r-known",
            "enabled": true,
            "address-match": { "kind": "exact-fqdn", "value": value },
            "comment": "",
            "action": "route",
        }],
        "secondary": [],
    })
    .to_string()
}

#[test]
fn an_edit_keeps_the_rules_of_a_kind_this_build_cannot_read() {
    let (exec, conn) = build_test_executor();
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    seed_from_a_newer_build(&exec, baseline, &book_with_unknown_kind("a.example"));

    let outcome = exec.execute(rules_update_of(&gui_book("b.example")), baseline);

    assert!(
        matches!(outcome, MutationOutcome::Completed(_)),
        "{outcome:?}"
    );
    let active = active_rules_json(&conn);
    assert!(active.contains("b.example"), "the edit landed: {active}");
    assert!(!active.contains("a.example"));
    assert!(
        active.contains("r-future"),
        "the unknown rule was kept: {active}"
    );
    assert!(active.contains("port-span"));
}

#[test]
fn resubmitting_the_shown_book_is_a_no_op_not_a_deletion() {
    let (exec, conn) = build_test_executor();
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    seed_from_a_newer_build(&exec, baseline, &book_with_unknown_kind("a.example"));
    let before = active_rules_json(&conn);

    let outcome = exec.execute(rules_update_of(&gui_book("a.example")), baseline);

    assert!(
        matches!(&outcome, MutationOutcome::Completed(v) if v["outcome"] == "already-active"),
        "{outcome:?}"
    );
    assert_eq!(active_rules_json(&conn), before);
}

#[test]
fn a_preset_import_keeps_the_rules_of_a_kind_this_build_cannot_read() {
    let (exec, conn) = build_test_executor();
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    seed_from_a_newer_build(&exec, baseline, &book_with_unknown_kind("a.example"));
    let payload = serde_json::json!({
        "primary-bytes-b64": b64("--- Domains\nimported.example\n"),
        "secondary-bytes-b64": b64("--- Domains\nother.example\n"),
        "include-child-processes": false,
    });

    let outcome = exec.execute_preset_import(&payload, baseline);

    assert!(
        matches!(outcome, MutationOutcome::Completed(_)),
        "{outcome:?}"
    );
    let active = active_rules_json(&conn);
    assert!(active.contains("imported.example"), "{active}");
    assert!(active.contains("r-future"), "{active}");
}

/// The hashes the import and the carry-forward re-spell are the same
/// fixed-width lowercase hex of the stored bytes as every other writer's;
/// `the_content_hash_is_pinned` pins the digest itself.
#[test]
fn every_rewriting_path_stores_the_same_hash_spelling() {
    let per_byte_hex = |bytes: &[u8]| -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let active = |conn: &Arc<std::sync::Mutex<rusqlite::Connection>>| {
        let g = conn.lock().unwrap();
        let record = nrr_storage::revisions::RevisionsRepository::new(&g)
            .get_active()
            .unwrap()
            .expect("an active revision");
        (record.rules_json, record.content_hash)
    };
    let baseline = nrr_storage::BASELINE_PRINCIPAL;

    let (exec, conn) = build_test_executor();
    seed_from_a_newer_build(&exec, baseline, &book_with_unknown_kind("a.example"));
    let carried = exec.execute(rules_update_of(&gui_book("b.example")), baseline);
    assert!(
        matches!(carried, MutationOutcome::Completed(_)),
        "{carried:?}"
    );
    let (json, hash) = active(&conn);
    assert!(json.contains("r-future"), "carried forward: {json}");
    assert_eq!(hash, per_byte_hex(json.as_bytes()));

    let imported = exec.execute_preset_import(
        &serde_json::json!({
            "primary-bytes-b64": b64("--- Domains\nimported.example\n"),
            "include-child-processes": false,
        }),
        baseline,
    );
    assert!(
        matches!(imported, MutationOutcome::Completed(_)),
        "{imported:?}"
    );
    let (json, hash) = active(&conn);
    assert!(json.contains("imported.example"), "{json}");
    assert_eq!(hash, per_byte_hex(json.as_bytes()));
}

#[test]
fn carrying_forward_never_duplicates_an_id_the_submission_holds() {
    let decode = |json: &str| {
        rules_json_codec::decode(
            nrr_shared::rules_json::from_canonical_string(json).unwrap(),
            HostPlatform::Windows,
        )
        .unwrap()
    };
    let carried = decode(&book_with_unknown_kind("a.example")).unrecognized;
    let mut fresh = decode(&gui_book("b.example"));
    assert_eq!(carry_forward(&mut fresh, &carried), 1);
    assert_eq!(fresh.unrecognized.primary.len(), 1);
    // A second pass adds nothing.
    assert_eq!(carry_forward(&mut fresh, &carried), 0);
    // An id the submission reuses is the submission's.
    let mut reuses_id = decode(&gui_book("c.example").replace("r-known", "r-future"));
    assert_eq!(carry_forward(&mut reuses_id, &carried), 0);
    assert!(reuses_id.unrecognized.is_empty());
}

/// The production screen over a machine attached to `192.168.1.0/24` with
/// the tunnel server at `203.0.113.7`, and the default fake-IP pool.
fn machine_screen() -> Arc<dyn NetworkRuleScreen> {
    use crate::network_rule_screen::ProductionNetworkScreen;
    use crate::route_codegen::network_routes::NetworkRouteFacts;
    Arc::new(ProductionNetworkScreen::new(
        Arc::new(|_| NetworkRouteFacts {
            local_networks: vec![nrr_shared::ip_block::IpBlock::parse("192.168.1.0/24").unwrap()],
            tunnel_servers: vec!["203.0.113.7".parse().unwrap()],
            ..NetworkRouteFacts::default()
        }),
        Some(nrr_platform_api::fake_ip::FakeIpPoolConfig::default()),
    ))
}

fn network_book(networks: &[&str]) -> String {
    let rules: Vec<serde_json::Value> = networks
        .iter()
        .enumerate()
        .map(|(i, network)| {
            let address = match network.split_once('-') {
                Some((first, last)) => {
                    serde_json::json!({ "kind": "ip-range", "first": first, "last": last })
                }
                None => serde_json::json!({ "kind": "subnet", "network": network }),
            };
            serde_json::json!({
                "id": format!("n-{i}"),
                "enabled": true,
                "address-match": address,
                "comment": "",
                "action": "route",
            })
        })
        .collect();
    serde_json::json!({ "schema-version": 2, "primary": [], "secondary": rules }).to_string()
}

fn refused_with(summary: &ReviewSummaryResponse, code: &str) -> bool {
    summary
        .risk_signals
        .iter()
        .any(|s| matches!(s, RiskSignalDto::ChangeRefused { code: c, .. } if c == code))
}

#[test]
fn a_network_over_the_pool_or_a_link_is_refused_with_its_own_code() {
    let (exec, _conn) = build_test_executor();
    let exec = exec.with_network_screen(machine_screen());
    let principal = "S-1-5-21-net";

    let over_pool = network_book(&["198.18.0.0/16"]);
    let error = exec
        .network_refusal(&over_pool, principal)
        .expect("refused");
    assert_eq!(error.code, NETWORK_COVERS_FAKE_IP_POOL_CODE);
    assert!(error.message.contains("198.18.0.0/16"), "{}", error.message);
    assert_eq!(error.args["rule"], "n-0");
    assert_eq!(error.args["network"], "198.18.0.0/16");
    assert_eq!(error.args["covers-kind"], "fake-ip-pool");
    assert!(!error.args.contains_key("covers"));

    // A range is screened block by block.
    let over_link = network_book(&["192.168.1.200-192.168.1.210"]);
    let error = exec
        .network_refusal(&over_link, principal)
        .expect("refused");
    assert_eq!(error.code, NETWORK_COVERS_LINK_CODE);
    assert!(
        error.message.contains("192.168.1.200-192.168.1.210"),
        "{}",
        error.message
    );

    let preview = exec.preview(
        MutationKind::RulesUpdate,
        &rules_update_of(&over_link).payload,
        principal,
    );
    assert!(
        refused_with(&preview, NETWORK_COVERS_LINK_CODE),
        "{preview:?}"
    );
    assert!(
        preview.risk_signals.iter().any(|s| matches!(
            s,
            RiskSignalDto::ChangeRefused { args, .. }
                if args.get("covers-kind").map(String::as_str) == Some("local-network")
                    && args.get("network").map(String::as_str)
                        == Some("192.168.1.200-192.168.1.210")
        )),
        "the preview names the network and what it covers: {preview:?}"
    );

    let over_lan = network_book(&["192.168.0.0/16"]);
    let error = exec.network_refusal(&over_lan, principal).expect("refused");
    assert_eq!(error.code, NETWORK_COVERS_LINK_CODE);
    assert!(
        error.message.contains("192.168.1.0/24"),
        "{}",
        error.message
    );
    assert_eq!(error.args["covers-kind"], "local-network");
    assert_eq!(error.args["covers"], "192.168.1.0/24");

    let over_server = network_book(&["203.0.113.0/24"]);
    let error = exec
        .network_refusal(&over_server, principal)
        .expect("refused");
    assert_eq!(error.code, NETWORK_COVERS_LINK_CODE);
    assert!(error.message.contains("203.0.113.7"), "{}", error.message);
    assert_eq!(error.args["covers-kind"], "tunnel-server");
    assert_eq!(error.args["covers"], "203.0.113.7");
    assert_eq!(error.args["network"], "203.0.113.0/24");

    // Positive control: a network clear of both is accepted.
    assert!(exec
        .network_refusal(&network_book(&["198.51.100.0/24"]), principal)
        .is_none());
}

/// The toast reads the refusal from the progress push, not from the operation
/// status, so the push must name the network too.
#[test]
fn a_refused_network_reaches_the_progress_event_with_its_args() {
    const SID: &str = "S-1-5-21-9000-1";
    let (exec, _conn) = build_test_executor();
    let bus = Arc::new(EventBus::new());
    let exec = exec
        .with_network_screen(machine_screen())
        .with_event_bus(Arc::clone(&bus));
    let sub = bus.subscribe_as("gui".into(), Some(SID.into()), None);
    let mut stored = rules_update_of(&network_book(&["203.0.113.0/24"]));
    stored.correlation_id = Some("corr-net".into());
    stored.issuer_sid = SID.to_string();
    stored.caller_is_elevated = true;

    let outcome = exec.execute(stored, SID);
    assert!(
        matches!(&outcome, MutationOutcome::Failed(e) if e.code == NETWORK_COVERS_LINK_CODE),
        "{outcome:?}"
    );
    let failed = bus
        .peek_pending_for(&sub.subscription_id, 64)
        .into_iter()
        .find_map(|e| match e.event {
            StatusUpdateEvent::MutationProgress {
                phase,
                error_code,
                error_args,
                ..
            } if phase == "failed" => Some((error_code, error_args)),
            _ => None,
        })
        .expect("a failed progress event");
    assert_eq!(failed.0.as_deref(), Some(NETWORK_COVERS_LINK_CODE));
    assert_eq!(failed.1["network"], "203.0.113.0/24");
    assert_eq!(failed.1["covers-kind"], "tunnel-server");
    assert_eq!(failed.1["covers"], "203.0.113.7");
}

#[test]
fn without_a_screen_networks_pass_on_their_values_alone() {
    let (exec, _conn) = build_test_executor();
    assert!(exec
        .network_refusal(&network_book(&["198.18.0.0/16"]), "S-1-5-21-net")
        .is_none());
}

#[test]
fn a_network_the_book_in_force_holds_is_not_judged_again() {
    // Built directly: what counts as new is `new_networks`' decision alone.
    let book = |nets: &[&str]| {
        decode_rule_book(&network_book(nets), HostPlatform::Windows).expect("network book")
    };
    // Saved before the machine moved onto this LAN: it stays editable.
    let in_force = book(&["192.168.0.0/16"]);

    assert!(
        super::unrecognized::new_networks(&book(&["192.168.0.0/16"]), Some(&in_force)).is_empty()
    );
    // A different network over the same LAN is new and is judged.
    assert_eq!(
        super::unrecognized::new_networks(&book(&["192.168.1.0/25"]), Some(&in_force)).len(),
        1
    );
    // With nothing in force every network is new.
    assert_eq!(
        super::unrecognized::new_networks(&book(&["192.168.0.0/16"]), None).len(),
        1
    );
}

#[test]
fn enabling_a_held_network_or_moving_it_to_the_other_route_is_judged() {
    // One network rule `n-0`, placed on a route and switched on or off.
    let book = |secondary: bool, enabled: bool| {
        let rule = serde_json::json!({
            "id": "n-0",
            "enabled": enabled,
            "address-match": { "kind": "subnet", "network": "203.0.113.0/24" },
            "comment": "",
            "action": "route",
        });
        let (primary, other) = if secondary {
            (vec![], vec![rule])
        } else {
            (vec![rule], vec![])
        };
        let json = serde_json::json!({
            "schema-version": 2, "primary": primary, "secondary": other,
        });
        decode_rule_book(&json.to_string(), HostPlatform::Windows).expect("network book")
    };
    fn new(
        incoming: &nrr_domain::canonical::CanonicalRuleBook,
        in_force: &nrr_domain::canonical::CanonicalRuleBook,
    ) -> usize {
        super::unrecognized::new_networks(incoming, Some(in_force)).len()
    }

    // Positive control: unchanged and still enforced, not judged again.
    assert_eq!(new(&book(true, true), &book(true, true)), 0);
    // Saved disabled, then enabled: newly enforced.
    assert_eq!(new(&book(true, true), &book(true, false)), 1);
    // Enforced on the main route, moved to the additional one.
    assert_eq!(new(&book(true, true), &book(false, true)), 1);
    // Disabled in the submission: nothing to screen.
    assert_eq!(new(&book(true, false), &book(false, false)), 0);
}

fn two_route_book(primary: &str, secondary: &str, extra: &str) -> String {
    let rule = |id: &str, network: &str| {
        serde_json::json!({
            "id": id, "enabled": true,
            "address-match": { "kind": "subnet", "network": network },
        })
    };
    let mut secondary_rules = vec![rule("r-s", secondary)];
    if !extra.is_empty() {
        secondary_rules.push(serde_json::json!({
            "id": "r-x", "enabled": true,
            "address-match": { "kind": "exact-fqdn", "value": extra },
        }));
    }
    serde_json::json!({
        "schema-version": 2,
        "primary": [rule("r-p", primary)],
        "secondary": secondary_rules,
    })
    .to_string()
}

/// One network on both routes is a tie the product refuses, in the preview
/// and on save, naming the network. A book in force that already held one
/// stays editable: the refusal is for a new tie, not a lock on old data.
#[test]
fn a_network_on_both_routes_is_refused_unless_the_book_in_force_held_it() {
    let (exec, _conn) = build_test_executor();
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    let tie = two_route_book("10.0.0.0/24", "10.0.0.0/24", "");

    let refused = exec.execute(rules_update(tie.clone()), baseline);
    match refused {
        MutationOutcome::Failed(e) => {
            assert_eq!(e.code, "network-on-both-routes");
            assert_eq!(
                e.args.get("network").map(String::as_str),
                Some("10.0.0.0/24")
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let review = exec.preview_rules_update(
        &serde_json::json!({ "rules-json": tie.clone(), "content-hash": "h" }),
        baseline,
    );
    assert!(
        review.diff_summary.contains("10.0.0.0/24"),
        "{}",
        review.diff_summary
    );

    // Positive control: two different networks go through.
    assert!(matches!(
        exec.execute(
            rules_update(two_route_book("10.0.0.0/24", "10.0.1.0/24", "")),
            baseline
        ),
        MutationOutcome::Completed(_)
    ));

    // Saved before the refusal existed: stored as it was, past today's gate.
    let (exec, conn) = build_test_executor();
    conn.lock()
        .expect("db")
        .execute(
            "INSERT INTO revisions (
                principal, revision_id, content_hash, rules_json, status, source,
                correlation_id, created_at, activated_at
             ) VALUES (?1, 'rev-tie', 'h-tie', ?2, 'active', 'gui-rules-edit', 'c', 1, 1)",
            rusqlite::params![baseline, tie],
        )
        .expect("insert");
    assert!(matches!(
        exec.execute(
            rules_update(two_route_book(
                "10.0.0.0/24",
                "10.0.0.0/24",
                "added.example"
            )),
            baseline
        ),
        MutationOutcome::Completed(_)
    ));
}

/// One program folder in the same form on both routes is refused like one
/// network on both routes, in the preview and on save; another form of the
/// folder is a narrower or wider rule and goes through.
#[test]
fn a_folder_on_both_routes_is_refused_like_a_network() {
    let (exec, _conn) = build_test_executor();
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    let (tree, only) = if cfg!(windows) {
        (r"C:\Apps\Tool\*", r"C:\Apps\Tool\")
    } else {
        ("/opt/tool/*", "/opt/tool/")
    };
    let book = |primary: &str, secondary: &str| {
        let rule = |id: &str, path: &str| {
            serde_json::json!({
                "id": id, "enabled": true,
                "app-match": {
                    "pattern": { "kind": "path", "value": path },
                    "include-child-processes": false,
                },
            })
        };
        serde_json::json!({
            "schema-version": 5,
            "primary": [rule("r-p", primary)],
            "secondary": [rule("r-s", secondary)],
        })
        .to_string()
    };
    let tie = book(tree, tree);
    match exec.execute(rules_update(tie.clone()), baseline) {
        MutationOutcome::Failed(e) => {
            assert_eq!(e.code, "folder-on-both-routes");
            assert!(e.args.contains_key("folder"), "{:?}", e.args);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let review = exec.preview_rules_update(
        &serde_json::json!({ "rules-json": tie, "content-hash": "h" }),
        baseline,
    );
    assert!(
        review.diff_summary.to_lowercase().contains("tool"),
        "{}",
        review.diff_summary
    );
    assert!(matches!(
        exec.execute(rules_update(book(tree, only)), baseline),
        MutationOutcome::Completed(_)
    ));
}

// ── A user still on the baseline ────────────────────────────────────────

const UNDIVERGED: &str = "S-1-5-21-1-2-3-1001";

fn book_of(primary: &[&str], secondary: &[&str]) -> String {
    let rules = |set: &str, values: &[&str]| -> Vec<serde_json::Value> {
        values
            .iter()
            .enumerate()
            .map(|(i, value)| {
                serde_json::json!({
                    "id": format!("r-{set}-{i}"),
                    "enabled": true,
                    "address-match": { "kind": "exact-fqdn", "value": value },
                    "comment": "",
                    "action": "route",
                })
            })
            .collect()
    };
    serde_json::json!({
        "schema-version": 1,
        "primary": rules("p", primary),
        "secondary": rules("s", secondary),
    })
    .to_string()
}

fn own_revisions(conn: &Arc<std::sync::Mutex<rusqlite::Connection>>, principal: &str) -> i64 {
    conn.lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM revisions WHERE principal = ?1",
            rusqlite::params![principal],
            |row| row.get(0),
        )
        .unwrap()
}

fn seeded_baseline() -> (
    ProductionMutationExecutor,
    Arc<std::sync::Mutex<rusqlite::Connection>>,
) {
    let (exec, conn) = build_test_executor();
    let seeded = exec.execute(
        rules_update_of(&book_of(&["a.example"], &["vpn.example"])),
        nrr_storage::BASELINE_PRINCIPAL,
    );
    assert!(
        matches!(seeded, MutationOutcome::Completed(_)),
        "{seeded:?}"
    );
    (exec, conn)
}

/// The review of a user who never diverged compares with the baseline they
/// run: an unchanged table changes nothing, one added rule is one rule (the
/// tray's "add a rule" expects exactly that diff).
#[test]
fn an_undiverged_user_is_reviewed_against_the_baseline() {
    let (exec, _conn) = seeded_baseline();
    let base = exec
        .coordinator
        .base_revision_for(UNDIVERGED)
        .expect("base");
    let preview = |book: String| {
        exec.preview(
            MutationKind::RulesUpdate,
            &serde_json::json!({
                "rules-json": book,
                "content-hash": "client-supplied",
                "base-revision": base,
            }),
            UNDIVERGED,
        )
    };

    let unchanged = preview(book_of(&["a.example"], &["vpn.example"]));
    assert!(
        unchanged.rules_added.is_empty() && unchanged.rules_removed.is_empty(),
        "an unchanged table shows no diff: {unchanged:?}"
    );

    let plus_one = preview(book_of(&["a.example", "b.example"], &["vpn.example"]));
    assert_eq!(plus_one.rules_added.len(), 1, "{plus_one:?}");
    assert!(plus_one.rules_removed.is_empty(), "{plus_one:?}");
}

/// Confirming the baseline unchanged does not store a copy that would stop
/// following the administrator's edits.
#[test]
fn an_undiverged_user_confirming_the_baseline_stays_on_it() {
    let (exec, conn) = seeded_baseline();

    let outcome = exec.execute(
        rules_update_of(&book_of(&["a.example"], &["vpn.example"])),
        UNDIVERGED,
    );

    assert!(
        matches!(&outcome, MutationOutcome::Completed(v) if v["outcome"] == "already-active"),
        "{outcome:?}"
    );
    assert_eq!(own_revisions(&conn, UNDIVERGED), 0);

    // A real edit still diverges.
    let edited = exec.execute(
        read_first(
            &exec,
            UNDIVERGED,
            rules_update_of(&book_of(&["a.example", "b.example"], &["vpn.example"])),
        ),
        UNDIVERGED,
    );
    assert!(
        matches!(&edited, MutationOutcome::Completed(v) if v["outcome"] != "already-active"),
        "{edited:?}"
    );
    assert!(own_revisions(&conn, UNDIVERGED) > 0);
}

/// A one-route import by a user on the baseline keeps the baseline's other
/// route rather than an empty one.
#[test]
fn a_one_route_import_on_the_baseline_keeps_its_other_route() {
    let (exec, conn) = seeded_baseline();
    let single = serde_json::json!({
        "primary-bytes-b64": b64("--- Domains\nmine.example\n"),
        "include-child-processes": false,
    });

    let outcome = exec.execute_preset_import(&single, UNDIVERGED);

    assert!(
        matches!(outcome, MutationOutcome::Completed(_)),
        "{outcome:?}"
    );
    let g = conn.lock().unwrap();
    let own = nrr_storage::revisions::RevisionsRepository::new(&g)
        .get_active_for(UNDIVERGED)
        .unwrap()
        .expect("the import diverged the user")
        .rules_json;
    assert!(own.contains("mine.example"), "{own}");
    assert!(
        own.contains("vpn.example"),
        "baseline secondary kept: {own}"
    );
    assert!(!own.contains("a.example"), "{own}");
}

/// The administrator rewriting the baseline and one user going back to it
/// leave every other user's own rules where they were.
#[test]
fn baseline_edits_and_resets_never_touch_another_users_own_rules() {
    const OTHER: &str = "S-1-5-21-1-2-3-1002";
    let (exec, conn) = seeded_baseline();
    for (who, mine) in [(UNDIVERGED, "mine.example"), (OTHER, "theirs.example")] {
        let base = exec.coordinator.base_revision_for(who).expect("base");
        let own = exec.execute(
            update_built_on(&book_of(&["a.example", mine], &["vpn.example"]), &base),
            who,
        );
        assert!(matches!(own, MutationOutcome::Completed(_)), "{own:?}");
    }
    let own_of = |who: &str| {
        let g = conn.lock().unwrap();
        nrr_storage::revisions::RevisionsRepository::new(&g)
            .get_active_for(who)
            .unwrap()
            .map(|r| r.rules_json)
            .unwrap_or_default()
    };

    let admin = exec.execute(
        rules_update_of(&book_of(&["new-baseline.example"], &[])),
        nrr_storage::BASELINE_PRINCIPAL,
    );
    assert!(matches!(admin, MutationOutcome::Completed(_)), "{admin:?}");
    assert!(own_of(UNDIVERGED).contains("mine.example"));
    assert!(own_of(OTHER).contains("theirs.example"));

    let reset = exec.execute(
        StoredMutation {
            kind: MutationKind::RulesResetToBaseline,
            payload: serde_json::json!({}),
            correlation_id: None,
            issuer_sid: UNDIVERGED.to_string(),
            caller_is_elevated: false,
        },
        UNDIVERGED,
    );
    assert!(matches!(reset, MutationOutcome::Completed(_)), "{reset:?}");
    assert!(!own_of(UNDIVERGED).contains("mine.example"), "asked for");
    assert!(own_of(OTHER).contains("theirs.example"), "never asked for");
}

// ── Two writers ─────────────────────────────────────────────────────────

fn update_built_on(rules_json: &str, base: &str) -> StoredMutation {
    StoredMutation {
        kind: MutationKind::RulesUpdate,
        payload: serde_json::json!({
            "rules-json": rules_json,
            "content-hash": "client-supplied",
            "base-revision": base,
        }),
        correlation_id: None,
        issuer_sid: String::new(),
        caller_is_elevated: false,
    }
}

#[test]
fn a_rule_confirmed_after_another_writer_is_refused_without_losing_their_rule() {
    let (exec, conn) = seeded_baseline();
    let base = exec
        .coordinator
        .base_revision_for(UNDIVERGED)
        .expect("base");
    let proposed = update_built_on(
        &book_of(&["a.example", "preview.example"], &["vpn.example"]),
        &base,
    );
    let preview = exec.preview(MutationKind::RulesUpdate, &proposed.payload, UNDIVERGED);
    assert!(!preview
        .risk_signals
        .iter()
        .any(|signal| matches!(signal, RiskSignalDto::ChangeRefused { .. })));
    let other = exec.execute(
        update_built_on(
            &book_of(&["a.example", "other.example"], &["vpn.example"]),
            &base,
        ),
        UNDIVERGED,
    );
    assert!(matches!(other, MutationOutcome::Completed(_)), "{other:?}");
    match exec.execute(proposed, UNDIVERGED) {
        MutationOutcome::Failed(error) => assert_eq!(error.code, "rules-changed-elsewhere"),
        other => panic!("stale confirmation must be refused: {other:?}"),
    }
    let guard = conn.lock().unwrap();
    let active = nrr_storage::revisions::RevisionsRepository::new(&guard)
        .get_active_for(UNDIVERGED)
        .unwrap()
        .expect("own active revision")
        .rules_json;
    assert!(active.contains("other.example"));
    assert!(!active.contains("preview.example"));
}

/// Two writers start from the same rules; the second to land is refused
/// with a code the client offers a merge for, and the first one's rule stays.
/// The refused writer, rebuilt on what the first one's answer names, lands.
#[test]
fn of_two_writers_on_one_base_the_second_is_refused_not_applied() {
    let (exec, conn) = seeded_baseline();
    let base = exec
        .coordinator
        .base_revision_for(UNDIVERGED)
        .expect("base");

    let first = exec.execute(
        update_built_on(
            &book_of(&["a.example", "first.example"], &["vpn.example"]),
            &base,
        ),
        UNDIVERGED,
    );
    let MutationOutcome::Completed(first) = first else {
        panic!("the first writer lands: {first:?}");
    };

    let second_book = book_of(&["a.example", "second.example"], &["vpn.example"]);
    let preview = exec.preview(
        MutationKind::RulesUpdate,
        &update_built_on(&second_book, &base).payload,
        UNDIVERGED,
    );
    assert!(
        preview.risk_signals.iter().any(|s| matches!(
            s,
            RiskSignalDto::ChangeRefused { code, .. } if code == "rules-changed-elsewhere"
        )),
        "the review says so before anything is confirmed: {preview:?}"
    );
    match exec.execute(update_built_on(&second_book, &base), UNDIVERGED) {
        MutationOutcome::Failed(e) => assert_eq!(e.code, "rules-changed-elsewhere"),
        other => panic!("the second writer is refused: {other:?}"),
    }
    let in_force = {
        let g = conn.lock().unwrap();
        nrr_storage::revisions::RevisionsRepository::new(&g)
            .get_active_for(UNDIVERGED)
            .unwrap()
            .expect("own")
            .rules_json
    };
    assert!(in_force.contains("first.example"), "{in_force}");
    assert!(!in_force.contains("second.example"), "{in_force}");

    // Asking for exactly the rules in force is no conflict: it is how a
    // client settles an apply by previewing it again.
    let settled = exec.preview(
        MutationKind::RulesUpdate,
        &update_built_on(
            &book_of(&["a.example", "first.example"], &["vpn.example"]),
            &base,
        )
        .payload,
        UNDIVERGED,
    );
    assert!(
        !settled
            .risk_signals
            .iter()
            .any(|s| matches!(s, RiskSignalDto::ChangeRefused { .. })),
        "{settled:?}"
    );

    let new_base = first["base-revision"]
        .as_str()
        .expect("the answer names the new rules");
    assert!(matches!(
        exec.execute(update_built_on(&second_book, new_base), UNDIVERGED),
        MutationOutcome::Completed(_)
    ));
}

/// A write that does not say what it was built from was built from nothing.
/// A client that never read the rules — a failed read, edits made while the
/// service was away — must not replace a rule it never saw: the rule the tray
/// added stays, and the client is told to merge.
#[test]
fn a_write_that_names_no_base_cannot_drop_a_rule_it_never_saw() {
    let (exec, conn) = seeded_baseline();
    let base = exec
        .coordinator
        .base_revision_for(UNDIVERGED)
        .expect("base");
    let tray = exec.execute(
        update_built_on(
            &book_of(&["a.example", "tray.example"], &["vpn.example"]),
            &base,
        ),
        UNDIVERGED,
    );
    assert!(matches!(tray, MutationOutcome::Completed(_)), "{tray:?}");

    let blind = rules_update_of(&book_of(
        &["a.example", "offline.example"],
        &["vpn.example"],
    ));
    let preview = exec.preview(MutationKind::RulesUpdate, &blind.payload, UNDIVERGED);
    assert!(
        preview.risk_signals.iter().any(|s| matches!(
            s,
            RiskSignalDto::ChangeRefused { code, .. } if code == "rules-changed-elsewhere"
        )),
        "{preview:?}"
    );
    match exec.execute(blind, UNDIVERGED) {
        MutationOutcome::Failed(e) => assert_eq!(e.code, "rules-changed-elsewhere"),
        other => panic!("a blind write is refused: {other:?}"),
    }
    let in_force = {
        let g = conn.lock().unwrap();
        nrr_storage::revisions::RevisionsRepository::new(&g)
            .get_active_for(UNDIVERGED)
            .unwrap()
            .expect("own")
            .rules_json
    };
    assert!(in_force.contains("tray.example"), "{in_force}");
}

/// Nothing to lose, nothing to name: the first rules of a user who has none
/// in force land without a base, and so does the administrator's baseline,
/// which is copied over on purpose.
#[test]
fn a_write_over_no_rules_needs_no_base() {
    let (exec, _conn) = build_test_executor();
    let first = exec.execute(rules_update_of(&book_of(&["a.example"], &[])), UNDIVERGED);
    assert!(matches!(first, MutationOutcome::Completed(_)), "{first:?}");

    let (exec, _conn) = seeded_baseline();
    let again = exec.execute(
        rules_update_of(&book_of(&["b.example"], &[])),
        nrr_storage::BASELINE_PRINCIPAL,
    );
    assert!(matches!(again, MutationOutcome::Completed(_)), "{again:?}");
}

/// A writer that passed the early check and then waited for another
/// activation is checked again inside the gate: the rules moved while it
/// waited, so it is refused and its candidate never reads as pending.
#[test]
fn a_write_that_waited_for_the_gate_is_checked_again_inside_it() {
    let (exec, conn) = seeded_baseline();
    let stale = exec
        .coordinator
        .base_revision_for(nrr_storage::BASELINE_PRINCIPAL)
        .expect("base");
    assert!(matches!(
        exec.execute(
            rules_update_of(&book_of(&["moved.example"], &[])),
            nrr_storage::BASELINE_PRINCIPAL
        ),
        MutationOutcome::Completed(_)
    ));

    let rules_json = minimal_rules_json();
    let id = exec
        .coordinator
        .submit_candidate(crate::activation_coordinator::CandidateSubmission {
            principal: nrr_storage::BASELINE_PRINCIPAL.to_string(),
            content_hash: format!("{:x}", Sha256::digest(rules_json.as_bytes())),
            rules_json,
            source: RulesRevisionSource::GuiRulesEdit,
            correlation_id: "c-late".into(),
            risk_level: None,
            review_summary_json: None,
        })
        .expect("candidate");
    let token = exec
        .coordinator
        .issue_confirmation_token(&id, COORDINATOR_TOKEN_TTL_SECS)
        .expect("token");
    assert_eq!(
        exec.coordinator
            .activate_over(&id, &token, "c-late", Some(&stale))
            .unwrap_err(),
        PolicyError::RulesChangedElsewhere
    );
    assert!(active_rules_json(&conn).contains("moved.example"));
    assert_eq!(
        exec.coordinator.status_of(&id).expect("status"),
        RevisionStatus::Rejected
    );
}

// ── Rules on another user's folder ──────────────────────────────────────────

/// Two people's profiles on a machine of the build's own platform.
struct TwoProfiles;

const ALICE_PRINCIPAL: &str = "S-1-5-21-1-2-3-1001";
const BOB_PRINCIPAL: &str = "S-1-5-21-1-2-3-1002";

fn profile_prefix(owner: &str) -> &'static str {
    match (owner, cfg!(windows)) {
        (ALICE_PRINCIPAL, true) => r"c:\users\alice",
        (ALICE_PRINCIPAL, false) => "/home/alice",
        (_, true) => r"c:\users\bob",
        (_, false) => "/home/bob",
    }
}

impl nrr_platform_api::app_folders::ProgramFolders for TwoProfiles {
    fn path_style(&self) -> nrr_platform_api::app_folders::PathStyle {
        HostPlatform::compiled().path_style()
    }

    fn place(&self, _path: &std::path::Path) -> nrr_platform_api::app_folders::PlaceOnDisk {
        nrr_platform_api::app_folders::PlaceOnDisk::Missing
    }

    fn real_path(&self, _path: &std::path::Path) -> Option<std::path::PathBuf> {
        None
    }

    fn is_program(&self, _path: &std::path::Path) -> bool {
        false
    }

    fn foreign_profile(&self, place: &std::path::Path, owner: &str) -> bool {
        let place = place.to_string_lossy().to_lowercase();
        [ALICE_PRINCIPAL, BOB_PRINCIPAL]
            .iter()
            .any(|who| *who != owner && place.starts_with(profile_prefix(who)))
    }
}

fn path_book(path: &str) -> String {
    serde_json::json!({
        "schema-version": 5,
        "primary": [{
            "id": "r-path", "enabled": true,
            "app-match": {
                "pattern": { "kind": "path", "value": path },
                "include-child-processes": false,
            },
        }],
        "secondary": [],
    })
    .to_string()
}

/// One person's rule never names another person's folder, and the shared
/// baseline names a person's folder only through a profile folder; a folder
/// a book already holds stays editable.
#[test]
fn a_new_rule_on_another_users_folder_is_refused() {
    let (exec, _conn) = build_test_executor();
    let (bobs, alices, own) = if cfg!(windows) {
        (
            r"C:\Users\Bob\Apps\*",
            r"C:\Users\Alice\Apps\*",
            r"%LOCALAPPDATA%\Apps\*",
        )
    } else {
        ("/home/bob/apps/*", "/home/alice/apps/*", "~/apps/*")
    };
    // Held before the check existed: carried, not refused.
    let carol = "S-1-5-21-1-2-3-1003";
    assert!(matches!(
        exec.execute(rules_update(path_book(bobs)), carol),
        MutationOutcome::Completed(_)
    ));
    let coverage = Arc::new(crate::app_path_coverage::AppPathCoverage::new(
        Arc::new(TwoProfiles),
        true,
    ));
    let exec = exec.with_path_coverage(coverage);

    let error = exec
        .foreign_profile_refusal(&path_book(bobs), ALICE_PRINCIPAL)
        .expect("refused");
    assert_eq!(error.code, PATH_IN_OTHER_USERS_PROFILE_CODE);
    assert_eq!(error.args["rule"], "r-path");
    assert!(exec
        .foreign_profile_refusal(&path_book(alices), ALICE_PRINCIPAL)
        .is_none());
    assert!(exec
        .foreign_profile_refusal(&path_book(own), ALICE_PRINCIPAL)
        .is_none());
    let baseline = nrr_storage::BASELINE_PRINCIPAL;
    assert!(exec
        .foreign_profile_refusal(&path_book(alices), baseline)
        .is_some());
    assert!(exec
        .foreign_profile_refusal(&path_book(own), baseline)
        .is_none());
    assert!(
        exec.foreign_profile_refusal(&path_book(bobs), BOB_PRINCIPAL)
            .is_none(),
        "one's own folder"
    );
    assert!(
        exec.foreign_profile_refusal(&path_book(bobs), carol)
            .is_none(),
        "a folder the book in force holds"
    );
    match exec.execute(rules_update(path_book(bobs)), ALICE_PRINCIPAL) {
        MutationOutcome::Failed(e) => assert_eq!(e.code, PATH_IN_OTHER_USERS_PROFILE_CODE),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let review = exec.preview(
        MutationKind::RulesUpdate,
        &rules_update(path_book(bobs)).payload,
        ALICE_PRINCIPAL,
    );
    assert!(refused_with(&review, PATH_IN_OTHER_USERS_PROFILE_CODE));
}

// ── Rules that do not work are kept ─────────────────────────────────────

const KEPT_USER: &str = "S-1-5-21-1-2-3-1010";

/// A book holding `extra` beside a working rule, as a client sends it.
fn book_with(extra: serde_json::Value) -> String {
    serde_json::json!({
        "schema-version": 1,
        "primary": [
            {
                "id": "r-0000",
                "enabled": true,
                "address-match": { "kind": "exact-fqdn", "value": "a.example" },
                "comment": "",
                "action": "route",
            },
            extra,
        ],
        "secondary": [],
    })
    .to_string()
}

fn broadcast_rule() -> serde_json::Value {
    serde_json::json!({
        "id": "r-0001",
        "enabled": true,
        "address-match": { "kind": "exact-ipv4", "address": "255.255.255.255" },
        "comment": "office printer",
        "action": "route",
    })
}

fn stored_json(conn: &Arc<std::sync::Mutex<rusqlite::Connection>>, who: &str) -> String {
    let g = conn.lock().unwrap();
    nrr_storage::revisions::RevisionsRepository::new(&g)
        .get_active_for(who)
        .unwrap()
        .map(|r| r.rules_json)
        .unwrap_or_default()
}

/// A rule whose value no book may apply is kept in the user's set, listed as
/// not working and never applied; sending it back keeps it, and only leaving it
/// out — the user's delete — removes it.
#[test]
fn a_rule_that_does_not_work_is_kept_until_the_user_deletes_it() {
    use crate::ipc_handlers::providers::RulesSnapshotProvider;
    use nrr_shared::ipc_payloads::RulesRouteFilter;

    let (exec, conn) = build_test_executor();
    let saved = exec.execute(rules_update_of(&book_with(broadcast_rule())), KEPT_USER);
    assert!(matches!(saved, MutationOutcome::Completed(_)), "{saved:?}");
    assert!(stored_json(&conn, KEPT_USER).contains("255.255.255.255"));

    let applied = crate::production_rules_provider::decode_rules_snapshot(
        &stored_json(&conn, KEPT_USER),
        "test",
    )
    .expect("the book loads");
    assert_eq!(applied.rule_book.primary.rules().len(), 1, "never applied");

    let listed =
        crate::production_handlers_misc::ProductionRulesSnapshotProvider::new(Arc::clone(&conn))
            .rules_snapshot_for(RulesRouteFilter::All, KEPT_USER);
    let row = listed
        .rows
        .iter()
        .find(|r| r.match_value == "255.255.255.255")
        .expect("listed");
    assert_eq!(row.validation_status, "error");
    assert_eq!(row.comment.as_deref(), Some("office printer"));

    // An unrelated edit that sends it back keeps it.
    let edited = exec.execute(
        read_first(
            &exec,
            KEPT_USER,
            rules_update_of(&book_with(broadcast_rule()).replace("a.example", "b.example")),
        ),
        KEPT_USER,
    );
    assert!(
        matches!(edited, MutationOutcome::Completed(_)),
        "{edited:?}"
    );
    assert!(stored_json(&conn, KEPT_USER).contains("255.255.255.255"));

    // Left out, it is gone: that is how the user deletes it.
    let deleted = exec.execute(
        read_first(&exec, KEPT_USER, rules_update_of(&gui_book("b.example"))),
        KEPT_USER,
    );
    assert!(
        matches!(deleted, MutationOutcome::Completed(_)),
        "{deleted:?}"
    );
    assert!(!stored_json(&conn, KEPT_USER).contains("255.255.255.255"));
}

/// A rules file is the user's: a line the service cannot apply is kept aside
/// rather than lost from the set, and a one-route import keeps the other
/// route's such rules too.
#[test]
fn an_import_keeps_the_lines_it_cannot_apply() {
    let (exec, conn) = build_test_executor();
    // `--- Windows` is the program section only where the reader runs it.
    let exec = exec.with_host_platform(HostPlatform::Windows);
    let both = serde_json::json!({
        "primary-bytes-b64": b64("--- IP\n203.0.113.7\n0.0.0.0 # nowhere\n"),
        "secondary-bytes-b64": b64("--- Windows\nchrome.exe\n*\n"),
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(&both, KEPT_USER);
    assert!(
        matches!(outcome, MutationOutcome::Completed(_)),
        "{outcome:?}"
    );
    let stored = stored_json(&conn, KEPT_USER);
    assert!(
        stored.contains("0.0.0.0") && stored.contains("nowhere"),
        "{stored}"
    );
    assert!(stored.contains(r#""value":"*""#), "{stored}");

    let primary_only = serde_json::json!({
        "primary-bytes-b64": b64("--- IP\n203.0.113.8\n"),
        "include-child-processes": false,
    });
    let outcome = exec.execute_preset_import(
        &read_first_payload(&exec, KEPT_USER, primary_only),
        KEPT_USER,
    );
    assert!(
        matches!(outcome, MutationOutcome::Completed(_)),
        "{outcome:?}"
    );
    let stored = stored_json(&conn, KEPT_USER);
    assert!(
        !stored.contains("0.0.0.0"),
        "the file replaced its route: {stored}"
    );
    assert!(
        stored.contains(r#""value":"*""#),
        "the other route keeps its own: {stored}"
    );
}

fn read_first_payload(
    exec: &ProductionMutationExecutor,
    principal: &str,
    mut payload: serde_json::Value,
) -> serde_json::Value {
    payload[nrr_shared::ipc_payloads::BASE_REVISION_KEY] =
        serde_json::Value::from(exec.coordinator.base_revision_for(principal).expect("base"));
    payload
}

/// The service's own suggestions are written from the applied book, which
/// leaves out the rules that do not work: accepting one must not delete them.
#[test]
fn an_accepted_suggestion_keeps_the_rules_that_do_not_work() {
    use crate::auto_rules::{AuthoredMatchKind, AuthoredRule, AutoRuleAuthor};
    use nrr_shared::AutoRuleReason;

    let (exec, conn) = build_test_executor();
    let exec = Arc::new(exec);
    assert!(matches!(
        exec.execute(rules_update_of(&book_with(broadcast_rule())), KEPT_USER),
        MutationOutcome::Completed(_)
    ));
    let author = crate::auto_rules::ProductionAutoRuleAuthor::new(
        Arc::new(crate::production_rules_provider::ProductionRulesProvider::new(Arc::clone(&conn))),
        Arc::clone(&exec) as Arc<dyn MutationExecutor>,
    );
    let authored = author
        .author(
            KEPT_USER,
            &AutoRuleReason::UserConfirmed,
            &[AuthoredRule {
                route: RouteRole::Secondary,
                match_kind: AuthoredMatchKind::SuffixDomain,
                value: "cdn.example".into(),
                anchor: "cdn.example".into(),
            }],
            std::time::SystemTime::now(),
            "c-kept",
        )
        .expect("authored");
    assert_eq!(authored, 1);
    let stored = stored_json(&conn, KEPT_USER);
    assert!(stored.contains("cdn.example"), "{stored}");
    assert!(stored.contains("255.255.255.255"), "{stored}");
}

/// Mid-apply the stored row still names the book being replaced (here none):
/// the reset review must count the rules the user is under, or it tells them
/// there is nothing to lose while the reset is about to discard their edit.
#[test]
fn the_reset_review_counts_the_rules_being_applied() {
    use nrr_storage::migration::{open_connection, SqliteMigrationRunner};
    use nrr_storage::repository::MigrationRunner;
    let dir = tempfile::tempdir().expect("temp dir");
    let runner =
        SqliteMigrationRunner::for_state_db(open_connection(&dir.path().join("state.db")).unwrap());
    runner.run_pending_migrations().unwrap();
    let conn = Arc::new(std::sync::Mutex::new(runner.into_connection()));
    let exec = ProductionMutationExecutor::new(build_test_coordinator(Arc::clone(&conn)))
        .with_state_conn(Arc::clone(&conn));
    let _applying = crate::applying_revision_overlay::publish(
        &conn.lock().unwrap(),
        UNDIVERGED,
        &book_of(&["a.example", "b.example"], &[]),
    );
    let review = exec.preview(
        MutationKind::RulesResetToBaseline,
        &serde_json::json!({}),
        UNDIVERGED,
    );
    assert_eq!(review.diff_summary, "reset-to-baseline; discard 2 rule(s)");
    assert!(review.requires_review);
}
