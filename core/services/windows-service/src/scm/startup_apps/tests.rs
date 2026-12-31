use super::*;
use nrr_domain::{
    rules_file::HostPlatform,
    rules_revision::{RevisionStatus, RulesRevisionSource},
};
use nrr_platform_windows::{MockWindowsApi, WfpAction, WfpLayerKey};
use nrr_shared::rules_json::{
    to_canonical_string, AppMatchDto, RuleAction, RuleDto, RULES_JSON_SCHEMA_VERSION,
};
use nrr_storage::{
    migration::SqliteMigrationRunner,
    repository::MigrationRunner,
    revisions::{ActiveRevisionPointer, RevisionRecord},
    route_bindings::{BindingSource, RouteBindingRecord, RoutePolicyRecord},
};

#[test]
fn empty_engine_after_deliberate_stop_needs_ipv6_block_before_bootstrap() {
    let runner =
        SqliteMigrationRunner::for_state_db(rusqlite::Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migrate");
    let db = runner.into_connection();
    let sid = "S-1-5-21-1-2-3-1001";
    let key = vec![19; 32];
    let repo = RevisionsRepository::with_signing_key(&db, key.clone());
    let mut policy = RoutePolicyRecord::empty(BindingSource::UserAssigned);
    policy.secondary = Some(RouteBindingRecord {
        stable_id: "win-adapter:test-secondary".into(),
        display_name: "Secondary".into(),
        user_confirmed: true,
        known_stable_ids: Vec::new(),
    });
    let bindings = RouteBindingsRepository::new(&db);
    bindings.update_for_sid(sid, &policy, 1).expect("binding");
    let rule = |id: &str, file: &str, enabled| RuleDto {
        id: id.into(),
        enabled,
        address_match: None,
        app_match: Some(AppMatchDto {
            pattern: AppPatternDto::Path {
                value: format!(r"C:\Program Files\Lab\{file}.exe"),
            },
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: RuleAction::Route,
        origin: None,
    };
    let book = CanonicalRulesJsonV1 {
        schema_version: RULES_JSON_SCHEMA_VERSION,
        primary: vec![rule("R-0001", "primary", true)],
        secondary: vec![
            rule("R-0002", "browser", true),
            rule("R-0003", "disabled", false),
        ],
    };
    let record = RevisionRecord {
        revision_id: "rev-w5".into(),
        content_hash: "hash".into(),
        rules_json: to_canonical_string(&book).expect("rules"),
        status: RevisionStatus::Candidate,
        source: RulesRevisionSource::GuiRulesEdit,
        correlation_id: "w5".into(),
        created_at: 1,
        activated_at: None,
        superseded_at: None,
        superseded_by: None,
        rejected_reason: None,
        review_summary_json: None,
        risk_level: None,
    };
    repo.insert_candidate_for(sid, &record).expect("insert");
    repo.mark_apply_succeeded_for(sid, "rev-w5", None, 2)
        .expect("active");
    repo.set_active_pointer_for(
        sid,
        &ActiveRevisionPointer {
            revision_id: "rev-w5".into(),
            activated_at: 2,
            apply_attempt_id: None,
        },
    )
    .expect("pointer");
    let places = ProtectedPlaces::defaults(HostPlatform::Windows);
    let read = |key| blocks(&db, key, vec![sid.to_owned()], &places, |_| true).expect("plan");
    let session = WfpSession::open(Arc::new(MockWindowsApi::new())).expect("engine");
    session.execute_wfp_plan(&read(key.clone())).expect("apply");
    let rows = session.enumerate_our_filters().expect("readback");
    assert!(
        rows.iter()
            .any(|r| r.layer == WfpLayerKey::AleAuthConnectV6),
        "a browser could send STUN on Primary during startup"
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.action == WfpAction::Block
        && r.user_sid.as_deref() == Some(sid)
        && r.app_pattern
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(r"C:\Program Files\Lab\browser.exe"))));
    assert!(read(vec![20; 32]).is_empty());
    policy.leak_protection = nrr_domain::LeakProtection::Off;
    bindings.update_for_sid(sid, &policy, 3).expect("off");
    assert!(read(key).is_empty());
}
