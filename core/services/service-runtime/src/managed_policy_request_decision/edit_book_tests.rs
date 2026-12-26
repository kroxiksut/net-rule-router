use super::*;
use nrr_domain::managed_policy_request::{
    ManagedPolicyRequest, ManagedRequestDraft, ManagedRequestManualReason, ManagedRequestReason,
    ManagedRequestStatus,
};

#[test]
fn moving_a_reviewed_rule_preserves_every_other_stored_rule() {
    let rule = |id: &str, host: &str, enabled| CanonicalRule {
        id: RuleId(id.into()),
        enabled,
        address_match: Some(CanonicalAddressMatch::ExactFqdn(host.into())),
        app_match: None,
        comment: format!("comment for {id}"),
        action: RuleAction::Route,
        origin: None,
    };
    let moving = rule("move", "example.test", true);
    let personal = rule("other", "other.test", true);
    let disabled = rule("disabled", "disabled.test", false);
    let existing = rule("secondary", "secondary.test", true);
    let book = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![
            moving.clone(),
            personal.clone(),
            disabled.clone(),
        ]),
        secondary: CanonicalRuleSet::from_rules(vec![existing.clone()]),
    };
    let address = ManagedRequestAddress::parse("example.test").expect("address");
    let request = ManagedPolicyRequest {
        id: 1,
        requester: UserPrincipal::from_linux_uid(1001),
        owner: UserPrincipal::from_linux_uid(1000),
        owner_revision: 1,
        draft: ManagedRequestDraft::new(
            address.clone(),
            RouteRole::Secondary,
            ManagedRequestReason::Manual(ManagedRequestManualReason::AccessNeeded),
        )
        .expect("draft"),
        created_at_ms: 1,
        expires_at_ms: 100,
        status: ManagedRequestStatus::Pending,
        status_at_ms: 1,
    };
    let claim = ManagedRequestApproval {
        attempt_id: 1,
        request,
        reviewed_base: "revision".into(),
        address,
        route: RouteRole::Secondary,
    };
    let result = edit_book(book.clone(), &claim).expect("move");
    assert_eq!(
        result.primary,
        CanonicalRuleSet::from_rules(vec![personal, disabled])
    );
    assert_eq!(
        result.secondary,
        CanonicalRuleSet::from_rules(vec![existing, moving])
    );
    assert_eq!(book.primary.rules().len(), 3);
    assert_eq!(book.secondary.rules().len(), 1);
}
