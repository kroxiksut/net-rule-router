#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod js_harness;

use js_harness::{check, lit, JsLib};
use nrr_client_logic::managed_policy::{managed_policy_change, managed_policy_view};
use nrr_shared::ipc_payloads::ManagedPolicyStatusResponse;
use serde_json::json;

#[test]
fn malformed_revision_cannot_enable_managed_policy_controls() {
    let status = json!({
        "enabled": false, "revision": "01", "selected-owner": null,
        "caller-is-owner": false, "configuration-supported": true,
        "enforcement-confirmed": false, "recovery-required": false
    });
    let typed = serde_json::from_value(status).expect("well-formed DTO");
    assert!(!managed_policy_view(Some(&typed)).configuration_supported);
}

#[test]
fn change_preserves_the_reviewed_revision_and_refuses_unknown_inputs() {
    let status = json!({
        "enabled": true, "revision": "9007199254740993", "selected-owner": "S-1-5-21-1-2-3-1000",
        "caller-is-owner": false, "configuration-supported": true,
        "enforcement-confirmed": false, "recovery-required": false
    });
    let mut recovery = status.clone();
    recovery["recovery-required"] = json!(true);
    let mut unavailable = status.clone();
    unavailable["configuration-supported"] = json!(false);
    let mut malformed = status.clone();
    malformed["revision"] = json!("01");
    let rev = "9007199254740993";
    let owner = "unix:uid:1001";
    let mut js = JsLib::pure();
    for (status, revision, enabled, input, expected) in [
        (
            &status,
            rev,
            true,
            owner,
            json!({"expected-revision":rev, "enabled":true, "selected-owner":owner}),
        ),
        (
            &status,
            rev,
            false,
            "",
            json!({"expected-revision":rev, "enabled":false, "selected-owner":"S-1-5-21-1-2-3-1000"}),
        ),
        (&status, "9007199254740992", true, owner, json!(null)),
        (&status, rev, true, "Alice", json!(null)),
        (&status, rev, true, "unix:uid:1\n", json!(null)),
        (&recovery, rev, true, owner, json!(null)),
        (&unavailable, rev, true, owner, json!(null)),
        (&malformed, "01", true, owner, json!(null)),
    ] {
        let typed = serde_json::from_value(status.clone()).expect("status");
        let request = managed_policy_change(&typed, revision, enabled, input);
        assert_eq!(json!(request), expected);
        assert_eq!(
            js.eval_json(&format!(
                "managedPolicyChange({}, {}, {enabled}, {})",
                lit(status),
                json!(revision),
                json!(input)
            )),
            expected,
        );
    }
}

#[test]
fn managed_policy_view_matches_js() {
    check(
        "managed_policy_view",
        &mut JsLib::pure(),
        |input| format!("managedPolicyView({})", lit(&input["status"])),
        |input| {
            let status =
                serde_json::from_value::<ManagedPolicyStatusResponse>(input["status"].clone()).ok();
            let view = managed_policy_view(status.as_ref());
            json!({"mode": view.mode, "owner": view.owner, "canRequest": view.can_request,
                "rulesLocked": view.rules_locked, "configurationSupported": view.configuration_supported,
                "enforcementConfirmed": view.enforcement_confirmed, "recoveryRequired": view.recovery_required,
                "lastTransitionPhase": view.last_transition_phase})
        },
    );
}
