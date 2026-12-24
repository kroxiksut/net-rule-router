#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod js_harness;

use js_harness::{check, lit, JsLib};
use nrr_client_logic::managed_policy::managed_policy_view;
use nrr_shared::ipc_payloads::ManagedPolicyStatusResponse;
use serde_json::json;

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
