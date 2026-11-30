#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod js_harness;

use js_harness::{arg, check, JsLib};
use nrr_client_logic::diagnostics::{
    application_recovery_freshness, application_recovery_has_component_result,
    ApplicationRecoveryFreshness,
};
use serde_json::json;

#[test]
fn retained_application_results_cannot_offer_current_recovery_after_a_failed_read() {
    check(
        "application_recovery_freshness",
        &mut JsLib::pure(),
        |input| {
            format!(
                "applicationRecoveryFreshness({}, {}, {}, {})",
                arg(input, "hasCard"),
                arg(input, "live"),
                arg(input, "connected"),
                arg(input, "readFailed")
            )
        },
        |input| {
            let flag = |key: &str| input[key].as_bool() == Some(true);
            let freshness = application_recovery_freshness(
                flag("hasCard"),
                flag("live"),
                flag("connected"),
                flag("readFailed"),
            );
            json!(match freshness {
                ApplicationRecoveryFreshness::Current => "current",
                ApplicationRecoveryFreshness::Stale => "stale",
                ApplicationRecoveryFreshness::Unknown => "unknown",
            })
        },
    );
}

#[test]
fn partial_application_results_remain_visible() {
    check(
        "application_recovery_components",
        &mut JsLib::pure(),
        |input| format!("applicationRecoveryHasComponentResult({input})"),
        |input| {
            let components = serde_json::from_value(input.clone()).expect("component outcomes");
            json!(application_recovery_has_component_result(&components))
        },
    );
}
