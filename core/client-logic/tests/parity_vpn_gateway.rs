#![allow(clippy::expect_used)]

//! The rule that lets a VPN reach its gateway — the same draft from
//! `rules.js` and from the crate.

#[allow(dead_code)]
mod js_harness;

use js_harness::{arg, check, text, JsLib};
use nrr_client_logic::rules_table::{RuleRow, RuleType, TargetRoute};
use nrr_client_logic::vpn_gateway::{
    gateway_rule_draft, gateway_rule_program, gateway_rule_status, GatewayRuleStatus,
};
use nrr_client_logic::Route;
use serde_json::{json, Value};

#[test]
fn vpn_gateway_rule_draft_matches_js() {
    check(
        "vpn_gateway_rule_draft",
        &mut JsLib::rules(),
        |input| {
            format!(
                "vpnGatewayRuleDraft({}, {}, {}, {})",
                arg(input, "input"),
                arg(input, "program"),
                arg(input, "route"),
                arg(input, "template")
            )
        },
        |input| {
            let Some(route) = Route::from_slug(text(input, "route")) else {
                return Value::Null;
            };
            gateway_rule_draft(
                text(input, "input"),
                text(input, "program"),
                route,
                text(input, "template"),
            )
            .map_or(Value::Null, |draft| {
                json!({
                    "rule-type": draft.rule_type.as_str(),
                    "value": draft.value,
                    "route": draft.route.as_str(),
                    "comment": draft.comment,
                })
            })
        },
    );
}

#[test]
fn vpn_gateway_rule_status_matches_js() {
    check(
        "vpn_gateway_rule_status",
        &mut JsLib::rules(),
        |input| {
            format!(
                "(function(rows) {{ return {{ status: vpnGatewayRuleStatus(vpnGatewayRuleDraft({}, 'corpvpn.exe', 'primary', ''), rows), programs: rows.map(vpnGatewayRuleProgram) }}; }})({})",
                arg(input, "address"),
                arg(input, "rows")
            )
        },
        |input| {
            let draft =
                gateway_rule_draft(text(input, "address"), "corpvpn.exe", Route::Primary, "")
                    .expect("valid gateway");
            let rows: Vec<_> = input["rows"]
                .as_array()
                .expect("rule rows")
                .iter()
                .map(|row| RuleRow {
                    id: String::new(),
                    enabled: row["enabled"] == true,
                    rule_type: RuleType::from_slug(text(row, "ruleType")),
                    match_value: text(row, "matchValue").to_owned(),
                    target_route: TargetRoute::from_slug(text(row, "targetRoute")),
                    verify: row["verify"] == true,
                    comment: text(row, "comment").to_owned(),
                    origin: None,
                })
                .collect();
            let status = match gateway_rule_status(&draft, &rows) {
                GatewayRuleStatus::Missing => "missing",
                GatewayRuleStatus::Present => "present",
                GatewayRuleStatus::Conflict => "conflict",
            };
            let programs: Vec<_> = rows
                .iter()
                .map(|row| gateway_rule_program(row).unwrap_or_default())
                .collect();
            json!({ "status": status, "programs": programs })
        },
    );
}
