//! Strict, read-only comparison of a bounded ordinary NRR table.

use nrr_platform_api::own_traffic::OWN_TRAFFIC_MARK;
use serde_json::{json, Map, Value};

use super::{render_batch_with, DropReporting};
use crate::nft_ir::{NftMatch, NftRule, NftRuleset, NftVerdict};

#[cfg(target_os = "linux")]
use super::{managed_hold_context::HoldMutation, NftApplyError, NftManagedHoldBinding};
#[cfg(target_os = "linux")]
use crate::nft_managed_hold::NftManagedHoldPlan;
#[cfg(target_os = "linux")]
use nrr_platform_api::enforcement::{
    AppScope, Coverage, EgressConstraint, EnforcementPlan, PrincipalScope, UserPrincipal,
};

const MAX_RULES: usize = 4096;
const MAX_LISTING_BYTES: usize = 4 * 1024 * 1024;

/// Compare a complete table listing with the canonical silent renderer.
/// Only static per-UID host rules are supported. This establishes structural
/// equality at observation time, not packet classification or route ownership.
fn matches_managed_policy_listing(ruleset: &NftRuleset, listing: &Value) -> bool {
    let Some(expected) = expected_objects(ruleset) else {
        return false;
    };
    let Some(actual) = listed_objects(listing) else {
        return false;
    };
    actual == expected
}

/// Parse a bounded kernel listing through the same entry point used by the
/// live readback. Invalid or oversized input never establishes a match.
pub fn matches_managed_policy_bytes(ruleset: &NftRuleset, bytes: &[u8]) -> bool {
    if bytes.len() > MAX_LISTING_BYTES {
        return false;
    }
    serde_json::from_slice::<Value>(bytes)
        .is_ok_and(|listing| matches_managed_policy_listing(ruleset, &listing))
}

/// Recover the final table objects from the same batch used for installation.
/// The supported subset has one output chain, no forward or log chains, and
/// no external sets. Unknown renderer operations cause refusal.
fn expected_objects(ruleset: &NftRuleset) -> Option<Vec<Value>> {
    if ruleset.table != crate::lower_linux::NRR_TABLE
        || ruleset.chain != crate::lower_linux::NRR_CHAIN
        || !ruleset.forward.is_empty()
        || ruleset.rules.len() > MAX_RULES
        || ruleset
            .rules
            .iter()
            .enumerate()
            .any(|(index, rule)| !(static_host_rule(rule) || index == 0 && own_traffic(rule)))
    {
        return None;
    }
    let batch = serde_json::to_value(render_batch_with(ruleset, DropReporting::Silent)).ok()?;
    let commands = batch.get("nftables")?.as_array()?;
    let mut table = None;
    let mut chain = None;
    let mut rules = Vec::new();
    for command in commands {
        let wrapper = command.as_object().filter(|o| o.len() == 1)?;
        let (verb, object) = wrapper.iter().next()?;
        let object = object.as_object().filter(|o| o.len() == 1)?;
        let (kind, body) = object.iter().next()?;
        let name = match kind.as_str() {
            "table" => body.get("name")?.as_str()?,
            "chain" | "rule" => body.get("table")?.as_str()?,
            _ => return None,
        };
        // The renderer also removes its separate probe table.
        if name == super::probe_table_name(&ruleset.table) {
            if kind != "table" || !matches!(verb.as_str(), "add" | "delete") {
                return None;
            }
            continue;
        }
        if name != ruleset.table {
            return None;
        }
        match (verb.as_str(), kind.as_str()) {
            ("add", "table") => table = Some(json!({ "table": body })),
            ("flush", "table") => {
                chain = None;
                rules.clear();
            }
            ("delete", "chain") => {
                let name = body.get("name")?.as_str()?;
                if name == ruleset.chain {
                    chain = None;
                    rules.clear();
                } else if name != crate::nft_ir::NRR_FORWARD_CHAIN {
                    return None;
                }
            }
            ("add", "chain") => {
                let name = body.get("name")?.as_str()?;
                if name == ruleset.chain && body.get("hook").is_some() {
                    if chain.is_some() {
                        return None;
                    }
                    chain = Some(json!({ "chain": body }));
                } else if name != ruleset.chain && name != crate::nft_ir::NRR_FORWARD_CHAIN {
                    return None;
                }
            }
            ("add", "rule") => {
                if chain.is_none() || body.get("chain")?.as_str()? != ruleset.chain {
                    return None;
                }
                let mut body = body.as_object()?.clone();
                normalize_conntrack(&mut body);
                rules.push(json!({ "rule": body }));
            }
            _ => return None,
        }
    }
    let mut objects = vec![table?, chain?];
    objects.extend(rules);
    Some(objects)
}

fn own_traffic(rule: &NftRule) -> bool {
    rule.matches == [NftMatch::Mark(OWN_TRAFFIC_MARK)]
        && rule.verdict == NftVerdict::Accept
        && rule.comment == "own-traffic"
}

fn static_host_rule(rule: &NftRule) -> bool {
    let [NftMatch::SkUid(1000..=60_000), destination] = rule.matches.as_slice() else {
        return false;
    };
    rule.comment.len() <= 256
        && match destination {
            NftMatch::DstV4 { prefix: 32, net } => {
                !net.is_unspecified()
                    && !net.is_loopback()
                    && !net.is_multicast()
                    && !net.is_broadcast()
                    && !net.is_link_local()
            }
            NftMatch::DstV6 { prefix: 128, net } => {
                !net.is_unspecified()
                    && !net.is_loopback()
                    && !net.is_multicast()
                    && !net.is_unicast_link_local()
                    && net.to_ipv4_mapped().is_none()
            }
            _ => false,
        }
}

/// `nft list` may project the named conntrack states as their numeric flags
/// and include bits of the OR operand in the AND mask. Preserve every other
/// part of the expression and compare the effective mask in both forms.
fn normalize_conntrack(rule: &mut Map<String, Value>) {
    let Some(expressions) = rule.get_mut("expr").and_then(Value::as_array_mut) else {
        return;
    };
    let named_states = json!({"match": {
        "left": {"ct": {"key": "state"}},
        "op": "in",
        "right": ["established", "related"]
    }});
    let conntrack_mark = json!({"ct": {"key": "mark"}});
    for expression in expressions {
        if *expression == named_states {
            expression["match"]["right"] = json!([2, 4]);
        }
        if expression.pointer("/mangle/key") != Some(&conntrack_mark) {
            continue;
        }
        let Some([masked_mark, generation]) = expression
            .pointer_mut("/mangle/value/|")
            .and_then(Value::as_array_mut)
            .map(Vec::as_mut_slice)
        else {
            continue;
        };
        let Some([mark, mask]) = masked_mark
            .get_mut("&")
            .and_then(Value::as_array_mut)
            .map(Vec::as_mut_slice)
        else {
            continue;
        };
        let (Some(bits), Some(generation)) = (mask.as_u64(), generation.as_u64()) else {
            continue;
        };
        if *mark == conntrack_mark && u32::try_from(bits | generation).is_ok() {
            *mask = json!(bits & !generation);
        }
    }
}

fn listed_objects(listing: &Value) -> Option<Vec<Value>> {
    let root = listing.as_object().filter(|o| o.len() == 1)?;
    let rows = root.get("nftables")?.as_array()?;
    if rows.len() < 3 || rows.len() > MAX_RULES + 5 {
        return None;
    }
    let metadata = rows
        .first()?
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("metainfo")?
        .as_object()?;
    if metadata.get("json_schema_version")?.as_u64()? != 1
        || metadata.keys().any(|key| {
            !matches!(
                key.as_str(),
                "json_schema_version" | "version" | "release_name"
            )
        })
    {
        return None;
    }
    let mut handles = std::collections::BTreeSet::new();
    let mut objects = Vec::with_capacity(rows.len() - 1);
    for row in &rows[1..] {
        let (kind, value) = row.as_object().filter(|o| o.len() == 1)?.iter().next()?;
        if !matches!(kind.as_str(), "table" | "chain" | "rule") {
            return None;
        }
        let mut body = value.as_object()?.clone();
        let handle = body.remove("handle")?.as_u64().filter(|&n| n > 0)?;
        if !handles.insert((kind.clone(), handle)) {
            return None;
        }
        if kind == "rule" {
            normalize_conntrack(&mut body);
        }
        objects.push(json!({ (kind): body }));
    }
    Some(objects)
}

#[cfg(target_os = "linux")]
impl super::NftCliEnforcement {
    /// Read the whole ordinary NRR table, including chains and ordered rules.
    /// A mismatch, unreadable table or unsupported plan is a refusal.
    pub fn inspect_managed_policy(&self, ruleset: &NftRuleset) -> Result<(), super::NftApplyError> {
        let rejected = || super::NftApplyError::Rejected {
            detail: "managed policy table is unsupported or differs from the canonical plan".into(),
        };
        if expected_objects(ruleset).is_none() {
            return Err(rejected());
        }
        let bytes = self
            .run(
                &["-j", "-n", "-a", "list", "table", "inet", &ruleset.table],
                None,
                Some(MAX_LISTING_BYTES),
            )
            .map_err(super::classify)?;
        if !matches_managed_policy_bytes(ruleset, &bytes) {
            return Err(rejected());
        }
        Ok(())
    }

    /// Read the exact, silent table for the pinned plans while the same
    /// hold instance is present in the bound namespace. This observes
    /// filters only. The caller still needs route, DNS, and startup evidence.
    pub fn inspect_managed_plans_while_held(
        &self,
        plans: &[EnforcementPlan],
        hold: &NftManagedHoldPlan,
        binding: &NftManagedHoldBinding,
    ) -> Result<(), NftApplyError> {
        let ruleset = lower_managed_plans(plans)?;
        let observation = HoldMutation::begin(binding)?;
        let held = self
            .inspect_managed_hold(hold)?
            .ok_or_else(|| NftApplyError::Rejected {
                detail: "managed hold is absent".into(),
            })?;
        observation.verify()?;
        self.inspect_managed_policy(&ruleset)?;
        if self.inspect_managed_hold(hold)?.as_ref() != Some(&held) {
            return Err(NftApplyError::Rejected {
                detail: "managed hold changed during policy readback".into(),
            });
        }
        observation.verify()
    }
}

#[cfg(target_os = "linux")]
fn lower_managed_plans(plans: &[EnforcementPlan]) -> Result<NftRuleset, NftApplyError> {
    use std::collections::BTreeSet;

    let unsupported = || NftApplyError::Rejected {
        detail: "managed policy needs complete static Linux UID and host plans".into(),
    };
    if plans.is_empty()
        || plans.len() > MAX_RULES
        || plans
            .iter()
            .fold(0usize, |total, plan| total.saturating_add(plan.flows.len()))
            > MAX_RULES
    {
        return Err(unsupported());
    }
    let mut subjects = BTreeSet::new();
    for plan in plans {
        let uid = plan
            .principal
            .as_unix_uid()
            .filter(|&uid| (1000..=60_000).contains(&uid))
            .ok_or_else(unsupported)?;
        if plan.principal != UserPrincipal::from_linux_uid(uid)
            || !subjects.insert(uid)
            || !plan.routes.is_empty()
            || !plan.policy_rules.is_empty()
            || plan.flows.iter().any(|flow| {
                !matches!(&flow.principal, PrincipalScope::User(user) if *user == plan.principal)
                    || flow.app != AppScope::Any
                    || flow.egress != EgressConstraint::Any
                    || flow.coverage != Coverage::AllPackets
            })
        {
            return Err(unsupported());
        }
    }
    let lowered = crate::lower_linux::lower_plans(plans, &Default::default());
    if lowered.unsupported.is_empty() {
        Ok(lowered.ruleset)
    } else {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft_ir::{NftMatch, NftRule, NftRuleset, NftVerdict};

    fn expected_managed_listing(ruleset: &NftRuleset) -> Option<Value> {
        let mut rows = vec![json!({"metainfo": {"json_schema_version": 1}})];
        for (index, mut row) in expected_objects(ruleset)?.into_iter().enumerate() {
            let body = row.as_object_mut()?.values_mut().next()?.as_object_mut()?;
            body.insert("handle".into(), json!(index + 1));
            rows.push(row);
        }
        Some(json!({"nftables": rows}))
    }

    fn ruleset() -> NftRuleset {
        NftRuleset {
            family: crate::nft_ir::NftFamily::Inet,
            table: "nrr".into(),
            chain: "output".into(),
            rules: vec![NftRule {
                matches: vec![
                    NftMatch::SkUid(1001),
                    NftMatch::DstV4 {
                        net: "192.0.2.1".parse().expect("address"),
                        prefix: 32,
                    },
                ],
                verdict: NftVerdict::Drop,
                comment: "test".into(),
            }],
            forward: vec![],
        }
    }

    #[test]
    fn managed_policy_rejects_same_count_with_a_different_destination() {
        let expected = ruleset();
        let mut other = ruleset();
        other.rules[0].matches[1] = NftMatch::DstV4 {
            net: "192.0.2.2".parse().expect("address"),
            prefix: 32,
        };
        let listing = expected_managed_listing(&other).expect("fixture");
        assert!(!matches_managed_policy_listing(&expected, &listing));
    }

    fn plans_for_two_users() -> [nrr_platform_api::enforcement::EnforcementPlan; 2] {
        use nrr_platform_api::enforcement::{
            AppScope, Coverage, DstMatch, EgressConstraint, EnforcementPlan, FlowMatch, FlowRule,
            Precedence, PrecedenceClass, PrincipalScope, UserPrincipal, Verdict,
        };

        [1001, 1002].map(|uid| {
            let principal = UserPrincipal::from_linux_uid(uid);
            EnforcementPlan {
                principal: principal.clone(),
                flows: vec![FlowRule {
                    verdict: Verdict::Block,
                    precedence: Precedence {
                        class: PrecedenceClass::HardBlock,
                        ordinal: 1,
                    },
                    flow: FlowMatch {
                        dst: DstMatch::HostV4([192, 0, 2, 1].into()),
                        dst_port: None,
                        protocol: None,
                    },
                    principal: PrincipalScope::User(principal),
                    app: AppScope::Any,
                    egress: EgressConstraint::Any,
                    coverage: Coverage::AllPackets,
                    observed_by_program: false,
                }],
                routes: vec![],
                policy_rules: vec![],
            }
        })
    }

    fn lowered_policy_for_two_users() -> NftRuleset {
        let plans = plans_for_two_users();
        let lowered = crate::lower_linux::lower_plans(&plans, &Default::default());
        assert!(lowered.unsupported.is_empty());
        lowered.ruleset
    }

    #[test]
    fn managed_policy_readback_accepts_the_native_lowering_for_two_users() {
        let ruleset = lowered_policy_for_two_users();
        let mut listing = expected_managed_listing(&ruleset)
            .expect("the native rules for both UIDs must be verifiable");
        assert!(matches_managed_policy_listing(&ruleset, &listing));
        let second_subject = listing["nftables"]
            .as_array_mut()
            .expect("nftables objects")
            .iter_mut()
            .filter_map(|row| row.get_mut("rule"))
            .find(|row| row["expr"][0]["match"]["right"] == 1002)
            .expect("second subject match");
        second_subject["expr"][0]["match"]["right"] = json!(1001);
        assert!(!matches_managed_policy_listing(&ruleset, &listing));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root and a private network namespace with no NRR table"]
    fn managed_policy_readback_compares_actual_owners_in_the_kernel() {
        let namespace = std::fs::read_link("/proc/self/ns/net").expect("current namespace");
        let initial_namespace = std::fs::read_link("/proc/1/ns/net").expect("initial namespace");
        assert_ne!(
            namespace, initial_namespace,
            "must run in an isolated namespace"
        );

        let cli = super::super::NftCliEnforcement::new();
        let tables = cli
            .run(
                &["-j", "-n", "-a", "list", "tables", "inet"],
                None,
                Some(MAX_LISTING_BYTES),
            )
            .expect("read namespace tables before installing the test policy");
        assert!(
            crate::nft_managed_hold::table_index(&tables).is_some_and(|tables| tables.is_empty()),
            "must run with no existing inet tables"
        );
        let mut ruleset = lowered_policy_for_two_users();
        let batch = render_batch_with(&ruleset, DropReporting::Silent);
        cli.apply_json(&super::super::batch_json(&batch).expect("encode rules"))
            .expect("install into the test namespace");
        cli.inspect_managed_policy(&ruleset)
            .expect("read back both users' kernel rules");

        ruleset.rules[2].matches[0] = NftMatch::SkUid(1003);
        assert!(cli.inspect_managed_policy(&ruleset).is_err());

        let binding = NftManagedHoldBinding::capture().expect("test namespace binding");
        let hold = NftManagedHoldPlan::new(
            [7; 32],
            &[(
                UserPrincipal::from_linux_uid(1001),
                "192.0.2.1".parse().expect("address"),
            )],
        )
        .expect("hold plan");
        assert!(cli
            .inspect_managed_plans_while_held(&plans_for_two_users(), &hold, &binding)
            .is_err());
        cli.create_managed_hold(&hold, &binding)
            .expect("install the test hold");
        cli.inspect_managed_plans_while_held(&plans_for_two_users(), &hold, &binding)
            .expect("match the native plans with protection still held");
    }

    #[test]
    fn managed_policy_rejects_extra_objects_and_unknown_conditions() {
        let expected = ruleset();
        let listing = expected_managed_listing(&expected).expect("fixture");
        assert!(matches_managed_policy_listing(&expected, &listing));
        let mut extra = listing.clone();
        extra["nftables"]
            .as_array_mut()
            .expect("objects")
            .push(serde_json::json!({"table": {"family":"inet","name":"foreign","handle":999}}));
        assert!(!matches_managed_policy_listing(&expected, &extra));
        let mut changed = listing;
        let rule = changed["nftables"]
            .as_array_mut()
            .expect("objects")
            .iter_mut()
            .find_map(|row| row.get_mut("rule"))
            .expect("rule");
        rule["unknown"] = serde_json::json!(true);
        assert!(!matches_managed_policy_listing(&expected, &changed));
    }

    #[test]
    fn managed_policy_requires_the_entire_chain_and_exact_supported_scope() {
        let expected = ruleset();
        let listing = expected_managed_listing(&expected).expect("fixture");
        let mut changed = listing.clone();
        let chain = changed["nftables"]
            .as_array_mut()
            .expect("objects")
            .iter_mut()
            .find_map(|row| row.get_mut("chain"))
            .expect("chain");
        chain["prio"] = json!(0);
        assert!(!matches_managed_policy_listing(&expected, &changed));
        let mut missing_handle = listing;
        missing_handle["nftables"].as_array_mut().expect("objects")[1]["table"]
            .as_object_mut()
            .expect("table")
            .remove("handle");
        assert!(!matches_managed_policy_listing(&expected, &missing_handle));

        let mut broad = expected.clone();
        broad.rules[0].matches.remove(0);
        assert!(expected_objects(&broad).is_none());
        broad = expected;
        broad.forward.push(broad.rules[0].clone());
        assert!(expected_objects(&broad).is_none());
    }

    #[test]
    fn managed_policy_bytes_reject_malformed_and_oversized_input() {
        let expected = ruleset();
        let listing = expected_managed_listing(&expected).expect("fixture");
        let bytes = serde_json::to_vec(&listing).expect("serialize");
        assert!(matches_managed_policy_bytes(&expected, &bytes));
        assert!(!matches_managed_policy_bytes(&expected, b"{"));
        let mut oversized = bytes;
        oversized.resize(MAX_LISTING_BYTES + 1, b' ');
        assert!(!matches_managed_policy_bytes(&expected, &oversized));
    }
}
