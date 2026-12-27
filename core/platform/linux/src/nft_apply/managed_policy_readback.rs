//! Strict, read-only comparison of a bounded ordinary NRR table.

use serde_json::{json, Value};

use super::{render_batch_with, DropReporting};
use crate::nft_ir::{NftMatch, NftRuleset, NftVerdict};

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
        || ruleset.rules.iter().any(|rule| {
            !matches!(rule.verdict, NftVerdict::Accept | NftVerdict::Drop)
                || rule.comment.len() > 256
                || rule.matches.len() != 2
                || rule.matches.iter().filter(|m| matches!(m, NftMatch::SkUid(1000..=60_000))).count() != 1
                || rule.matches.iter().filter(|m| matches!(m,
                    NftMatch::DstV4 { prefix: 32, net } if !net.is_unspecified() && !net.is_loopback() && !net.is_multicast() && !net.is_broadcast() && !net.is_link_local()
                ) || matches!(m,
                    NftMatch::DstV6 { prefix: 128, net } if !net.is_unspecified() && !net.is_loopback() && !net.is_multicast() && !net.is_unicast_link_local() && net.to_ipv4_mapped().is_none()
                )).count() != 1
                || rule.matches.iter().any(|condition| !matches!(
                    condition,
                    NftMatch::SkUid(_)
                        | NftMatch::DstV4 { prefix: 32, .. }
                        | NftMatch::DstV6 { prefix: 128, .. }
                ))
        })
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
                rules.push(json!({ "rule": body }));
            }
            _ => return None,
        }
    }
    let mut objects = vec![table?, chain?];
    objects.extend(rules);
    Some(objects)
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
