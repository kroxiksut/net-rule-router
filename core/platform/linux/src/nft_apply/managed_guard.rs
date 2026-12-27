//! Complete readback for a distinct, single-UID transition guard.

use serde_json::{json, Value};
use std::net::IpAddr;
use std::num::NonZeroU64;

use crate::nft_ir::NRR_CHAIN_PRIORITY;

/// Exact wrong-egress guard for one UID and one destination.
/// Derive the interface from the current approved binding before each use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedEgressGuardV1 {
    attempt_id: u64,
    uid: u32,
    destination: IpAddr,
    approved_oif: u32,
}

impl ManagedEgressGuardV1 {
    pub fn new(
        attempt_id: u64,
        uid: u32,
        destination: IpAddr,
        approved_oif: NonZeroU64,
    ) -> Result<Self, super::NftApplyError> {
        validate_subject(attempt_id, uid)?;
        let approved_oif = u32::try_from(approved_oif.get())
            .ok()
            .filter(|&index| index <= i32::MAX as u32)
            .ok_or_else(|| rejected("approved interface index is outside the Linux range"))?;
        let local_or_ambiguous = match destination {
            IpAddr::V4(address) => address.is_link_local() || address.is_broadcast(),
            IpAddr::V6(address) => {
                address.is_unicast_link_local() || address.to_ipv4_mapped().is_some()
            }
        };
        if destination.is_unspecified()
            || destination.is_multicast()
            || destination.is_loopback()
            || local_or_ambiguous
        {
            return Err(rejected(
                "managed egress guard needs an unambiguous unicast destination",
            ));
        }
        Ok(Self {
            attempt_id,
            uid,
            destination,
            approved_oif,
        })
    }

    pub fn table_name(&self) -> String {
        format!("nrr_managed_egress_v1_{}", self.attempt_id)
    }

    fn expression(&self) -> Value {
        let protocol = if self.destination.is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        json!([
            uid_expression(self.uid),
            {"match": {
                "op": "==",
                "left": {"payload": {"protocol": protocol, "field": "daddr"}},
                "right": self.destination.to_string()
            }},
            {"match": {
                "op": "!=",
                "left": {"meta": {"key": "oif"}},
                "right": self.approved_oif
            }},
            {"drop": null}
        ])
    }

    fn create_batch(&self) -> Value {
        let name = self.table_name();
        json!({"nftables": [
            {"create": {"table": table_spec(&name)}},
            {"create": {"chain": chain_spec(&name)}},
            {"add": {"rule": rule_spec(&name, self.expression())}}
        ]})
    }
}

fn rejected(detail: &str) -> super::NftApplyError {
    super::NftApplyError::Rejected {
        detail: detail.to_owned(),
    }
}

fn validate_subject(attempt_id: u64, uid: u32) -> Result<(), super::NftApplyError> {
    if attempt_id == 0 || uid == 0 || uid == u32::MAX {
        return Err(rejected(
            "managed guard needs a valid attempt and non-root UID",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl super::NftCliEnforcement {
    /// Create an exclusive, separately bound hold and read it back. A failed
    /// reply can leave the table installed. Never compensate by deleting it.
    /// No production transition may use this until boot recovery and
    /// independently authorized release have been implemented.
    pub fn create_managed_hold(
        &self,
        expected: &crate::nft_managed_hold::NftManagedHoldPlan,
        binding: &super::managed_hold_context::NftManagedHoldBinding,
    ) -> Result<(), super::NftApplyError> {
        let mutation = super::managed_hold_context::HoldMutation::begin(binding)?;
        self.apply_json(&expected.creation_batch().to_string())?;
        mutation.verify()?;
        self.verify_managed_hold(expected)?;
        mutation.verify()
    }

    /// Check the entire named table without adopting it or changing it.
    pub fn verify_managed_hold(
        &self,
        expected: &crate::nft_managed_hold::NftManagedHoldPlan,
    ) -> Result<(), super::NftApplyError> {
        let output = self
            .run(
                &[
                    "-j",
                    "-n",
                    "-a",
                    "list",
                    "table",
                    "inet",
                    expected.table_name(),
                ],
                None,
                Some(crate::nft_managed_hold::MAX_LISTING_BYTES),
            )
            .map_err(super::classify)?;
        if !expected.matches_listing_bytes(&output) {
            return Err(rejected(
                "managed hold table differs from the expected table",
            ));
        }
        Ok(())
    }

    /// Verify the full table for one attempt and UID. This is a read-only
    /// structural check; route, DNS, and packet-path proof remain separate.
    pub fn verify_managed_guard(
        &self,
        attempt_id: u64,
        uid: u32,
    ) -> Result<(), super::NftApplyError> {
        validate_subject(attempt_id, uid)?;
        self.verify_guard_table(&table_name(attempt_id), all_drop_expression(uid))
    }

    /// Read and check the separate V1 table without changing it.
    pub fn verify_managed_egress_guard(
        &self,
        expected: &ManagedEgressGuardV1,
    ) -> Result<(), super::NftApplyError> {
        self.verify_guard_table(&expected.table_name(), expected.expression())
    }

    /// Create a new table exclusively, then verify its complete readback.
    /// A failed submission or readback may leave a guard in place. This
    /// operation never adopts an existing table or attempts to remove one.
    pub fn create_managed_egress_guard(
        &self,
        expected: &ManagedEgressGuardV1,
    ) -> Result<(), super::NftApplyError> {
        self.apply_json(&expected.create_batch().to_string())?;
        self.verify_managed_egress_guard(expected)
    }

    fn verify_guard_table(
        &self,
        name: &str,
        expression: Value,
    ) -> Result<(), super::NftApplyError> {
        let output = self
            .run(
                &["-j", "-n", "-a", "list", "table", "inet", name],
                None,
                Some(64 * 1024),
            )
            .map_err(super::classify)?;
        let listing = serde_json::from_slice(&output)
            .map_err(|_| rejected("managed guard table listing is malformed"))?;
        if !guard_matches_table(&listing, name, expression) {
            return Err(rejected(
                "managed guard table differs from the expected guard",
            ));
        }
        Ok(())
    }
}

fn table_name(attempt_id: u64) -> String {
    format!("nrr_managed_guard_{attempt_id}")
}

fn uid_expression(uid: u32) -> Value {
    json!({"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": uid}})
}

fn all_drop_expression(uid: u32) -> Value {
    json!([uid_expression(uid), {"drop": null}])
}

fn table_spec(name: &str) -> Value {
    json!({"family": "inet", "name": name})
}

fn chain_spec(name: &str) -> Value {
    json!({
        "family": "inet", "table": name, "name": "output",
        "type": "filter", "hook": "output", "prio": NRR_CHAIN_PRIORITY, "policy": "accept"
    })
}

fn rule_spec(name: &str, expression: Value) -> Value {
    json!({"family": "inet", "table": name, "chain": "output", "expr": expression})
}

#[cfg(test)]
fn guard_matches(listing: &Value, attempt_id: u64, uid: u32) -> bool {
    guard_matches_table(listing, &table_name(attempt_id), all_drop_expression(uid))
}

fn guard_matches_table(listing: &Value, name: &str, expression: Value) -> bool {
    let Some(listing) = listing.as_object().filter(|object| object.len() == 1) else {
        return false;
    };
    let Some([meta, table, chain, rule]) = listing
        .get("nftables")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    else {
        return false;
    };
    let Some(metadata) = single_object(meta, "metainfo") else {
        return false;
    };
    if metadata.get("json_schema_version").and_then(Value::as_u64) != Some(1) {
        return false;
    }

    object_matches(table, "table", table_spec(name))
        && object_matches(chain, "chain", chain_spec(name))
        && object_matches(rule, "rule", rule_spec(name, expression))
}

fn single_object<'a>(wrapper: &'a Value, key: &str) -> Option<&'a serde_json::Map<String, Value>> {
    wrapper
        .as_object()
        .filter(|object| object.len() == 1)?
        .get(key)?
        .as_object()
}

fn object_matches(wrapper: &Value, key: &str, expected: Value) -> bool {
    let Some(mut object) = single_object(wrapper, key).cloned() else {
        return false;
    };
    let handle = object.remove("handle").and_then(|value| value.as_u64());
    handle.is_some_and(|handle| handle > 0) && Value::Object(object) == expected
}

#[cfg(test)]
const ATTEMPT_ID: u64 = 42;
#[cfg(test)]
const UID: u32 = 1001;

#[cfg(test)]
#[test]
fn egress_guard_installation_exclusively_creates_its_table_in_one_batch() {
    let expected = ManagedEgressGuardV1::new(
        ATTEMPT_ID,
        UID,
        "192.0.2.7".parse().expect("destination"),
        NonZeroU64::new(7).expect("interface"),
    )
    .expect("guard");
    let value = expected.create_batch();
    let operations = value["nftables"].as_array().expect("operations");
    assert_eq!(
        operations.first(),
        Some(&json!({"create": {"table": {"family": "inet", "name": expected.table_name()}}}))
    );
    assert_eq!(operations.len(), 3);
    assert_eq!(operations[1]["create"]["chain"]["hook"], "output");
    assert_eq!(operations[2]["add"]["rule"]["expr"], expected.expression());
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn egress_guard_failure_never_submits_a_cleanup_or_adopts_a_collision() {
    let expected = ManagedEgressGuardV1::new(
        ATTEMPT_ID,
        UID,
        "192.0.2.7".parse().expect("destination"),
        NonZeroU64::new(7).expect("interface"),
    )
    .expect("guard");
    let dir = tempfile::tempdir().expect("command fixture");
    let commands = dir.path().join("commands");
    let batch = dir.path().join("batch");

    for (create_result, expected_calls) in [
        ("exit 0", "create\nread\n"),
        ("printf 'File exists' >&2; exit 1", "create\n"),
    ] {
        std::fs::write(&commands, "").expect("empty command log");
        let script: &'static str = Box::leak(
            format!(
                r#"case "$*" in
                    '-j -f -') printf 'create\n' >> '{commands}'; cat > '{batch}'; {create_result};;
                    '-j -n -a list table inet {name}') printf 'read\n' >> '{commands}'; printf '{{}}';;
                    *) printf 'unexpected\n' >> '{commands}'; exit 7;;
                esac"#,
                commands = commands.display(),
                batch = batch.display(),
                name = expected.table_name(),
            )
            .into_boxed_str(),
        );
        let args = Box::leak(Box::new(["-c", script, "nft"]));
        let cli = super::NftCliEnforcement::with_program("/bin/sh", args, super::NFT_TIMEOUT);
        assert!(cli.create_managed_egress_guard(&expected).is_err());
        assert_eq!(
            std::fs::read_to_string(&commands).expect("commands"),
            expected_calls
        );
        assert_eq!(
            std::fs::read_to_string(&batch).expect("submitted batch"),
            expected.create_batch().to_string()
        );
    }
}

#[cfg(test)]
fn fixture() -> Value {
    json!({"nftables": [
        {"metainfo": {"json_schema_version": 1, "version": "1.1.0"}},
        {"table": {"family": "inet", "name": "nrr_managed_guard_42", "handle": 2}},
        {"chain": {
            "family": "inet", "table": "nrr_managed_guard_42", "name": "output",
            "handle": 3, "type": "filter", "hook": "output", "prio": -10, "policy": "accept"
        }},
        {"rule": {
            "family": "inet", "table": "nrr_managed_guard_42", "chain": "output",
            "handle": 4,
            "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1001}},
                {"drop": null}
            ]
        }}
    ]})
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn installed_guard_rejects_an_unknown_expression() {
    fn cli(listing: &Value) -> super::NftCliEnforcement {
        let script: &'static str = Box::leak(
            format!("test \"$*\" = '-j -n -a list table inet nrr_managed_guard_42' || exit 7; printf '%s' '{listing}'")
                .into_boxed_str(),
        );
        let args = Box::leak(Box::new(["-c", script, "nft"]));
        super::NftCliEnforcement::with_program("/bin/sh", args, super::NFT_TIMEOUT)
    }

    let mut listing = fixture();
    cli(&listing)
        .verify_managed_guard(ATTEMPT_ID, UID)
        .expect("exact table");
    listing["nftables"][3]["rule"]["expr"][0] =
        json!({"unknown_match": {"key": "skuid", "value": UID}});
    assert!(cli(&listing).verify_managed_guard(ATTEMPT_ID, UID).is_err());
}

#[test]
fn wrong_egress_guard_requires_a_single_destination_and_interface_inequality() {
    let mut listing = fixture();
    let expected = ManagedEgressGuardV1::new(
        ATTEMPT_ID,
        UID,
        "192.0.2.7".parse().expect("destination"),
        NonZeroU64::new(7).expect("interface"),
    )
    .expect("guard");
    let name = "nrr_managed_egress_v1_42";
    assert_eq!(expected.table_name(), name);
    listing["nftables"][1]["table"]["name"] = json!(name);
    listing["nftables"][2]["chain"]["table"] = json!(name);
    listing["nftables"][3]["rule"]["table"] = json!(name);
    listing["nftables"][3]["rule"]["expr"] = json!([
        {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": UID}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.0.2.7"}},
        {"match": {"op": "!=", "left": {"meta": {"key": "oif"}}, "right": 7}},
        {"drop": null}
    ]);
    assert!(guard_matches_table(&listing, name, expected.expression()));
    assert!(!guard_matches(&listing, ATTEMPT_ID, UID));

    let mut reversed = listing.clone();
    reversed["nftables"][3]["rule"]["expr"][2]["match"]["op"] = json!("==");
    assert!(!guard_matches_table(&reversed, name, expected.expression()));
    let mut other_destination = listing.clone();
    other_destination["nftables"][3]["rule"]["expr"][1]["match"]["right"] = json!("192.0.2.8");
    assert!(!guard_matches_table(
        &other_destination,
        name,
        expected.expression()
    ));

    let ipv6 = ManagedEgressGuardV1::new(
        ATTEMPT_ID,
        UID,
        "2001:db8::7".parse().expect("IPv6 destination"),
        NonZeroU64::new(7).expect("interface"),
    )
    .expect("IPv6 guard");
    listing["nftables"][3]["rule"]["expr"][1]["match"]["left"]["payload"]["protocol"] =
        json!("ip6");
    listing["nftables"][3]["rule"]["expr"][1]["match"]["right"] = json!("2001:db8::7");
    assert!(guard_matches_table(&listing, name, ipv6.expression()));
    assert!(!guard_matches_table(&listing, name, expected.expression()));

    #[cfg(target_os = "linux")]
    {
        let script: &'static str = Box::leak(
            format!("test \"$*\" = '-j -n -a list table inet {name}' || exit 7; printf '%s' '{listing}'")
                .into_boxed_str(),
        );
        let args = Box::leak(Box::new(["-c", script, "nft"]));
        let cli = super::NftCliEnforcement::with_program("/bin/sh", args, super::NFT_TIMEOUT);
        assert!(cli.verify_managed_egress_guard(&ipv6).is_ok());
        assert!(cli.verify_managed_egress_guard(&expected).is_err());
    }

    for unsupported in ["::ffff:192.0.2.7", "fe80::7", "224.0.0.1", "127.0.0.1"] {
        assert!(ManagedEgressGuardV1::new(
            ATTEMPT_ID,
            UID,
            unsupported.parse().expect("unsupported IP fixture"),
            NonZeroU64::new(7).expect("interface"),
        )
        .is_err());
    }
}

#[test]
fn a_guard_requires_the_exact_table_hook_uid_and_drop() {
    let listing = fixture();
    assert!(guard_matches(&listing, ATTEMPT_ID, UID));
    let mut different_handle = listing.clone();
    different_handle["nftables"][3]["rule"]["handle"] = json!(999);
    assert!(guard_matches(&different_handle, ATTEMPT_ID, UID));

    let mut wrong_hook = listing.clone();
    wrong_hook["nftables"][2]["chain"]["hook"] = json!("input");
    let mut wrong_uid = listing.clone();
    wrong_uid["nftables"][3]["rule"]["expr"][0]["match"]["right"] = json!(1002);
    let mut wrong_priority = listing.clone();
    wrong_priority["nftables"][2]["chain"]["prio"] = json!(10);
    let mut wrong_verdict = listing.clone();
    wrong_verdict["nftables"][3]["rule"]["expr"][1] = json!({"accept": null});
    let mut wrong_order = listing.clone();
    wrong_order["nftables"][3]["rule"]["expr"]
        .as_array_mut()
        .expect("rule statements")
        .swap(0, 1);
    let mut extra_condition = listing.clone();
    extra_condition["nftables"][3]["rule"]["expr"]
        .as_array_mut()
        .expect("rule statements")
        .insert(
            0,
            json!({"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}),
        );

    for changed in [
        wrong_hook,
        wrong_uid,
        wrong_priority,
        wrong_verdict,
        wrong_order,
        extra_condition,
    ] {
        assert_eq!(
            changed["nftables"]
                .as_array()
                .expect("table listing")
                .iter()
                .filter(|row| row.get("rule").is_some())
                .count(),
            1
        );
        assert!(!guard_matches(&changed, ATTEMPT_ID, UID), "{changed}");
    }
    let mut extra_object = listing.clone();
    extra_object["nftables"]
        .as_array_mut()
        .expect("table listing")
        .push(json!({"set": {"name": "unexpected"}}));
    assert!(!guard_matches(&extra_object, ATTEMPT_ID, UID));
    assert!(!guard_matches(&listing, ATTEMPT_ID + 1, UID));
}
