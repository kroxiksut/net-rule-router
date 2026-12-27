//! A bounded nftables hold description. It has no installation or release
//! authority and does not establish that the kernel enforces the description.

#[cfg(any(target_os = "linux", feature = "fuzzing"))]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::IpAddr;
#[cfg(any(target_os = "linux", feature = "fuzzing"))]
use std::num::NonZeroU64;

use nrr_platform_api::enforcement::UserPrincipal;
use serde_json::{json, Value};

const MAX_SCOPES: usize = 4_096;
pub const MAX_LISTING_BYTES: usize = 4 * 1024 * 1024;
const CHAIN: &str = "hold";
const COMMENT: &str = "nrr managed hold v1";

/// Parse the bounded output of `nft -j -n -a list tables inet`.
#[cfg(any(target_os = "linux", feature = "fuzzing"))]
pub(crate) fn table_index(bytes: &[u8]) -> Option<BTreeMap<String, NonZeroU64>> {
    if bytes.len() > MAX_LISTING_BYTES {
        return None;
    }
    let listing: Value = serde_json::from_slice(bytes).ok()?;
    let items = listing
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("nftables")?
        .as_array()?;
    let (meta, tables) = items.split_first()?;
    let meta = meta
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("metainfo")?
        .as_object()?;
    if meta.get("json_schema_version")?.as_u64()? != 1 {
        return None;
    }
    let mut result = BTreeMap::new();
    let mut handles = BTreeSet::new();
    for item in tables {
        let table = item
            .as_object()
            .filter(|o| o.len() == 1)?
            .get("table")?
            .as_object()?;
        if table.get("family")?.as_str()? != "inet" {
            return None;
        }
        let name = table.get("name")?.as_str().filter(|s| !s.is_empty())?;
        let handle = NonZeroU64::new(table.get("handle")?.as_u64()?)?;
        if result.insert(name.to_owned(), handle).is_some() || !handles.insert(handle) {
            return None;
        }
    }
    Some(result)
}

/// Exercise the production table-index parser from the fuzz workspace.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_table_index(bytes: &[u8]) -> bool {
    table_index(bytes).is_some()
}

/// A separate output-hook table for exact UID/destination pairs. It does not
/// cover forwarded traffic, unknown socket owners, or a reboot. The caller
/// must establish those boundaries and bootstrap availability independently.
pub struct NftManagedHoldPlan {
    table: String,
    scopes: Vec<(u32, IpAddr)>,
}

impl NftManagedHoldPlan {
    pub fn new(nonce: [u8; 32], scopes: &[(UserPrincipal, IpAddr)]) -> Result<Self, String> {
        if nonce == [0; 32] || scopes.is_empty() || scopes.len() > MAX_SCOPES {
            return Err("invalid managed nft hold binding or scope count".into());
        }
        let mut pairs = BTreeSet::new();
        for (principal, address) in scopes {
            let uid = principal
                .as_unix_uid()
                .filter(|&uid| (1000..=60_000).contains(&uid))
                .filter(|&uid| UserPrincipal::from_linux_uid(uid) == *principal)
                .ok_or("managed nft hold requires a regular Linux UID")?;
            let invalid = match address {
                IpAddr::V4(ip) => {
                    ip.is_unspecified()
                        || ip.is_loopback()
                        || ip.is_multicast()
                        || ip.is_broadcast()
                        || ip.is_link_local()
                }
                IpAddr::V6(ip) => {
                    ip.is_unspecified()
                        || ip.is_loopback()
                        || ip.is_multicast()
                        || ip.is_unicast_link_local()
                        || ip.to_ipv4_mapped().is_some()
                }
            };
            if invalid || !pairs.insert((uid, *address)) {
                return Err("invalid or duplicate managed nft hold scope".into());
            }
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut table = String::from("nrr_mh_");
        for byte in nonce {
            table.push(HEX[usize::from(byte >> 4)] as char);
            table.push(HEX[usize::from(byte & 15)] as char);
        }
        Ok(Self {
            table,
            scopes: pairs.into_iter().collect(),
        })
    }

    pub fn table_name(&self) -> &str {
        &self.table
    }

    /// An exclusive create followed by additions in one nft transaction.
    /// No flush, replace, delete or permit is included. This is a description
    /// only. A matching name is not proof of ownership or release authority.
    pub fn creation_batch(&self) -> Value {
        let objects = self.objects();
        let commands: Vec<Value> = objects
            .into_iter()
            .enumerate()
            .map(|(index, object)| {
                if index == 0 {
                    json!({ "create": object })
                } else {
                    json!({ "add": object })
                }
            })
            .collect();
        json!({ "nftables": commands })
    }

    /// Compare a bounded `nft -j list table` result. Only numeric kernel
    /// handles and the leading metainfo object are ignored. Unknown fields or
    /// objects fail closed. This does not verify other tables, routing, boot
    /// persistence or the packet path.
    pub fn matches_listing_bytes(&self, bytes: &[u8]) -> bool {
        if bytes.len() > MAX_LISTING_BYTES {
            return false;
        }
        serde_json::from_slice::<Value>(bytes).is_ok_and(|listing| self.matches_listing(&listing))
    }

    /// Return the kernel's table handle only after checking the entire table.
    /// The handle identifies an instance in this network namespace, and is
    /// insufficient on its own to authorize removal.
    #[cfg(target_os = "linux")]
    pub(crate) fn matching_table_handle(&self, bytes: &[u8]) -> Option<NonZeroU64> {
        if bytes.len() > MAX_LISTING_BYTES {
            return None;
        }
        let listing = serde_json::from_slice::<Value>(bytes).ok()?;
        if !self.matches_listing(&listing) {
            return None;
        }
        listing
            .get("nftables")?
            .as_array()?
            .get(1)?
            .get("table")?
            .get("handle")?
            .as_u64()
            .and_then(NonZeroU64::new)
    }

    fn matches_listing(&self, listing: &Value) -> bool {
        let Some(items) = listing
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.get("nftables"))
            .and_then(Value::as_array)
        else {
            return false;
        };
        if !items.first().is_some_and(|item| {
            item.as_object().is_some_and(|o| {
                o.len() == 1
                    && o.get("metainfo").is_some_and(|meta| {
                        meta.get("json_schema_version").and_then(Value::as_u64) == Some(1)
                    })
            })
        }) {
            return false;
        }
        let items = &items[1..];
        let expected = self.objects();
        if items.len() != expected.len() {
            return false;
        }
        items.iter().zip(expected).all(|(item, expected)| {
            let Some(mut item) = item.as_object().cloned() else {
                return false;
            };
            if item.len() != 1 {
                return false;
            }
            let Some(body) = item.values_mut().next().and_then(Value::as_object_mut) else {
                return false;
            };
            if body
                .remove("handle")
                .and_then(|handle| handle.as_u64())
                .is_none_or(|handle| handle == 0)
            {
                return false;
            }
            Value::Object(item) == expected
        })
    }

    fn objects(&self) -> Vec<Value> {
        let mut objects = Vec::with_capacity(self.scopes.len() + 2);
        objects.push(json!({ "table": { "family": "inet", "name": self.table } }));
        objects.push(json!({ "chain": {
            "family": "inet", "table": self.table, "name": CHAIN,
            "type": "filter", "hook": "output", "prio": crate::nft_ir::NRR_CHAIN_PRIORITY,
            "policy": "accept"
        }}));
        for (uid, address) in &self.scopes {
            let protocol = if address.is_ipv4() { "ip" } else { "ip6" };
            objects.push(json!({ "rule": {
                "family": "inet", "table": self.table, "chain": CHAIN, "comment": COMMENT,
                "expr": [
                    { "match": { "op": "==", "left": { "meta": { "key": "skuid" } }, "right": uid } },
                    { "match": { "op": "==", "left": { "payload": { "protocol": protocol, "field": "daddr" } }, "right": address.to_string() } },
                    { "drop": null }
                ]
            }}));
        }
        objects
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_creates_only_a_scoped_table_and_rejects_incomplete_readback() {
        let scopes = [(
            UserPrincipal::from_linux_uid(1001),
            "192.0.2.1".parse().expect("IP"),
        )];
        let plan = NftManagedHoldPlan::new([7; 32], &scopes).expect("bounded hold");
        let batch = plan.creation_batch();
        let commands = batch["nftables"].as_array().expect("commands");
        assert!(commands[0].get("create").is_some());
        assert!(commands
            .iter()
            .all(|command| command.get("flush").is_none() && command.get("delete").is_none()));
        assert!(!plan.matches_listing(&serde_json::json!({"nftables": []})));
        let text = batch.to_string();
        assert!(serde_json::from_str::<nftables::schema::Nftables<'_>>(&text).is_ok());
    }

    #[test]
    fn readback_rejects_changed_rules_extra_objects_and_another_binding() {
        let scopes = [
            (
                UserPrincipal::from_linux_uid(1001),
                "192.0.2.1".parse().expect("IPv4"),
            ),
            (
                UserPrincipal::from_linux_uid(1002),
                "2001:db8::1".parse().expect("IPv6"),
            ),
        ];
        let plan = NftManagedHoldPlan::new([7; 32], &scopes).expect("hold");
        let mut objects = plan.objects();
        for (index, object) in objects.iter_mut().enumerate() {
            let body = object
                .as_object_mut()
                .expect("object")
                .values_mut()
                .next()
                .expect("body");
            body["handle"] = json!(index + 17);
        }
        objects.insert(0, json!({"metainfo": {"json_schema_version": 1}}));
        let listing = json!({"nftables": objects});
        assert!(plan.matches_listing(&listing));
        assert!(plan.matches_listing_bytes(listing.to_string().as_bytes()));
        assert!(!plan.matches_listing_bytes(b"{"));
        assert!(!plan.matches_listing_bytes(&vec![b' '; MAX_LISTING_BYTES + 1]));
        let mut missing_handle = listing.clone();
        missing_handle["nftables"][2]["chain"]
            .as_object_mut()
            .expect("chain")
            .remove("handle");
        assert!(!plan.matches_listing(&missing_handle));
        let mut zero_handle = listing.clone();
        zero_handle["nftables"][1]["table"]["handle"] = json!(0);
        assert!(!plan.matches_listing(&zero_handle));
        let mut wrong_schema = listing.clone();
        wrong_schema["nftables"][0]["metainfo"]["json_schema_version"] = json!(2);
        assert!(!plan.matches_listing(&wrong_schema));
        assert!(!NftManagedHoldPlan::new([8; 32], &scopes)
            .expect("other hold")
            .matches_listing(&listing));
        let mut changed = listing.clone();
        changed["nftables"][3]["rule"]["expr"][2] = json!({"accept": null});
        assert!(!plan.matches_listing(&changed));
        let mut extra = listing.clone();
        extra["nftables"]
            .as_array_mut()
            .expect("array")
            .push(json!({"rule": {}}));
        assert!(!plan.matches_listing(&extra));
        let mut reordered = listing;
        reordered["nftables"]
            .as_array_mut()
            .expect("array")
            .swap(3, 4);
        assert!(!plan.matches_listing(&reordered));
    }

    #[test]
    fn hold_refuses_ambiguous_scopes_and_unbound_attempts() {
        let address: IpAddr = "192.0.2.1".parse().expect("IP");
        let scope = (UserPrincipal::from_linux_uid(1001), address);
        assert!(NftManagedHoldPlan::new([0; 32], std::slice::from_ref(&scope)).is_err());
        assert!(NftManagedHoldPlan::new([1; 32], &[]).is_err());
        assert!(NftManagedHoldPlan::new([1; 32], &[scope.clone(), scope]).is_err());
        assert!(
            NftManagedHoldPlan::new([1; 32], &[(UserPrincipal::from_linux_uid(0), address)])
                .is_err()
        );
        assert!(NftManagedHoldPlan::new(
            [1; 32],
            &[(
                UserPrincipal::from_linux_uid(1001),
                "127.0.0.1".parse().expect("IP")
            )]
        )
        .is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_hold_never_deletes_after_an_unconfirmed_readback() {
        use crate::nft_apply::NftCliEnforcement;
        use std::time::Duration;

        let scopes = [(
            UserPrincipal::from_linux_uid(1001),
            "192.0.2.1".parse().expect("IP"),
        )];
        let plan = NftManagedHoldPlan::new([7; 32], &scopes).expect("hold");
        let dir = tempfile::tempdir().expect("fixture");
        let calls = dir.path().join("calls");
        let batch = dir.path().join("batch");
        let listing = dir.path().join("listing");
        let mut objects = plan.objects();
        for (index, object) in objects.iter_mut().enumerate() {
            let body = object
                .as_object_mut()
                .expect("object")
                .values_mut()
                .next()
                .expect("body");
            body["handle"] = json!(index + 1);
        }
        objects.insert(0, json!({"metainfo": {"json_schema_version": 1}}));
        std::fs::write(&listing, json!({"nftables": objects}).to_string()).expect("listing");
        let script: &'static str = Box::leak(
            format!(
                r#"case "$*" in
                    '-j -f -') printf 'create\n' >> '{calls}'; cat > '{batch}';;
                    '-j -n -a list table inet {name}') printf 'read\n' >> '{calls}'; cat '{listing}';;
                    *) printf 'unexpected\n' >> '{calls}'; exit 7;;
                esac"#,
                calls = calls.display(),
                batch = batch.display(),
                listing = listing.display(),
                name = plan.table_name(),
            )
            .into_boxed_str(),
        );
        let args = Box::leak(Box::new(["-c", script, "nft"]));
        let cli = NftCliEnforcement::with_program("/bin/sh", args, Duration::from_secs(5));
        let _serial = crate::nft_apply::managed_hold_test_serial();
        let binding = crate::nft_apply::NftManagedHoldBinding::capture().expect("kernel identity");
        cli.create_managed_hold(&plan, &binding)
            .expect("exact readback");
        let submitted: Value =
            serde_json::from_slice(&std::fs::read(&batch).expect("batch")).expect("JSON");
        assert_eq!(submitted, plan.creation_batch());
        std::fs::write(&listing, b"{}").expect("broken listing");
        assert!(cli.create_managed_hold(&plan, &binding).is_err());
        assert_eq!(
            std::fs::read_to_string(calls).expect("calls"),
            "create\nread\ncreate\nread\n"
        );
    }
}
