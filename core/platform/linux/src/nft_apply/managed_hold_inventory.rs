//! Read-only verification of the managed-hold namespace.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use super::managed_hold_context::{HoldMutation, NftManagedHoldBinding};
use super::{classify, NftApplyError, NftCliEnforcement};
use crate::nft_managed_hold::{table_index, NftManagedHoldPlan, MAX_LISTING_BYTES};

const MAX_HOLDS: usize = 64;
const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(20);

fn rejected(detail: &str) -> NftApplyError {
    NftApplyError::Rejected {
        detail: detail.to_owned(),
    }
}

/// A bounded observation of the exact managed hold tables in one boot and
/// network namespace. It does not establish ownership, release authority,
/// ordinary policy coverage or the path of any packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftManagedHoldInventory {
    binding: NftManagedHoldBinding,
    tables: BTreeMap<String, NonZeroU64>,
}

impl NftManagedHoldInventory {
    pub fn binding(&self) -> &NftManagedHoldBinding {
        &self.binding
    }

    pub fn tables(&self) -> &BTreeMap<String, NonZeroU64> {
        &self.tables
    }
}

fn validate_inventory(
    expected: &[NftManagedHoldPlan],
    index: &BTreeMap<String, NonZeroU64>,
) -> Result<BTreeMap<String, NonZeroU64>, NftApplyError> {
    if expected.len() > MAX_HOLDS {
        return Err(rejected("managed hold inventory exceeds its limit"));
    }
    let mut tables = BTreeMap::new();
    let mut handles = BTreeSet::new();
    for plan in expected {
        let name = plan.table_name();
        let handle = index
            .get(name)
            .copied()
            .ok_or_else(|| rejected("expected managed hold table is missing"))?;
        if tables.insert(name.to_owned(), handle).is_some() || !handles.insert(handle) {
            return Err(rejected("duplicate managed hold table or handle"));
        }
    }
    if index
        .keys()
        .any(|name| name.starts_with("nrr_mh_") && !tables.contains_key(name))
    {
        return Err(rejected("unexpected managed hold table"));
    }
    Ok(tables)
}

impl NftCliEnforcement {
    /// Read all expected managed hold tables twice under the local mutation
    /// gate. Reject unknown names, incomplete listings, changed handles and
    /// changed context. Other privileged writers can still change state after
    /// this observation, so callers must revalidate at the operation boundary.
    pub fn inspect_managed_hold_inventory(
        &self,
        expected: &[NftManagedHoldPlan],
        binding: &NftManagedHoldBinding,
    ) -> Result<NftManagedHoldInventory, NftApplyError> {
        if expected.len() > MAX_HOLDS {
            return Err(rejected("managed hold inventory exceeds its limit"));
        }
        let observation = HoldMutation::begin(binding)?;
        let started = Instant::now();
        let budget = self.timeout.min(SNAPSHOT_TIMEOUT);
        let mut bytes_read = 0usize;
        let mut read = |args: &[&str]| -> Result<Vec<u8>, NftApplyError> {
            let remaining_time = budget
                .checked_sub(started.elapsed())
                .filter(|time| !time.is_zero())
                .ok_or_else(|| rejected("managed hold inventory deadline expired"))?;
            let remaining_bytes = MAX_TOTAL_BYTES
                .checked_sub(bytes_read)
                .filter(|size| *size > 0)
                .ok_or_else(|| rejected("managed hold inventory exceeds its byte limit"))?;
            let cli = Self {
                timeout: remaining_time,
                ..*self
            };
            let bytes = cli
                .run(args, None, Some(remaining_bytes.min(MAX_LISTING_BYTES)))
                .map_err(classify)?;
            bytes_read = bytes_read.saturating_add(bytes.len());
            if started.elapsed() > budget || bytes_read > MAX_TOTAL_BYTES {
                return Err(rejected(
                    "managed hold inventory expired or exceeds its byte limit",
                ));
            }
            Ok(bytes)
        };
        let index = read(&["-j", "-n", "-a", "list", "tables", "inet"])?;
        let index =
            table_index(&index).ok_or_else(|| rejected("managed hold table index is malformed"))?;
        let tables = validate_inventory(expected, &index)?;
        for _ in 0..2 {
            for plan in expected {
                let bytes = read(&["-j", "-n", "-a", "list", "table", "inet", plan.table_name()])?;
                let handle = plan
                    .matching_table_handle(&bytes)
                    .ok_or_else(|| rejected("managed hold table differs from its plan"))?;
                if tables.get(plan.table_name()) != Some(&handle) {
                    return Err(rejected("managed hold table instance changed"));
                }
            }
            let index = read(&["-j", "-n", "-a", "list", "tables", "inet"])?;
            let index = table_index(&index)
                .ok_or_else(|| rejected("managed hold table index is malformed"))?;
            if validate_inventory(expected, &index)? != tables {
                return Err(rejected("managed hold table inventory changed"));
            }
        }
        observation.verify()?;
        Ok(NftManagedHoldInventory {
            binding: binding.clone(),
            tables,
        })
    }
}

#[cfg(test)]
mod tests {
    use nrr_platform_api::enforcement::UserPrincipal;

    use super::*;
    use crate::nft_managed_hold::NftManagedHoldPlan;

    fn plan(nonce: u8) -> NftManagedHoldPlan {
        NftManagedHoldPlan::new(
            [nonce; 32],
            &[(
                UserPrincipal::from_linux_uid(1001),
                "192.0.2.1".parse().expect("destination"),
            )],
        )
        .expect("hold")
    }

    #[test]
    fn managed_inventory_requires_every_expected_table_and_no_extra_candidates() {
        let expected = [plan(7), plan(8)];
        let handle = NonZeroU64::new(1).expect("handle");
        let second_handle = NonZeroU64::new(2).expect("handle");
        let mut index = BTreeMap::new();
        index.insert(expected[0].table_name().to_owned(), handle);
        assert!(validate_inventory(&expected, &index).is_err());
        index.insert(expected[1].table_name().to_owned(), second_handle);
        index.insert(
            "unrelated_table".into(),
            NonZeroU64::new(3).expect("handle"),
        );
        assert!(validate_inventory(&expected, &index).is_ok());
        index.insert(
            plan(9).table_name().to_owned(),
            NonZeroU64::new(4).expect("handle"),
        );
        assert!(validate_inventory(&expected, &index).is_err());
    }

    #[test]
    fn managed_inventory_rejects_duplicate_expected_tables_and_handles() {
        let expected = [plan(7), plan(7)];
        let mut index = BTreeMap::new();
        index.insert(
            expected[0].table_name().to_owned(),
            NonZeroU64::new(1).expect("handle"),
        );
        assert!(validate_inventory(&expected, &index).is_err());
        let expected = [plan(7), plan(8)];
        index.insert(
            expected[1].table_name().to_owned(),
            NonZeroU64::new(1).expect("handle"),
        );
        assert!(validate_inventory(&expected, &index).is_err());
    }

    #[test]
    fn managed_inventory_reads_complete_tables_without_submitting() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan(7);
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        let batch = plan.creation_batch();
        let mut objects = vec![serde_json::json!({"metainfo": {"json_schema_version": 1}})];
        for (index, command) in batch["nftables"]
            .as_array()
            .expect("commands")
            .iter()
            .enumerate()
        {
            let mut object = command
                .get("create")
                .or_else(|| command.get("add"))
                .expect("operation")
                .clone();
            let body = object
                .as_object_mut()
                .expect("object")
                .values_mut()
                .next()
                .expect("body");
            body["handle"] = serde_json::json!(index as u64 + 2);
            objects.push(object);
        }
        let index = serde_json::json!({"nftables": [objects[0].clone(), objects[1].clone()]});
        let full = serde_json::json!({"nftables": objects});
        std::fs::write(dir.path().join("index"), index.to_string()).expect("index");
        std::fs::write(dir.path().join("full"), full.to_string()).expect("full table");
        let script: &'static str = Box::leak(
            format!(
                r#"case "$*" in
            '-j -n -a list tables inet') cat '{dir}/index';;
            '-j -n -a list table inet {name}') cat '{dir}/full';;
            *) touch '{dir}/unexpected'; exit 7;;
            esac"#,
                dir = dir.path().display(),
                name = plan.table_name(),
            )
            .into_boxed_str(),
        );
        let args = Box::leak(Box::new(["-c", script, "nft"]));
        let cli = NftCliEnforcement::with_program("/bin/sh", args, SNAPSHOT_TIMEOUT);
        let expected = [plan];
        let inventory = cli
            .inspect_managed_hold_inventory(&expected, &binding)
            .expect("exact inventory");
        assert_eq!(
            inventory
                .tables()
                .get(expected[0].table_name())
                .map(|h| h.get()),
            Some(2)
        );
        assert_eq!(inventory.binding(), &binding);
        std::fs::write(dir.path().join("full"), b"{}").expect("changed table");
        assert!(cli
            .inspect_managed_hold_inventory(&expected, &binding)
            .is_err());
        assert!(!dir.path().join("unexpected").exists());
    }
}
