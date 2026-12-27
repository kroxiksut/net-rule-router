//! Recovery observations and an explicitly authorized release of a managed hold.
//!
//! A matching table is not proof of ownership or permission. The service must
//! independently reconcile its durable journal, verify the target policy and
//! bootstrap conditions, and authorize release in the supplied callback.

use std::num::NonZeroU64;

use serde_json::json;

use super::managed_hold_context::{HoldMutation, NftManagedHoldBinding};
use super::{classify, NftApplyError, NftCliEnforcement};
use crate::nft_managed_hold::{table_index, NftManagedHoldPlan, MAX_LISTING_BYTES};

fn rejected(detail: &str) -> NftApplyError {
    NftApplyError::Rejected {
        detail: detail.to_owned(),
    }
}

/// A complete matching table observed in the current network namespace.
/// This is an observation, never release authority. Handles are not durable
/// across reboot or namespace changes.
#[derive(Debug, PartialEq, Eq)]
pub struct NftManagedHoldIdentity {
    table: String,
    handle: NonZeroU64,
}

impl NftManagedHoldIdentity {
    pub fn table_name(&self) -> &str {
        &self.table
    }

    pub fn table_handle(&self) -> NonZeroU64 {
        self.handle
    }
}

/// A name in the managed namespace. The name and handle do not establish
/// ownership, contents, or authority to remove the table.
#[derive(Debug, PartialEq, Eq)]
pub struct NftManagedHoldCandidate {
    table: String,
    handle: NonZeroU64,
}

impl NftManagedHoldCandidate {
    pub fn table_name(&self) -> &str {
        &self.table
    }

    pub fn table_handle(&self) -> NonZeroU64 {
        self.handle
    }
}

impl NftCliEnforcement {
    /// Observe candidate names in a pinned context. A matching prefix is
    /// deliberately not interpreted as an owned or effective hold.
    pub fn observe_managed_hold_candidates(
        &self,
        binding: &NftManagedHoldBinding,
    ) -> Result<Vec<NftManagedHoldCandidate>, NftApplyError> {
        const MAX_CANDIDATES: usize = 4096;
        let observation = HoldMutation::begin(binding)?;
        let read_index = || {
            let bytes = self
                .run(
                    &["-j", "-n", "-a", "list", "tables", "inet"],
                    None,
                    Some(MAX_LISTING_BYTES),
                )
                .map_err(classify)?;
            table_index(&bytes).ok_or_else(|| rejected("managed hold table index is malformed"))
        };
        let first = read_index()?;
        let candidates: Vec<_> = first
            .iter()
            .filter(|(name, _)| name.starts_with("nrr_mh_"))
            .map(|(name, handle)| NftManagedHoldCandidate {
                table: name.clone(),
                handle: *handle,
            })
            .take(MAX_CANDIDATES + 1)
            .collect();
        if candidates.len() > MAX_CANDIDATES {
            return Err(rejected("managed hold candidate count exceeds its limit"));
        }
        if first != read_index()? {
            return Err(rejected(
                "managed hold table index changed during observation",
            ));
        }
        observation.verify()?;
        Ok(candidates)
    }

    /// Observe the hold in the expected boot and network namespace. The local
    /// mutation gate excludes this process's concurrent hold operations while
    /// the namespace is pinned. Other privileged writers can still change nft
    /// state between reads. The result is neither release authority nor proof
    /// of the active policy or packet path.
    pub fn inspect_managed_hold_in_context(
        &self,
        expected: &NftManagedHoldPlan,
        binding: &NftManagedHoldBinding,
    ) -> Result<Option<NftManagedHoldIdentity>, NftApplyError> {
        let observation = HoldMutation::begin(binding)?;
        let identity = self.inspect_managed_hold(expected)?;
        observation.verify()?;
        Ok(identity)
    }

    /// Observe the exact expected table. Absence is established by a successful
    /// bounded table listing. A failed or malformed readback is an error.
    /// Absence after a crash does not establish that protection survived.
    pub fn inspect_managed_hold(
        &self,
        expected: &NftManagedHoldPlan,
    ) -> Result<Option<NftManagedHoldIdentity>, NftApplyError> {
        let index = self
            .run(
                &["-j", "-n", "-a", "list", "tables", "inet"],
                None,
                Some(MAX_LISTING_BYTES),
            )
            .map_err(classify)?;
        let tables =
            table_index(&index).ok_or_else(|| rejected("managed hold table index is malformed"))?;
        let Some(handle) = tables.get(expected.table_name()).copied() else {
            return Ok(None);
        };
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
                Some(MAX_LISTING_BYTES),
            )
            .map_err(classify)?;
        if expected.matching_table_handle(&output) != Some(handle) {
            return Err(rejected(
                "managed hold table changed or differs from its plan",
            ));
        }
        Ok(Some(NftManagedHoldIdentity {
            table: expected.table_name().to_owned(),
            handle,
        }))
    }

    /// Remove only the exact, freshly observed instance after the caller has
    /// independently authorized release for its durable attempt and target.
    /// The callback must return an error unless that proof is established.
    /// It must not derive permission from this observation alone.
    ///
    /// A timeout or failed readback leaves the outcome uncertain. Reconcile
    /// against the journal and live state before retrying. No compensating
    /// deletion or table-name-based deletion is performed.
    ///
    /// The read, authorization, recheck and kernel commit are separate
    /// operations. A privileged concurrent writer can change the table after
    /// the recheck. Handles also do not survive a reboot or namespace change.
    /// The process gate and pinned namespace cover this operation. Production
    /// use also requires the service's daemon and journal locks across the
    /// entire attempt, plus independently verified release authority.
    pub fn release_managed_hold_after_authorization(
        &self,
        expected: &NftManagedHoldPlan,
        binding: &NftManagedHoldBinding,
        authorize: impl FnOnce(&NftManagedHoldIdentity) -> Result<(), String>,
    ) -> Result<(), NftApplyError> {
        let mutation = HoldMutation::begin(binding)?;
        let identity = self
            .inspect_managed_hold(expected)?
            .ok_or_else(|| rejected("managed hold is absent; release requires reconciliation"))?;
        authorize(&identity).map_err(|detail| NftApplyError::Rejected { detail })?;
        mutation.verify()?;
        if self.inspect_managed_hold(expected)?.as_ref() != Some(&identity) {
            return Err(rejected(
                "managed hold instance changed during authorization",
            ));
        }
        // The JSON API accepts a table handle as an alternative to its name
        // for delete. A replacement with the same name must not be deleted.
        let batch = json!({"nftables": [
            {"delete": {"table": {"family": "inet", "handle": identity.handle.get()}}}
        ]});
        mutation.verify()?;
        self.apply_json(&batch.to_string())?;
        mutation.verify()?;
        if self.inspect_managed_hold(expected)?.is_some() {
            return Err(rejected("managed hold remains after release"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::enforcement::UserPrincipal;
    use serde_json::Value;
    use std::path::Path;

    fn plan() -> NftManagedHoldPlan {
        NftManagedHoldPlan::new(
            [7; 32],
            &[(
                UserPrincipal::from_linux_uid(1001),
                "192.0.2.1".parse().expect("destination"),
            )],
        )
        .expect("hold")
    }

    fn listing(plan: &NftManagedHoldPlan, handle: u64) -> (Value, Value) {
        let batch = plan.creation_batch();
        let mut objects = vec![json!({"metainfo": {"json_schema_version": 1}})];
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
            body["handle"] = json!(if index == 0 {
                handle
            } else {
                handle + index as u64
            });
            objects.push(object);
        }
        let index = json!({"nftables": [objects[0].clone(), objects[1].clone()]});
        (index, json!({"nftables": objects}))
    }

    fn write_listings(dir: &Path, plan: &NftManagedHoldPlan, handle: u64) {
        let (index, full) = listing(plan, handle);
        std::fs::write(dir.join("index"), index.to_string()).expect("index");
        std::fs::write(dir.join("full"), full.to_string()).expect("listing");
    }

    fn fake_cli(dir: &Path, plan: &NftManagedHoldPlan) -> NftCliEnforcement {
        let script: &'static str = Box::leak(
            format!(
                r#"case "$*" in
                '-j -n -a list tables inet')
                    if test -f '{dir}/deleted'; then
                        printf '{{"nftables":[{{"metainfo":{{"json_schema_version":1}}}}]}}'
                    else cat '{dir}/index'; fi;;
                '-j -n -a list table inet {name}') cat '{dir}/full';;
                '-j -f -') cat > '{dir}/submitted'; touch '{dir}/deleted';;
                *) exit 7;;
            esac"#,
                dir = dir.display(),
                name = plan.table_name(),
            )
            .into_boxed_str(),
        );
        let args = Box::leak(Box::new(["-c", script, "nft"]));
        NftCliEnforcement::with_program("/bin/sh", args, super::super::NFT_TIMEOUT)
    }

    #[test]
    fn candidate_inventory_does_not_hide_unrecognized_managed_names() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let (mut index, _) = listing(&plan, 2);
        index["nftables"]
            .as_array_mut()
            .expect("tables")
            .push(json!({
                "table": {"family": "inet", "name": "nrr_mh_unrecognized", "handle": 99}
            }));
        index["nftables"]
            .as_array_mut()
            .expect("tables")
            .push(json!({
                "table": {"family": "inet", "name": "unrelated", "handle": 100}
            }));
        std::fs::write(dir.path().join("index"), index.to_string()).expect("index");
        let candidates = fake_cli(dir.path(), &plan)
            .observe_managed_hold_candidates(&binding)
            .expect("candidate inventory");
        assert_eq!(candidates.len(), 2);
        assert!(candidates
            .iter()
            .any(|entry| entry.table_name() == plan.table_name()));
        assert!(candidates
            .iter()
            .any(|entry| entry.table_name() == "nrr_mh_unrecognized"
                && entry.table_handle().get() == 99));
        assert!(!dir.path().join("submitted").exists());
    }

    #[test]
    fn candidate_inventory_rejects_unreadable_or_busy_context() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let cli = fake_cli(dir.path(), &plan);
        std::fs::write(dir.path().join("index"), b"{}").expect("invalid index");
        assert!(cli.observe_managed_hold_candidates(&binding).is_err());
        std::fs::write(dir.path().join("index"), b"{\"nftables\":[]}").expect("invalid index");
        let _mutation = HoldMutation::begin(&binding).expect("managed mutation");
        assert!(cli.observe_managed_hold_candidates(&binding).is_err());
        assert!(!dir.path().join("submitted").exists());
    }

    #[test]
    fn bound_readback_rejects_a_concurrent_managed_mutation() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let cli = fake_cli(dir.path(), &plan);
        let _mutation = HoldMutation::begin(&binding).expect("managed mutation");
        assert!(cli
            .inspect_managed_hold_in_context(&plan, &binding)
            .is_err());
        assert!(!dir.path().join("submitted").exists());
    }

    #[test]
    fn bound_readback_distinguishes_absence_from_an_unreadable_table() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let cli = fake_cli(dir.path(), &plan);
        assert_eq!(
            cli.inspect_managed_hold_in_context(&plan, &binding)
                .expect("present")
                .expect("identity")
                .table_handle()
                .get(),
            2
        );
        std::fs::write(dir.path().join("full"), b"{}").expect("changed listing");
        assert!(cli
            .inspect_managed_hold_in_context(&plan, &binding)
            .is_err());
        std::fs::write(
            dir.path().join("index"),
            br#"{"nftables":[{"metainfo":{"json_schema_version":1}}]}"#,
        )
        .expect("empty index");
        assert!(cli
            .inspect_managed_hold_in_context(&plan, &binding)
            .expect("absence")
            .is_none());
        assert!(!dir.path().join("submitted").exists());
    }

    #[test]
    fn crash_recovery_distinguishes_absence_from_a_failed_or_changed_readback() {
        let plan = plan();
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let cli = fake_cli(dir.path(), &plan);
        assert_eq!(
            cli.inspect_managed_hold(&plan)
                .expect("exact")
                .expect("present")
                .table_handle()
                .get(),
            2
        );
        std::fs::write(dir.path().join("full"), b"{}").expect("changed listing");
        assert!(cli.inspect_managed_hold(&plan).is_err());
        std::fs::write(dir.path().join("index"), b"{}").expect("invalid index");
        assert!(cli.inspect_managed_hold(&plan).is_err());
        std::fs::write(
            dir.path().join("index"),
            br#"{"nftables":[{"metainfo":{"json_schema_version":1}}]}"#,
        )
        .expect("empty index");
        assert!(cli.inspect_managed_hold(&plan).expect("absence").is_none());
    }

    #[test]
    fn release_requires_independent_authorization_and_rechecks_the_instance() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let cli = fake_cli(dir.path(), &plan);
        assert!(cli
            .release_managed_hold_after_authorization(&plan, &binding, |_| {
                Err("journal pending".into())
            })
            .is_err());
        assert!(!dir.path().join("submitted").exists());
        assert!(cli
            .release_managed_hold_after_authorization(&plan, &binding, |_| {
                write_listings(dir.path(), &plan, 99);
                Ok(())
            })
            .is_err());
        assert!(!dir.path().join("submitted").exists());
        cli.release_managed_hold_after_authorization(&plan, &binding, |identity| {
            assert_eq!(identity.table_name(), plan.table_name());
            assert_eq!(identity.table_handle().get(), 99);
            Ok(())
        })
        .expect("authorized release");
        let submitted: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("submitted")).expect("batch"))
                .expect("JSON");
        assert_eq!(
            submitted,
            json!({"nftables": [{"delete": {"table": {"family": "inet", "handle": 99}}}]})
        );
        assert!(cli
            .release_managed_hold_after_authorization(&plan, &binding, |_| Ok(()))
            .is_err());
    }

    #[test]
    fn a_reentrant_release_cannot_delete_the_hold_during_authorization() {
        let _serial = super::super::managed_hold_context::test_serial();
        let plan = plan();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let dir = tempfile::tempdir().expect("fixture");
        write_listings(dir.path(), &plan, 2);
        let cli = fake_cli(dir.path(), &plan);
        let result = cli.release_managed_hold_after_authorization(&plan, &binding, |_| {
            assert!(cli
                .release_managed_hold_after_authorization(&plan, &binding, |_| Ok(()))
                .is_err());
            assert!(!dir.path().join("submitted").exists());
            Err("outer authorization refused".into())
        });
        assert!(result.is_err());
        assert!(!dir.path().join("submitted").exists());
    }

    #[test]
    fn table_index_rejects_duplicate_or_malformed_identities() {
        let (mut index, _) = listing(&plan(), 2);
        let duplicate = index["nftables"][1].clone();
        index["nftables"]
            .as_array_mut()
            .expect("array")
            .push(duplicate);
        assert!(table_index(index.to_string().as_bytes()).is_none());
        index["nftables"].as_array_mut().expect("array").pop();
        index["nftables"][1]["table"]["handle"] = json!(0);
        assert!(table_index(index.to_string().as_bytes()).is_none());
        assert!(table_index(&vec![b' '; MAX_LISTING_BYTES + 1]).is_none());
    }
}
