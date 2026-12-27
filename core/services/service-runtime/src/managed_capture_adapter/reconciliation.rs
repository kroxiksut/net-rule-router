//! Reconcile independently supplied subject inventories without treating a
//! process-local tracking table as a complete kernel inventory.

use nrr_domain::user_principal::UserPrincipal;
use nrr_storage::managed_policy_transition::MAX_SUBJECTS;

use super::AffectedPolicyCensus;
use crate::managed_policy_capture::belongs_to_current_platform;

/// Complete is an assertion by the source, not a way to make a partial
/// observation complete. In particular, a kernel source must verify both
/// ownership and the completeness of its readback before using this variant.
#[derive(Clone, Copy, Debug)]
pub enum SubjectInventory<'a> {
    Complete {
        authority: &'static str,
        principals: &'a [UserPrincipal],
    },
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InventorySnapshot {
    authority: &'static str,
    principals: Vec<UserPrincipal>,
}

impl InventorySnapshot {
    fn read(input: SubjectInventory<'_>) -> Result<Self, String> {
        let SubjectInventory::Complete {
            authority,
            principals,
        } = input
        else {
            return Err("managed subject inventory unavailable".into());
        };
        if authority.is_empty()
            || authority.len() > 64
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || principals.len() > MAX_SUBJECTS
            || principals.iter().any(|p| !belongs_to_current_platform(p))
        {
            return Err("invalid managed subject inventory".into());
        }
        let mut principals = principals.to_vec();
        principals.sort_by(|a, b| a.as_stored().cmp(b.as_stored()));
        if principals.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate managed subject inventory entry".into());
        }
        Ok(Self {
            authority,
            principals,
        })
    }
}

/// Keep the independently read evidence in the census so revalidation notices
/// changes even when the union of affected principals stays the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReconciledScope {
    desired: InventorySnapshot,
    tracked: InventorySnapshot,
    uncertain: InventorySnapshot,
    kernel: InventorySnapshot,
}

/// Prepare the union of desired subjects and verified installed subjects.
///
/// The caller must independently establish the completeness of all four
/// inventories. Tracked entries missing from kernel readback or uncertain
/// operations require reconciliation first. Verified kernel-only subjects are
/// retained so an orphaned owned policy cannot be silently omitted.
pub fn reconcile(
    desired: SubjectInventory<'_>,
    tracked: SubjectInventory<'_>,
    uncertain: SubjectInventory<'_>,
    kernel: SubjectInventory<'_>,
) -> Result<AffectedPolicyCensus, String> {
    let evidence = ReconciledScope {
        desired: InventorySnapshot::read(desired)?,
        tracked: InventorySnapshot::read(tracked)?,
        uncertain: InventorySnapshot::read(uncertain)?,
        kernel: InventorySnapshot::read(kernel)?,
    };
    if !evidence.uncertain.principals.is_empty() {
        return Err("managed installed subject state is uncertain".into());
    }
    if evidence
        .tracked
        .principals
        .iter()
        .any(|p| !evidence.kernel.principals.contains(p))
    {
        return Err("tracked managed subject is absent from kernel readback".into());
    }
    let mut affected = evidence.desired.principals.clone();
    affected.extend(evidence.kernel.principals.iter().cloned());
    affected.sort_by(|a, b| a.as_stored().cmp(b.as_stored()));
    affected.dedup();
    AffectedPolicyCensus::from_reconciled(affected, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_policy_capture::CaptureSubject;
    use nrr_domain::rules_file::HostPlatform;
    use nrr_domain::user_principal::UserPrincipal;

    fn principal(id: u32) -> UserPrincipal {
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    fn complete(principals: &[UserPrincipal]) -> SubjectInventory<'_> {
        SubjectInventory::Complete {
            authority: "test-source",
            principals,
        }
    }

    #[test]
    fn reconciliation_includes_installed_subjects_after_logout_and_owned_orphans() {
        let desired = [principal(1001)];
        let tracked = [principal(1002)];
        let kernel = [principal(1002), principal(1003)];
        let result = reconcile(
            complete(&desired),
            complete(&tracked),
            complete(&[]),
            complete(&kernel),
        )
        .expect("complete scope");
        let subjects: Vec<_> = (1001..=1003)
            .map(|id| CaptureSubject {
                principal: principal(id),
                doh_resolver_ips: vec![],
            })
            .collect();
        let expected: Vec<_> = subjects.iter().map(|s| s.principal.clone()).collect();
        assert!(result.matches_capture(&subjects, &expected));
    }

    #[test]
    fn reconciliation_refuses_missing_or_uncertain_inventory() {
        let desired = [principal(1001)];
        let uncertain = [principal(1002)];
        assert!(reconcile(
            complete(&desired),
            SubjectInventory::Unavailable,
            complete(&[]),
            complete(&[])
        )
        .is_err());
        assert!(reconcile(
            complete(&desired),
            complete(&[]),
            complete(&[]),
            SubjectInventory::Unavailable
        )
        .is_err());
        assert!(reconcile(
            complete(&desired),
            complete(&[]),
            complete(&uncertain),
            complete(&[])
        )
        .is_err());
    }

    #[test]
    fn reconciliation_refuses_tracked_installations_missing_from_kernel() {
        let installed = [principal(1002)];
        assert!(reconcile(
            complete(&[principal(1001)]),
            complete(&installed),
            complete(&[]),
            complete(&[])
        )
        .is_err());
    }

    #[test]
    fn reconciliation_rechecks_evidence_even_when_affected_union_is_unchanged() {
        let desired = [principal(1001), principal(1002)];
        let installed = [principal(1002)];
        let first = reconcile(
            complete(&desired),
            complete(&installed),
            complete(&[]),
            complete(&installed),
        )
        .expect("first");
        let second = reconcile(
            complete(&desired),
            complete(&[]),
            complete(&[]),
            complete(&[]),
        )
        .expect("second");
        assert!(!first.matches_recheck(&second));
    }

    #[test]
    fn reconciliation_rejects_duplicate_source_entries() {
        let duplicate = [principal(1001), principal(1001)];
        assert!(reconcile(
            complete(&duplicate),
            complete(&[]),
            complete(&[]),
            complete(&[])
        )
        .is_err());
    }

    #[test]
    fn reconciliation_binds_source_identity_and_ignores_entry_order() {
        let desired = [principal(1001), principal(1002)];
        let reversed = [principal(1002), principal(1001)];
        let first = reconcile(
            complete(&desired),
            complete(&[]),
            complete(&[]),
            complete(&[]),
        )
        .expect("first");
        let reordered = reconcile(
            complete(&reversed),
            complete(&[]),
            complete(&[]),
            complete(&[]),
        )
        .expect("reordered");
        let changed = reconcile(
            SubjectInventory::Complete {
                authority: "other-source",
                principals: &desired,
            },
            complete(&[]),
            complete(&[]),
            complete(&[]),
        )
        .expect("changed source");
        assert!(first.matches_recheck(&reordered));
        assert!(!first.matches_recheck(&changed));
    }
}
