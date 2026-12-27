//! Join a process-local tracking read with independently supplied inventories.

use nrr_domain::user_principal::UserPrincipal;

use super::{reconcile, AffectedPolicyCensus, SubjectInventory};
use crate::managed_policy_capture::belongs_to_current_platform;
use crate::per_sid_orchestrator::ManagedLocalTracking;

/// Reconcile a local bookkeeping snapshot with independently complete desired
/// and kernel inventories. The local snapshot alone cannot establish kernel
/// completeness, including when it is empty after a restart.
pub fn reconcile_local_tracking(
    desired: SubjectInventory<'_>,
    local: &ManagedLocalTracking,
    kernel: SubjectInventory<'_>,
) -> Result<AffectedPolicyCensus, String> {
    let acknowledged = parse_principals(&local.acknowledged)?;
    let uncertain = parse_principals(&local.uncertain)?;
    reconcile(
        desired,
        SubjectInventory::Complete {
            authority: "process-local-acknowledged",
            principals: &acknowledged,
        },
        SubjectInventory::Complete {
            authority: "process-local-uncertain",
            principals: &uncertain,
        },
        kernel,
    )
}

fn parse_principals(values: &[String]) -> Result<Vec<UserPrincipal>, String> {
    values
        .iter()
        .map(|value| {
            let principal =
                UserPrincipal::from_stored(value).map_err(|_| "invalid local subject")?;
            if !belongs_to_current_platform(&principal) {
                return Err("invalid local subject".into());
            }
            Ok(principal)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal() -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(1001),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(1001),
        }
    }

    #[test]
    fn empty_local_tracking_never_substitutes_for_kernel_inventory() {
        let desired = [principal()];
        let local = ManagedLocalTracking {
            acknowledged: Vec::new(),
            uncertain: Vec::new(),
        };
        assert!(reconcile_local_tracking(
            SubjectInventory::Complete {
                authority: "desired",
                principals: &desired,
            },
            &local,
            SubjectInventory::Unavailable,
        )
        .is_err());
    }

    #[test]
    fn invalid_or_uncertain_local_subjects_reject_reconciliation() {
        let desired = [principal()];
        let input = SubjectInventory::Complete {
            authority: "desired",
            principals: &desired,
        };
        let invalid = ManagedLocalTracking {
            acknowledged: vec!["__baseline__".into()],
            uncertain: Vec::new(),
        };
        assert!(reconcile_local_tracking(input, &invalid, input).is_err());
        let uncertain = ManagedLocalTracking {
            acknowledged: Vec::new(),
            uncertain: vec![desired[0].as_stored().to_owned()],
        };
        assert!(reconcile_local_tracking(input, &uncertain, input).is_err());
    }
}
