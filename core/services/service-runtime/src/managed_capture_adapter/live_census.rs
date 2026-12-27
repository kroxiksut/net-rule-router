//! Reconcile independently observed active and installed policy subjects.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::active_principals::{ActivePrincipalSource, PresentPrincipal};
use nrr_storage::managed_policy_transition::MAX_SUBJECTS;

use super::{
    reconcile_local_tracking, AffectedPolicyCensus, ManagedSubjectCensus, SubjectInventory,
};
use crate::per_sid_orchestrator::{ManagedLocalTracking, PerSidApplyOrchestrator};
use crate::routing_pause::PausedPrincipals;

/// A complete inventory of subjects with installed NRR policy. The source must
/// verify ownership and completeness against the OS. A hold-only inventory or
/// process-local acknowledgement cannot establish this result.
pub struct KernelSubjectInventory {
    pub authority: &'static str,
    pub principals: Vec<UserPrincipal>,
}

/// Return an error for partial, unavailable, or ambiguous kernel readback.
pub trait ManagedKernelSubjectSource {
    fn read_complete(&self) -> Result<KernelSubjectInventory, String>;
}

/// Combines independently read active, local and kernel inventories. This is
/// intentionally unavailable until a complete kernel source is supplied.
pub struct ReconciledManagedCensus<'a> {
    presence: &'a dyn ActivePrincipalSource,
    paused: &'a PausedPrincipals,
    local: &'a PerSidApplyOrchestrator,
    kernel: &'a dyn ManagedKernelSubjectSource,
}

impl<'a> ReconciledManagedCensus<'a> {
    pub fn new(
        presence: &'a dyn ActivePrincipalSource,
        paused: &'a PausedPrincipals,
        local: &'a PerSidApplyOrchestrator,
        kernel: &'a dyn ManagedKernelSubjectSource,
    ) -> Self {
        Self {
            presence,
            paused,
            local,
            kernel,
        }
    }
}

fn reconcile_live_scope(
    authority: &'static str,
    present: &[PresentPrincipal],
    paused: &PausedPrincipals,
    local: &ManagedLocalTracking,
    kernel: &KernelSubjectInventory,
) -> Result<AffectedPolicyCensus, String> {
    if present.len() > MAX_SUBJECTS || kernel.principals.len() > MAX_SUBJECTS {
        return Err("managed subject inventory exceeds the subject limit".into());
    }
    let desired: Vec<_> = present.iter().map(|p| p.principal.clone()).collect();
    if desired
        .iter()
        .chain(&kernel.principals)
        .any(|p| paused.contains(p.as_stored()))
    {
        return Err("managed subject routing is paused".into());
    }
    reconcile_local_tracking(
        SubjectInventory::Complete {
            authority,
            principals: &desired,
        },
        local,
        SubjectInventory::Complete {
            authority: kernel.authority,
            principals: &kernel.principals,
        },
    )
}

impl ManagedSubjectCensus for ReconciledManagedCensus<'_> {
    fn read_affected(
        &self,
        _previous: &ManagedPolicySnapshot,
        _proposed: &ManagedPolicyConfiguration,
    ) -> Result<AffectedPolicyCensus, String> {
        // Include all active and installed subjects, including logged-out
        // subjects whose old policy may need to be removed.
        let generation = self.paused.generation();
        let authority = self.presence.authority();
        let present = self
            .presence
            .present_principals()
            .map_err(|e| e.to_string())?;
        let local = self.local.managed_local_tracking()?;
        let kernel = self.kernel.read_complete()?;
        let result = reconcile_live_scope(authority, &present, self.paused, &local, &kernel)?;
        let fresh = self
            .presence
            .present_principals()
            .map_err(|e| e.to_string())?;
        let fresh_local = self.local.managed_local_tracking()?;
        let fresh_kernel = self.kernel.read_complete()?;
        let rechecked =
            reconcile_live_scope(authority, &fresh, self.paused, &fresh_local, &fresh_kernel)?;
        if generation != self.paused.generation()
            || authority != self.presence.authority()
            || present != fresh
        {
            return Err("managed subject presence or pause state changed during read".into());
        }
        if !result.matches_recheck(&rechecked) {
            return Err("managed local or kernel inventory changed during read".into());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_policy_capture::CaptureSubject;
    use nrr_domain::rules_file::HostPlatform;

    fn principal(id: u32) -> UserPrincipal {
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    #[test]
    fn managed_census_keeps_logged_out_kernel_subjects_and_rejects_paused_subjects() {
        let paused = PausedPrincipals::default();
        let present = [PresentPrincipal::bare(principal(1001))];
        let local = ManagedLocalTracking {
            acknowledged: vec![],
            uncertain: vec![],
        };
        let kernel = KernelSubjectInventory {
            authority: "verified-test-kernel",
            principals: vec![principal(1002)],
        };
        let initial = reconcile_live_scope("test-presence", &present, &paused, &local, &kernel)
            .expect("complete scope");
        let subjects: Vec<_> = (1001..=1002)
            .map(|id| CaptureSubject {
                principal: principal(id),
                doh_resolver_ips: vec![],
            })
            .collect();
        let observed: Vec<_> = subjects.iter().map(|s| s.principal.clone()).collect();
        assert!(initial.matches_capture(&subjects, &observed));
        paused.set_for_test(principal(1002).as_stored(), true);
        assert!(reconcile_live_scope("test-presence", &present, &paused, &local, &kernel).is_err());
    }

    #[test]
    fn managed_census_rejects_unverified_local_and_duplicate_kernel_subjects() {
        let paused = PausedPrincipals::default();
        let present = [PresentPrincipal::bare(principal(1001))];
        let local = ManagedLocalTracking {
            acknowledged: vec![principal(1002).as_stored().to_owned()],
            uncertain: vec![],
        };
        let kernel = KernelSubjectInventory {
            authority: "verified-test-kernel",
            principals: vec![],
        };
        assert!(reconcile_live_scope("test-presence", &present, &paused, &local, &kernel).is_err());
        let local = ManagedLocalTracking {
            acknowledged: vec![],
            uncertain: vec![],
        };
        let kernel = KernelSubjectInventory {
            authority: "verified-test-kernel",
            principals: vec![principal(1002), principal(1002)],
        };
        assert!(reconcile_live_scope("test-presence", &present, &paused, &local, &kernel).is_err());
    }
}
