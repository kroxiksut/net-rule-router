//! Independent, bounded subject discovery for a managed-policy transition.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use nrr_storage::managed_policy_transition::MAX_SUBJECTS;

use super::reconciliation::ReconciledScope;
use crate::managed_policy_capture::{belongs_to_current_platform, CaptureSubject};

/// A source's complete answer for the subjects affected by either configuration,
/// including subjects with installed policy that must be withdrawn. This scope
/// is not a census of all processes or interactive sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffectedPolicyCensus {
    authority: &'static str,
    principals: Vec<UserPrincipal>,
    reconciliation: Option<ReconciledScope>,
}

impl AffectedPolicyCensus {
    /// Use only after the authority has established completeness for the scope
    /// described by ManagedSubjectCensus. Unknown or partial reads must fail.
    pub fn from_complete(
        authority: &'static str,
        mut principals: Vec<UserPrincipal>,
    ) -> Result<Self, String> {
        if authority.is_empty()
            || authority.len() > 64
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || principals.is_empty()
            || principals.len() > MAX_SUBJECTS
            || principals.iter().any(|p| !belongs_to_current_platform(p))
        {
            return Err("invalid managed subject census".into());
        }
        principals.sort_by(|a, b| a.as_stored().cmp(b.as_stored()));
        if principals.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate managed census principal".into());
        }
        Ok(Self {
            authority,
            principals,
            reconciliation: None,
        })
    }

    pub(super) fn from_reconciled(
        principals: Vec<UserPrincipal>,
        evidence: ReconciledScope,
    ) -> Result<Self, String> {
        let mut census = Self::from_complete("reconciled-subject-scope", principals)?;
        census.reconciliation = Some(evidence);
        Ok(census)
    }

    pub(super) fn matches_capture(
        &self,
        requested: &[CaptureSubject],
        observed: &[UserPrincipal],
    ) -> bool {
        if requested.len() != self.principals.len() || observed.len() != self.principals.len() {
            return false;
        }
        let mut requested: Vec<_> = requested.iter().map(|s| &s.principal).collect();
        let mut observed: Vec<_> = observed.iter().collect();
        requested.sort_by(|a, b| a.as_stored().cmp(b.as_stored()));
        observed.sort_by(|a, b| a.as_stored().cmp(b.as_stored()));
        let expected: Vec<_> = self.principals.iter().collect();
        requested == expected && observed == expected
    }

    pub(super) fn matches_recheck(&self, fresh: &Self) -> bool {
        self == fresh
    }

    pub(super) fn revalidate(
        &self,
        source: &impl ManagedSubjectCensus,
        previous: &ManagedPolicySnapshot,
        proposed: &ManagedPolicyConfiguration,
    ) -> Result<(), String> {
        let fresh = source.read_affected(previous, proposed)?;
        if !self.matches_recheck(&fresh) {
            return Err("managed affected subject census changed during capture".into());
        }
        Ok(())
    }
}

/// Read independently of the caller's proposed capture list. A successful
/// answer covers affected subjects for both configurations and installed
/// policy. Return an error if that scope cannot be established.
pub trait ManagedSubjectCensus {
    fn read_affected(
        &self,
        previous: &ManagedPolicySnapshot,
        proposed: &ManagedPolicyConfiguration,
    ) -> Result<AffectedPolicyCensus, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(id: u32) -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    fn census(ids: &[u32]) -> AffectedPolicyCensus {
        AffectedPolicyCensus::from_complete(
            "test-installed-policy",
            ids.iter().map(|id| principal(*id)).collect(),
        )
        .expect("census")
    }

    fn subject(id: u32) -> CaptureSubject {
        CaptureSubject {
            principal: principal(id),
            doh_resolver_ips: vec![],
        }
    }

    #[test]
    fn managed_subject_census_rejects_omitted_or_extra_subjects() {
        let independent = census(&[1001, 1002]);
        assert!(!independent.matches_capture(&[subject(1001)], &[principal(1001)]));
        assert!(!independent.matches_capture(
            &[subject(1001), subject(1002), subject(1003)],
            &[principal(1001), principal(1002), principal(1003)],
        ));
        assert!(independent.matches_capture(
            &[subject(1002), subject(1001)],
            &[principal(1001), principal(1002)],
        ));
    }

    #[test]
    fn managed_subject_census_rejects_drift_with_the_same_authority() {
        assert!(!census(&[1001]).matches_recheck(&census(&[1002])));
        assert!(census(&[1001, 1002]).matches_recheck(&census(&[1002, 1001])));
    }

    #[test]
    fn managed_subject_census_rejects_invalid_or_duplicate_answers() {
        assert!(AffectedPolicyCensus::from_complete("test", vec![]).is_err());
        assert!(AffectedPolicyCensus::from_complete(
            "test",
            vec![principal(1001), principal(1001)]
        )
        .is_err());
        assert!(AffectedPolicyCensus::from_complete("", vec![principal(1001)]).is_err());
    }

    struct FixedSource(Result<AffectedPolicyCensus, String>);

    impl ManagedSubjectCensus for FixedSource {
        fn read_affected(
            &self,
            _: &ManagedPolicySnapshot,
            _: &ManagedPolicyConfiguration,
        ) -> Result<AffectedPolicyCensus, String> {
            self.0.clone()
        }
    }

    #[test]
    fn managed_subject_census_revalidation_propagates_unavailable_or_changed_source() {
        let config = ManagedPolicyConfiguration::default();
        let previous = ManagedPolicySnapshot::new(config.clone(), 1);
        let initial = census(&[1001]);
        assert!(initial
            .revalidate(&FixedSource(Err("unavailable".into())), &previous, &config)
            .is_err());
        assert!(initial
            .revalidate(&FixedSource(Ok(census(&[1002]))), &previous, &config)
            .is_err());
        assert!(initial
            .revalidate(&FixedSource(Ok(census(&[1001]))), &previous, &config)
            .is_ok());
    }
}
