//! Assemble replayable intent from complete, explicitly supplied plans.
//! This does not certify external inputs or installed platform protection.

use std::collections::HashSet;

use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::enforcement::{
    managed_plan, EnforcementPlan, PrincipalScope, RouteSelector, RouteTableRef,
};
use nrr_storage::managed_policy_transition::{
    ManagedTransitionManifest, ManagedTransitionSubject, MAX_MANIFEST_BYTES, MAX_SUBJECTS,
};

use crate::principal_enforcement::PlannedPolicy;

mod assembly;
pub use assembly::{assemble, AttestedMachineInputs, AttestedPhaseInputs, AttestedSubjectInputs};

const FORMAT: &str = "neutral-enforcement-v1";

fn check_subject_scope(plan: &EnforcementPlan) -> Result<(), String> {
    let principal = &plan.principal;
    let foreign_flow = plan
        .flows
        .iter()
        .any(|flow| matches!(&flow.principal, PrincipalScope::User(user) if user != principal));
    let foreign_route = plan
        .routes
        .iter()
        .any(|route| matches!(&route.table, RouteTableRef::Principal(user) if user != principal));
    let foreign_selector = plan.policy_rules.iter().any(|rule| {
        matches!(&rule.selector, RouteSelector::Uid(user) if user != principal)
            || matches!(&rule.table, RouteTableRef::Principal(user) if user != principal)
    });
    if foreign_flow || foreign_route || foreign_selector {
        Err("managed plan explicitly targets another principal".into())
    } else {
        Ok(())
    }
}

pub struct SubjectPlans {
    pub principal: UserPrincipal,
    pub previous: PlannedPolicy,
    pub proposed: PlannedPolicy,
}

/// Decoded intent is not evidence that the OS installed or enforced it.
pub struct DecodedSubjectPlans {
    pub principal: UserPrincipal,
    pub previous: EnforcementPlan,
    pub proposed: EnforcementPlan,
}

/// Require a plan for every independently captured subject, with no extras.
/// The caller must supply the complete, revalidated OS subject set.
pub fn build_for_subjects(
    expected: &[UserPrincipal],
    plans: &[SubjectPlans],
) -> Result<ManagedTransitionManifest, String> {
    if expected.is_empty() || expected.len() > MAX_SUBJECTS || plans.len() != expected.len() {
        return Err("invalid managed capture subject count".into());
    }
    let expected_set: HashSet<_> = expected.iter().map(UserPrincipal::as_stored).collect();
    let planned_set: HashSet<_> = plans
        .iter()
        .map(|plan| plan.principal.as_stored())
        .collect();
    if expected_set.len() != expected.len() || expected_set != planned_set {
        return Err("managed plans do not cover the captured subjects".into());
    }
    build(plans)
}

fn build(plans: &[SubjectPlans]) -> Result<ManagedTransitionManifest, String> {
    if plans.is_empty() || plans.len() > MAX_SUBJECTS {
        return Err("invalid managed plan subject count".into());
    }
    let mut seen = HashSet::new();
    let mut subjects = Vec::with_capacity(plans.len());
    let mut total = 0usize;
    for pair in plans {
        if !seen.insert(pair.principal.as_stored())
            || pair.previous.plan.principal != pair.principal
            || pair.proposed.plan.principal != pair.principal
        {
            return Err("duplicate or mismatched managed plan principal".into());
        }
        if !pair.previous.protection_complete || !pair.proposed.protection_complete {
            return Err("managed plan protection is incomplete".into());
        }
        check_subject_scope(&pair.previous.plan)?;
        check_subject_scope(&pair.proposed.plan)?;
        let previous_plan = managed_plan::encode(&pair.previous.plan)?;
        let proposed_plan = managed_plan::encode(&pair.proposed.plan)?;
        total = total
            .checked_add(
                pair.principal.as_stored().len() + previous_plan.len() + proposed_plan.len() + 12,
            )
            .ok_or("managed manifest size overflow")?;
        if total > MAX_MANIFEST_BYTES {
            return Err("managed manifest exceeds size limit".into());
        }
        subjects.push(ManagedTransitionSubject {
            principal: pair.principal.clone(),
            previous_plan,
            proposed_plan,
        });
    }
    ManagedTransitionManifest::new(FORMAT.into(), subjects).map_err(|error| error.to_string())
}

/// Decode only this version and check the identity of both plans against the
/// enclosing subject. Callers must still revalidate live bindings and guards.
pub fn decode(manifest: &ManagedTransitionManifest) -> Result<Vec<DecodedSubjectPlans>, String> {
    if manifest.format() != FORMAT {
        return Err("unsupported managed manifest format".into());
    }
    manifest
        .subjects()
        .iter()
        .map(|subject| {
            let previous = managed_plan::decode(&subject.previous_plan)?;
            let proposed = managed_plan::decode(&subject.proposed_plan)?;
            if previous.principal != subject.principal || proposed.principal != subject.principal {
                return Err("managed manifest plan principal mismatch".into());
            }
            check_subject_scope(&previous)?;
            check_subject_scope(&proposed)?;
            Ok(DecodedSubjectPlans {
                principal: subject.principal.clone(),
                previous,
                proposed,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(id: u32) -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("sid")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    fn planned(principal: &UserPrincipal, complete: bool) -> PlannedPolicy {
        PlannedPolicy {
            plan: EnforcementPlan {
                principal: principal.clone(),
                flows: Vec::new(),
                routes: Vec::new(),
                policy_rules: Vec::new(),
            },
            book_input: None,
            protection_complete: complete,
            fail_closed_blocks: 0,
            guard_holding: false,
        }
    }

    pub(super) fn pair(id: u32, complete: bool) -> SubjectPlans {
        let principal = principal(id);
        SubjectPlans {
            previous: planned(&principal, true),
            proposed: planned(&principal, complete),
            principal,
        }
    }

    #[test]
    fn incomplete_protection_cannot_be_journaled() {
        assert!(build(&[pair(1001, false)]).is_err());
    }

    #[test]
    fn a_missing_or_extra_captured_subject_cannot_be_journaled() {
        let expected = [principal(1001), principal(1002)];
        assert!(build_for_subjects(&expected, &[pair(1001, true)]).is_err());
        assert!(build_for_subjects(&expected[..1], &[pair(1001, true), pair(1002, true)]).is_err());
        assert!(
            build_for_subjects(&[principal(1001), principal(1001)], &[pair(1001, true)]).is_err()
        );
        assert!(build_for_subjects(&expected, &[pair(1002, true), pair(1001, true)]).is_ok());
    }

    #[test]
    fn a_subject_plan_cannot_select_another_users_routing_table() {
        use nrr_platform_api::enforcement::PolicyRoutingRule;
        let mut pair = pair(1001, true);
        pair.proposed.plan.policy_rules.push(PolicyRoutingRule {
            selector: RouteSelector::Uid(principal(1002)),
            table: RouteTableRef::Principal(principal(1002)),
            priority: 100,
        });
        let manifest = ManagedTransitionManifest::new(
            FORMAT.into(),
            vec![ManagedTransitionSubject {
                principal: pair.principal.clone(),
                previous_plan: managed_plan::encode(&pair.previous.plan).expect("previous"),
                proposed_plan: managed_plan::encode(&pair.proposed.plan).expect("proposed"),
            }],
        )
        .expect("opaque storage");
        assert!(decode(&manifest).is_err());
        assert!(build(&[pair]).is_err());
    }

    #[test]
    fn replay_preserves_subjects_and_rejects_mismatched_plans() {
        let pairs = [pair(1002, true), pair(1001, true)];
        let manifest = build(&pairs).expect("manifest");
        let restored = decode(&manifest).expect("decode");
        assert_eq!(restored.len(), 2);
        for item in restored {
            assert_eq!(item.previous.principal, item.principal);
            assert_eq!(item.proposed.principal, item.principal);
        }
        let mut wrong = pair(1001, true);
        wrong.proposed.plan.principal = principal(1002);
        assert!(build(&[wrong]).is_err());
        assert!(build(&[pair(1001, true), pair(1001, true)]).is_err());
    }

    #[test]
    fn opaque_storage_records_cannot_substitute_another_principals_plan() {
        let owner = principal(1001);
        let other = planned(&principal(1002), true);
        let bytes = managed_plan::encode(&other.plan).expect("encode");
        let manifest = ManagedTransitionManifest::new(
            FORMAT.into(),
            vec![ManagedTransitionSubject {
                principal: owner,
                previous_plan: bytes.clone(),
                proposed_plan: bytes,
            }],
        )
        .expect("opaque storage");
        assert!(decode(&manifest).is_err());
    }
}
