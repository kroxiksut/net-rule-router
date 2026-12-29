//! Read-only facts for the narrow case where the routing policy does not change.

use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::enforcement::{
    ChannelAvailability, ChannelReport, ChannelState, PolicyEnforcer,
};
use rusqlite::Connection;

use super::Observations;
use crate::production_principal_plan::{ProductionPrincipalPlanSource, SuppliedPlanFacts};
use crate::route_coordinator::SecondaryRouteCoordinator;

/// Observe the configured secondary for each unchanged routing policy. This
/// does not establish a destination's effective route or WFP enforcement.
pub fn observe_unchanged_secondary_interfaces(
    observations: &Observations<'_>,
    coordinator: &SecondaryRouteCoordinator,
) -> Result<Vec<(UserPrincipal, std::num::NonZeroU64)>, String> {
    observations
        .database
        .subjects
        .iter()
        .map(|subject| {
            let previous = subject
                .previous
                .policy
                .as_ref()
                .ok_or("missing previous routing policy")?;
            let proposed = subject
                .proposed
                .policy
                .as_ref()
                .ok_or("missing proposed routing policy")?;
            let luid = coordinator.observe_managed_secondary_luid(
                subject.principal.as_stored(),
                previous,
                proposed,
            )?;
            Ok((subject.principal.clone(), luid))
        })
        .collect()
}

/// One observation shared by both phases only after the routing policy was
/// checked unchanged. This is planning input, not proof of installed filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnchangedPhaseFacts {
    pub principal: UserPrincipal,
    pub availability: ChannelAvailability,
    pub facts: SuppliedPlanFacts,
}

/// Read the live inputs for each captured subject. The caller must not hold
/// the service's state connection mutex: existing production readers can
/// acquire it themselves. Re-read and compare the result before using it.
pub fn read_unchanged_phase_facts(
    observations: &Observations<'_>,
    connection: &Connection,
    planner: &ProductionPrincipalPlanSource,
    enforcer: &dyn PolicyEnforcer,
) -> Result<Vec<UnchangedPhaseFacts>, String> {
    let mut result = Vec::with_capacity(observations.database.subjects.len());
    for subject in &observations.database.subjects {
        let policy = unchanged_policy(
            subject.previous.policy.as_ref(),
            subject.proposed.policy.as_ref(),
        )?;
        let availability = checked_availability(&enforcer.channel_report(&subject.principal))?;
        let facts = planner.read_managed_phase_facts(
            connection,
            &subject.principal,
            policy,
            observations.external.routes(),
            observations.external.adapters(),
            observations.kernel_peers,
        )?;
        result.push(UnchangedPhaseFacts {
            principal: subject.principal.clone(),
            availability,
            facts,
        });
    }
    if result.is_empty() {
        return Err("managed phase subjects are unavailable".into());
    }
    Ok(result)
}

fn unchanged_policy<'a, T: PartialEq>(
    previous: Option<&'a T>,
    proposed: Option<&T>,
) -> Result<&'a T, String> {
    let previous = previous.ok_or("managed previous routing policy is unknown")?;
    let proposed = proposed.ok_or("managed proposed routing policy is unknown")?;
    if previous != proposed {
        return Err("changed routing policy requires independent phase facts".into());
    }
    Ok(previous)
}

fn checked_availability(report: &ChannelReport) -> Result<ChannelAvailability, String> {
    if report.primary != ChannelState::Usable || report.secondary == ChannelState::Unknown {
        return Err("managed channel availability is unknown or primary is unavailable".into());
    }
    Ok(report.availability())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_changed_policy_cannot_reuse_live_phase_facts() {
        assert!(unchanged_policy(Some(&1), Some(&1)).is_ok());
        assert!(unchanged_policy(Some(&1), Some(&2)).is_err());
        assert!(unchanged_policy(Some(&1), None).is_err());
        assert!(unchanged_policy::<u8>(None, None).is_err());
    }

    #[test]
    fn unknown_channel_is_not_a_known_down_channel() {
        use nrr_platform_api::enforcement::{ChannelReport, ChannelState};
        let report = |secondary| ChannelReport {
            primary: ChannelState::Usable,
            secondary,
        };
        assert!(checked_availability(&report(ChannelState::Down)).is_ok());
        assert!(checked_availability(&report(ChannelState::Unknown)).is_err());
        assert!(checked_availability(&ChannelReport {
            primary: ChannelState::Unknown,
            secondary: ChannelState::Down
        })
        .is_err());
    }
}
