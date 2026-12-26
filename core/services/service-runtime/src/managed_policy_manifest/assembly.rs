//! Join independently supplied capture inputs before writing replayable plans.

use std::collections::{BTreeMap, BTreeSet};

use nrr_domain::canonical::{CanonicalAddressMatch, RuleAction};
use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::enforcement::ChannelAvailability;
use nrr_platform_api::RouteEntry;
use nrr_storage::managed_policy_transition::{ManagedTransitionManifest, MAX_SUBJECTS};

use super::{build_for_subjects, SubjectPlans};
use crate::machine_reading::MachineReading;
use crate::managed_external_inputs::ManagedExternalInputs;
use crate::managed_policy_capture::{ConfigurationInputs, ManagedPolicyDbCapture};
use crate::per_sid_orchestrator::PerSidBehaviorMode;
use crate::principal_enforcement::PlannedPolicy;
use crate::production_principal_plan::{
    ProductionPrincipalPlanSource, SuppliedPlanFacts, SuppliedPlanInputs,
};

pub struct AttestedPhaseInputs {
    pub availability: ChannelAvailability,
    pub facts: SuppliedPlanFacts,
}

pub struct AttestedSubjectInputs {
    pub principal: UserPrincipal,
    /// Missing facts are unknown, even when the desired plan would be empty.
    pub previous: Option<AttestedPhaseInputs>,
    pub proposed: Option<AttestedPhaseInputs>,
}

pub struct AttestedMachineInputs {
    /// Each original route row, in capture order, with independently attested ownership.
    pub route_ownership: Vec<(RouteEntry, Option<bool>)>,
    /// Absence explicitly means the corresponding phase has no route-table owner.
    pub previous_route_owner: Option<UserPrincipal>,
    pub proposed_route_owner: Option<UserPrincipal>,
}

/// Assemble static address intent from already attested inputs. This does not
/// revalidate their freshness or prove that the operating system enforces them.
pub fn assemble(
    source: &ProductionPrincipalPlanSource,
    db: &ManagedPolicyDbCapture,
    external: &ManagedExternalInputs,
    facts: Vec<AttestedSubjectInputs>,
    machine: AttestedMachineInputs,
) -> Result<ManagedTransitionManifest, String> {
    let expected: Vec<_> = db
        .subjects
        .iter()
        .map(|row| row.principal.clone())
        .collect();
    let observed: Vec<_> = external
        .subjects()
        .iter()
        .map(|row| row.presence.principal.clone())
        .collect();
    check_subjects(&expected, &observed, facts.iter().map(|row| &row.principal))?;
    for owner in [
        machine.previous_route_owner.as_ref(),
        machine.proposed_route_owner.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !expected.contains(owner) {
            return Err("managed route-table owner is outside the captured subjects".into());
        }
    }

    let routes = checked_routes(external.routes(), machine.route_ownership)?;
    let reading = MachineReading::new(Ok(routes), Ok(external.adapters().to_vec()), |_| false);
    let mut supplied: BTreeMap<_, _> = facts
        .into_iter()
        .map(|row| (row.principal.as_stored().to_owned(), row))
        .collect();
    let external: BTreeMap<_, _> = external
        .subjects()
        .iter()
        .map(|row| (row.presence.principal.as_stored(), row))
        .collect();
    let mut plans = Vec::with_capacity(expected.len());
    for row in &db.subjects {
        let principal = &row.principal;
        let key = principal.as_stored();
        let facts = supplied
            .remove(key)
            .ok_or("managed subject facts are missing")?;
        let observed = external
            .get(key)
            .ok_or("managed subject observation is missing")?;
        let calculate = |configuration, facts, owner| {
            let (availability, inputs) = checked_phase_inputs(
                principal,
                configuration,
                facts,
                reading.clone(),
                observed.dns.clone(),
                owner,
            )?;
            let (plan, coverage) = source
                .plan_with_supplied_inputs(principal, availability, inputs)
                .ok_or("the supplied inputs did not produce a managed plan")?;
            if !coverage.kill_switch_complete || plan.principal != *principal {
                return Err("managed plan has incomplete protection or a foreign principal".into());
            }
            Ok::<_, String>(PlannedPolicy {
                plan,
                book_input: None,
                protection_complete: coverage.kill_switch_complete,
                fail_closed_blocks: coverage.fail_closed_blocks,
                guard_holding: coverage.guard_holding,
            })
        };
        plans.push(SubjectPlans {
            principal: principal.clone(),
            previous: calculate(
                &row.previous,
                facts.previous,
                machine.previous_route_owner.clone(),
            )?,
            proposed: calculate(
                &row.proposed,
                facts.proposed,
                machine.proposed_route_owner.clone(),
            )?,
        });
    }
    build_for_subjects(&expected, &plans)
}

fn check_subjects<'a>(
    expected: &[UserPrincipal],
    observed: &[UserPrincipal],
    facts: impl Iterator<Item = &'a UserPrincipal>,
) -> Result<(), String> {
    if expected.is_empty() || expected.len() > MAX_SUBJECTS || observed.len() != expected.len() {
        return Err("invalid managed subject count".into());
    }
    let facts: Vec<_> = facts.take(MAX_SUBJECTS + 1).collect();
    let captured: BTreeSet<_> = expected.iter().map(UserPrincipal::as_stored).collect();
    let seen: BTreeSet<_> = observed.iter().map(UserPrincipal::as_stored).collect();
    let available: BTreeSet<_> = facts
        .iter()
        .map(|principal| principal.as_stored())
        .collect();
    if captured.len() != expected.len()
        || facts.len() != expected.len()
        || captured != seen
        || captured != available
    {
        return Err("managed subject sets do not match".into());
    }
    Ok(())
}

fn checked_routes(
    observed: &[RouteEntry],
    attested: Vec<(RouteEntry, Option<bool>)>,
) -> Result<Vec<RouteEntry>, String> {
    if observed.len() != attested.len() {
        return Err("managed route ownership does not cover the observed table".into());
    }
    observed
        .iter()
        .zip(attested)
        .map(|(from_capture, (mut route, owned))| {
            let owned = owned.ok_or("managed route ownership is unknown")?;
            if *from_capture != route || (route.is_ours && !owned) {
                return Err("managed route ownership differs from the observed route".into());
            }
            route.is_ours = owned;
            Ok(route)
        })
        .collect()
}

fn checked_phase_inputs(
    principal: &UserPrincipal,
    configuration: &ConfigurationInputs,
    attested: Option<AttestedPhaseInputs>,
    machine: MachineReading,
    dns_snapshot: std::sync::Arc<crate::fqdn_cache_lookup::FqdnCacheSnapshot>,
    route_table_owner: Option<UserPrincipal>,
) -> Result<(ChannelAvailability, SuppliedPlanInputs), String> {
    let attested = attested.ok_or("managed phase availability or facts are unknown")?;
    if attested.facts.principal != *principal {
        return Err("managed phase facts target a different principal".into());
    }
    let policy = configuration
        .policy
        .clone()
        .ok_or("managed routing policy is missing")?;
    let book = &configuration.rules.rule_book;
    if book
        .primary
        .rules()
        .iter()
        .chain(book.secondary.rules())
        .any(|rule| {
            rule.enabled
                && (rule.app_match.is_some()
                    || !matches!(rule.address_match, Some(CanonicalAddressMatch::ExactIp(_)))
                    || !matches!(rule.action, RuleAction::Route | RuleAction::Block))
        })
    {
        return Err("managed manifest requires static exact-address rules".into());
    }
    if policy.mode != PerSidBehaviorMode::PreferPrimary
        || !policy.link_provider_exe_paths.is_empty()
        || crate::doh_lockdown_policy::doh_lockdown_active(
            policy.doh_lockdown_auto,
            policy.doh_lockdown_enabled,
            policy.doh_lockdown_scope,
            policy.leak_protection.is_on(),
            crate::rule_book_facts::needs_names_seen(book, false),
        )
        || attested.facts.dns_via_secondary == Some(true)
    {
        return Err("managed manifest does not support this routing-policy scope".into());
    }
    Ok((
        attested.availability,
        SuppliedPlanInputs {
            policy,
            rules: configuration.rules.clone(),
            rules_are_baseline: configuration.rules_are_baseline,
            dns_snapshot,
            machine,
            route_table_owner,
            facts: attested.facts,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::super::tests::pair;
    use super::*;

    #[test]
    fn managed_manifest_rejects_an_external_subject_mismatch_even_when_counts_match() {
        let captured = pair(1001, true);
        let observed = [pair(1002, true).principal];
        let expected = [captured.principal];
        assert!(check_subjects(&expected, &observed, expected.iter()).is_err());
        assert!(check_subjects(&expected, &expected, expected.iter()).is_ok());
        assert!(check_subjects(&expected, &expected, observed.iter()).is_err());
    }
}
