//! Windows execution for a bounded, static outbound ALE policy.

use super::{validate_native_scope, BatchEvidence};
use crate::runtime_deps::managed_readback::{self, LivePaths};
use nrr_domain::{managed_policy::ManagedPolicySnapshot, user_principal::UserPrincipal};
use nrr_platform_api::enforcement::{
    AppScope, Coverage, DstMatch, EgressConstraint, EgressRef, EnforcementPlan, FlowRule,
    PrecedenceClass, PrincipalScope, Verdict,
};
use nrr_platform_api::types::{WfpAction, WfpFilterSpec};
use nrr_platform_windows::lower_windows::{
    lower_kill_switch, lower_route_rules, lower_startup_pin_blocks,
};
use nrr_platform_windows::managed_owner::verify_managed_owner_identity;
use nrr_platform_windows::win32_ffi::wfp_filter::{
    validate_static_policy_set, StartupBootGuardReadback,
};
use nrr_service_runtime::managed_guard_scope::{compile_manifest, GuardDestination};
use nrr_service_runtime::managed_policy_manifest::{self, DecodedSubjectPlans};
use nrr_service_runtime::managed_policy_transition::{
    ManagedExecutionBackend, ManagedReleaseAuthorization,
};
use nrr_storage::managed_policy_transition::{
    ManagedPolicyTransition, ManagedPolicyTransitionPhase, ManagedTransitionManifest,
};
use rusqlite::Connection;
use std::{
    cell::RefCell,
    net::IpAddr,
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

type GuardContextRead = Result<[u8; 32], String>;
type InterfacePairRead = Result<(u64, u64), String>;

/// Fresh OS observations from outside the static filter writer. The context
/// and interface observers can run while a native WFP writer is active. They
/// must not enter WFP transactions. Their results must not come from the
/// intended plans, a WFP write receipt, or the managed-mode setting.
pub trait StaticPolicyObservations {
    /// Require independent continuity since boot, including system services,
    /// current interfaces, effective DNS, routes and every affected user.
    fn verify_restart_continuity(
        &mut self,
        _snapshot: &ManagedPolicySnapshot,
        _manifest: &ManagedTransitionManifest,
    ) -> Result<(), String> {
        Err("Windows restart continuity is unconfirmed".into())
    }

    fn guard_context(&mut self) -> GuardContextRead;
    fn interfaces(&mut self, destination: &GuardDestination) -> InterfacePairRead;
    fn verify_live_hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String>;
    /// Require current routing, DNS, subject coverage and packet enforcement
    /// for the target phase. The adapter verifies WFP rows separately.
    fn verify_live_policy(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
    ) -> Result<(), String>;
}

/// The caller must serialize this adapter, the journal and the ordinary
/// Windows reconciliation and cleanup paths for the entire attempt. The
/// startup and IPC gates stay closed while OS evidence and persistent
/// replacement recovery are unavailable.
pub struct StaticPolicyExecution<O> {
    journal: Arc<Mutex<Connection>>,
    observations: RefCell<O>,
}

impl<O: StaticPolicyObservations> StaticPolicyExecution<O> {
    pub fn new(journal: Arc<Mutex<Connection>>, observations: O) -> Self {
        Self {
            journal,
            observations: RefCell::new(observations),
        }
    }

    fn evidence<'b>(
        &'b self,
        attempt: &'b ManagedPolicyTransition,
        scope: &'b [GuardDestination],
    ) -> BatchEvidence<
        'b,
        impl FnMut() -> GuardContextRead + 'b,
        impl FnMut(&GuardDestination) -> InterfacePairRead + 'b,
    > {
        BatchEvidence::new(
            &self.journal,
            attempt,
            scope,
            || self.observations.borrow_mut().guard_context(),
            |destination: &GuardDestination| self.observations.borrow_mut().interfaces(destination),
        )
    }
}

impl<O: StaticPolicyObservations> ManagedExecutionBackend for StaticPolicyExecution<O> {
    fn guard_context(&mut self) -> Result<[u8; 32], String> {
        self.observations.get_mut().guard_context()
    }

    fn verify_owner(&mut self, owner: &UserPrincipal) -> Result<(), String> {
        verify_managed_owner_identity(owner).map_err(|error| error.to_string())
    }

    fn validate_new_change(&mut self, manifest: &ManagedTransitionManifest) -> Result<(), String> {
        let paths = managed_readback::check_shared(&self.journal, manifest, false)?;
        preflight_activation(
            manifest,
            |user, ip| paths.secondary_luid(user, ip),
            crate::runtime_deps::read_managed_startup_filters,
            || {
                paths.require_same(&managed_readback::check_live_mode_b(
                    &self.journal,
                    manifest,
                    false,
                )?)
            },
        )?;
        // A matching live snapshot can preflight the cutover. It does not
        // establish that the replacement can be recovered after restart.
        Err("managed policy restart recovery is unavailable".into())
    }

    fn verify_restart(
        &mut self,
        snapshot: &ManagedPolicySnapshot,
        manifest: &ManagedTransitionManifest,
    ) -> Result<(), String> {
        let paths = managed_readback::check_shared(&self.journal, manifest, true)?;
        let filters = startup_stable_static_filters(manifest, &paths)?;
        verify_restart_readback(
            filters,
            crate::runtime_deps::read_managed_startup_filters,
            || {
                let fresh = managed_readback::check_live_mode_b(&self.journal, manifest, true)?;
                paths.require_same(&fresh)?;
                Ok(fresh)
            },
            || {
                self.observations
                    .get_mut()
                    .verify_restart_continuity(snapshot, manifest)
            },
        )
    }

    fn validate_scope(&mut self, scope: &[GuardDestination]) -> Result<(), String> {
        validate_native_scope(scope)
    }

    fn hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String> {
        let manifest = manifest(attempt)?;
        if compile_manifest(manifest)? != scope {
            return Err("managed Windows hold scope differs from the journal".into());
        }
        let mut evidence = self.evidence(attempt, scope);
        let needs_binding = managed_policy_manifest::decode(manifest)?
            .iter()
            .flat_map(|pair| pair.previous.flows.iter().chain(&pair.proposed.flows))
            .any(|flow| flow.precedence.class == PrecedenceClass::KillSwitchPermit);
        if !needs_binding {
            let pinned = PinnedStaticPolicy::new(manifest)?;
            pinned.require_restart_pins()?;
            return evidence
                .ensure_hold_configuration()
                .map_err(|error| error.to_string());
        }

        // A live route alone must never recreate a missing interface binding.
        // Resume only an exact, existing hold for this journal attempt.
        let batch = evidence
            .expected_batch()
            .map_err(|error| error.to_string())?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())?;
        let paths = managed_readback::check_shared(&self.journal, manifest, false)?;
        PinnedStaticPolicy::for_bound_paths(manifest, &batch, |user, ip| {
            paths.secondary_luid(user, ip)
        })?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())
    }

    fn verify_hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String> {
        let mut evidence = self.evidence(attempt, scope);
        let batch = evidence
            .expected_batch()
            .map_err(|error| error.to_string())?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())?;
        self.observations
            .borrow_mut()
            .verify_live_hold(attempt, scope)?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())
    }

    fn apply_plans(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
        plans: &[EnforcementPlan],
    ) -> Result<(), String> {
        let manifest = manifest(attempt)?;
        let scope = compile_manifest(manifest)?;
        let mut evidence = self.evidence(attempt, &scope);
        let batch = evidence
            .expected_batch()
            .map_err(|error| error.to_string())?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())?;
        self.observations
            .borrow_mut()
            .verify_live_hold(attempt, &scope)?;
        let read_paths = || {
            managed_readback::check_live_mode_b(
                &self.journal,
                manifest,
                target == &attempt.proposed,
            )
        };
        let paths = read_paths()?;
        let pinned = PinnedStaticPolicy::for_bound_paths(manifest, &batch, |user, ip| {
            paths.secondary_luid(user, ip)
        })?;
        let (source, target_filters) = pinned.filters_for(attempt, target, plans)?;
        batch
            .replace_native_static_policy(source, target_filters, &mut evidence)
            .map_err(|error| error.to_string())?;
        paths.require_same(&read_paths()?)
    }

    fn verify_plans(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
        plans: &[EnforcementPlan],
    ) -> Result<(), String> {
        let manifest = manifest(attempt)?;
        let scope = compile_manifest(manifest)?;
        let mut evidence = self.evidence(attempt, &scope);
        let batch = evidence
            .expected_batch()
            .map_err(|error| error.to_string())?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())?;
        let read_paths = || {
            managed_readback::check_live_mode_b(
                &self.journal,
                manifest,
                target == &attempt.proposed,
            )
        };
        let paths = read_paths()?;
        let pinned = PinnedStaticPolicy::for_bound_paths(manifest, &batch, |user, ip| {
            paths.secondary_luid(user, ip)
        })?;
        let (_, target_filters) = pinned.filters_for(attempt, target, plans)?;
        evidence
            .verify_static_configuration(&batch, target_filters)
            .map_err(|error| error.to_string())?;
        self.observations
            .borrow_mut()
            .verify_live_policy(attempt, target)?;
        paths.require_same(&read_paths()?)?;
        evidence
            .verify_static_configuration(&batch, target_filters)
            .map_err(|error| error.to_string())
    }

    fn release(
        &mut self,
        _authorization: &ManagedReleaseAuthorization<'_>,
        _scope: &[GuardDestination],
    ) -> Result<(), String> {
        Err("managed Windows replacement has no verified restart recovery".into())
    }
}

fn preflight_activation(
    manifest: &ManagedTransitionManifest,
    secondary: impl Fn(&UserPrincipal, IpAddr) -> Option<NonZeroU64>,
    read_inventory: impl FnMut(Vec<WfpFilterSpec>) -> Result<StartupBootGuardReadback, String>,
    read_paths: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let pinned = PinnedStaticPolicy::for_readback(manifest, secondary)?;
    // Reading an existing permit is useful even when it cannot be restored
    // safely. Before a change, require its own blocking half for both the
    // proposed policy and the rollback target. Never share pins across users.
    pinned.require_restart_pins()?;
    // Both phases have identical routes for this static executor. The live
    // WFP inventory must still match the previous plan before mutation.
    verify_protected_inventory_around(pinned.previous, read_inventory, read_paths)
}

fn require_restart_pins(plan: &EnforcementPlan, scope: &[GuardDestination]) -> Result<(), String> {
    // for_readback has already checked principal, host, coverage, verdict and
    // the exact egress constraints. Compare family and address together.
    let pins: std::collections::HashSet<_> = plan
        .flows
        .iter()
        .filter(|flow| flow.precedence.class == PrecedenceClass::KillSwitchPermit)
        .map(|flow| flow.flow.dst)
        .collect();
    // The hold covers changed destinations, but the writer replaces both
    // complete plans. A pin outside the hold has no recoverable binding.
    for pin in &pins {
        let host = exact_pin_host(*pin)?;
        if !scope
            .iter()
            .any(|entry| entry.principal == plan.principal && entry.destination == host)
        {
            return Err("managed secondary pin is outside the recoverable hold scope".into());
        }
    }
    if plan.flows.iter().any(|flow| {
        flow.precedence.class == PrecedenceClass::RouteRule(nrr_shared::RouteRole::Secondary)
            && !pins.contains(&flow.flow.dst)
    }) {
        return Err("managed secondary permit lacks a restart block for this user and host".into());
    }
    Ok(())
}

fn verify_restart_readback<P: Eq>(
    filters: Vec<WfpFilterSpec>,
    read_inventory: impl FnMut(Vec<WfpFilterSpec>) -> Result<StartupBootGuardReadback, String>,
    mut read_paths: impl FnMut() -> Result<P, String>,
    verify_continuity: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    verify_protected_inventory_around(filters, read_inventory, || {
        let before = read_paths()?;
        verify_continuity()?;
        // The independent continuity check may outlive the session, route,
        // or DNS configuration that was visible when it started.
        if read_paths()? != before {
            return Err("Windows managed paths changed during continuity verification".into());
        }
        Ok(())
    })
}

fn verify_protected_inventory_around(
    filters: Vec<WfpFilterSpec>,
    mut read_inventory: impl FnMut(Vec<WfpFilterSpec>) -> Result<StartupBootGuardReadback, String>,
    check: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let require_guard = |readback| match readback {
        StartupBootGuardReadback::Complete => Ok(()),
        StartupBootGuardReadback::Absent => Err("Windows startup protection is absent".to_owned()),
    };
    require_guard(read_inventory(filters.clone())?)?;
    check()?;
    require_guard(read_inventory(filters)?)
}

fn manifest(attempt: &ManagedPolicyTransition) -> Result<&ManagedTransitionManifest, String> {
    attempt
        .manifest
        .as_ref()
        .ok_or_else(|| "managed manifest is missing".into())
}

/// Select the ordinary WFP set the durable pointer requires at startup. The
/// caller compares it to the native inventory without installing or removing
/// anything. This check does not attest the live hold or permit recovery.
pub(crate) fn startup_static_filters(
    attempt: &ManagedPolicyTransition,
) -> Result<Vec<WfpFilterSpec>, String> {
    startup_pending_filters(attempt, PinnedStaticPolicy::new)
}

/// Build an expected inventory from freshly observed routes for diagnostics.
/// Live interfaces cannot authorize a native replacement or release.
pub(crate) fn startup_pending_readback_filters(
    attempt: &ManagedPolicyTransition,
    paths: &LivePaths,
) -> Result<Vec<WfpFilterSpec>, String> {
    startup_pending_filters(attempt, |manifest| {
        PinnedStaticPolicy::for_readback(manifest, |user, ip| paths.secondary_luid(user, ip))
    })
}

fn startup_pending_filters(
    attempt: &ManagedPolicyTransition,
    derive: impl FnOnce(&ManagedTransitionManifest) -> Result<PinnedStaticPolicy, String>,
) -> Result<Vec<WfpFilterSpec>, String> {
    attempt
        .require_guard_binding()
        .and_then(|binding| binding.require_platform_context())
        .map_err(|error| error.to_string())?;
    let pinned = derive(manifest(attempt)?)?;
    Ok(
        if attempt.phase == ManagedPolicyTransitionPhase::Committed {
            pinned.proposed
        } else {
            pinned.previous
        },
    )
}

fn stable_plans(manifest: &ManagedTransitionManifest) -> Result<Vec<DecodedSubjectPlans>, String> {
    let plans = managed_policy_manifest::decode(manifest)?;
    if plans.iter().any(|pair| pair.previous != pair.proposed) {
        return Err("managed restart manifest contains different policies".into());
    }
    Ok(plans)
}

/// Reconstruct only explicit blocks and the blocking half of secondary pins.
/// A stored route or an old interface identity never authorizes a permit.
pub(crate) fn startup_stable_blocks(
    manifest: &ManagedTransitionManifest,
) -> Result<Vec<WfpFilterSpec>, String> {
    let mut blocks = Vec::new();
    for pair in stable_plans(manifest)? {
        let plan = &pair.proposed;
        let hosts = static_pin_hosts(plan)?;
        blocks.extend(
            lower_route_rules(plan)
                .into_iter()
                .filter(|row| row.action == WfpAction::Block),
        );
        blocks.extend(lower_startup_pin_blocks(&plan.principal, &hosts));
    }
    validate_static_policy_set(&blocks).map_err(|error| error.to_string())?;
    Ok(blocks)
}

/// A retained restart manifest represents one durable configuration and has
/// no transition scope or native hold binding.
pub(crate) fn startup_stable_static_filters(
    manifest: &ManagedTransitionManifest,
    paths: &LivePaths,
) -> Result<Vec<WfpFilterSpec>, String> {
    let plans = stable_plans(manifest)?;
    lower_static_policy_with_paths(plans.iter().map(|plan| &plan.proposed), |user, ip| {
        paths.secondary_luid(user, ip)
    })
}

struct PinnedStaticPolicy {
    scope: Vec<GuardDestination>,
    plans: Vec<DecodedSubjectPlans>,
    previous: Vec<WfpFilterSpec>,
    proposed: Vec<WfpFilterSpec>,
}

impl PinnedStaticPolicy {
    fn require_restart_pins(&self) -> Result<(), String> {
        for pair in &self.plans {
            require_restart_pins(&pair.previous, &self.scope)?;
            require_restart_pins(&pair.proposed, &self.scope)?;
        }
        Ok(())
    }

    // The caller must check the same batch against native WFP. Unchanged
    // destinations outside the hold cannot inherit another host's interface.
    fn for_bound_paths(
        manifest: &ManagedTransitionManifest,
        batch: &super::BoundBatch,
        secondary: impl Fn(&UserPrincipal, IpAddr) -> Option<NonZeroU64>,
    ) -> Result<Self, String> {
        let pinned = Self::for_readback(manifest, |principal, ip| {
            let bound = batch.expected_luid(principal.as_stored(), ip)?;
            secondary(principal, ip).filter(|live| *live == bound)
        })?;
        pinned.require_restart_pins()?;
        Ok(pinned)
    }

    fn new(manifest: &ManagedTransitionManifest) -> Result<Self, String> {
        // A live read is not a durable interface binding. Never infer one
        // for the writer or rollback from the adapter that happens to be up.
        Self::for_readback(manifest, |_, _| None)
    }

    fn for_readback(
        manifest: &ManagedTransitionManifest,
        secondary: impl Fn(&UserPrincipal, IpAddr) -> Option<NonZeroU64>,
    ) -> Result<Self, String> {
        let scope = compile_manifest(manifest)?;
        validate_native_scope(&scope)?;
        let plans = managed_policy_manifest::decode(manifest)?;
        let previous =
            lower_static_policy_with_paths(plans.iter().map(|plan| &plan.previous), &secondary)?;
        let proposed =
            lower_static_policy_with_paths(plans.iter().map(|plan| &plan.proposed), secondary)?;
        Ok(Self {
            scope,
            plans,
            previous,
            proposed,
        })
    }

    fn filters_for(
        &self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
        plans: &[EnforcementPlan],
    ) -> Result<(&[WfpFilterSpec], &[WfpFilterSpec]), String> {
        let proposed = target == &attempt.proposed;
        let (source, filters) = if proposed
            && matches!(
                attempt.phase,
                ManagedPolicyTransitionPhase::Applying | ManagedPolicyTransitionPhase::Committed
            ) {
            (&self.previous, &self.proposed)
        } else if target == &attempt.previous
            && attempt.phase != ManagedPolicyTransitionPhase::Committed
        {
            (&self.proposed, &self.previous)
        } else {
            return Err("target does not match the live Windows journal phase".into());
        };
        let expected = self.plans.iter().map(|plan| {
            if proposed {
                &plan.proposed
            } else {
                &plan.previous
            }
        });
        if !plans.iter().eq(expected) {
            return Err("Windows policy differs from the pinned plans".into());
        }
        Ok((source, filters))
    }
}

#[cfg(test)]
fn lower_static_policy<'a>(
    plans: impl Iterator<Item = &'a EnforcementPlan>,
) -> Result<Vec<WfpFilterSpec>, String> {
    lower_static_policy_with_paths(plans, |_, _| None)
}

fn exact_pin_host(destination: DstMatch) -> Result<IpAddr, String> {
    match destination {
        DstMatch::HostV4(ip) => Ok(IpAddr::V4(ip)),
        DstMatch::HostV6(ip) => Ok(IpAddr::V6(ip)),
        _ => Err("Windows managed pin requires an exact host".into()),
    }
}

fn static_pin_hosts(plan: &EnforcementPlan) -> Result<Vec<IpAddr>, String> {
    if !managed_readback::supported_routes(plan) {
        return Err(
            "Windows managed policy requires a matching main-table host route for each permit"
                .into(),
        );
    }
    let mut hosts = Vec::new();
    for flow in &plan.flows {
        if !supports_flow(flow, &plan.principal) {
            return Err("Windows managed policy requires static per-SID ALE host rules".into());
        }
        if flow.precedence.class == PrecedenceClass::KillSwitchPermit {
            hosts.push(exact_pin_host(flow.flow.dst)?);
        }
    }
    Ok(hosts)
}

fn lower_static_policy_with_paths<'a>(
    plans: impl Iterator<Item = &'a EnforcementPlan>,
    secondary: impl Fn(&UserPrincipal, IpAddr) -> Option<NonZeroU64>,
) -> Result<Vec<WfpFilterSpec>, String> {
    let mut filters = Vec::new();
    // The main route table is shared. Reject an interface change between
    // observations of the same host even when each SID is internally stable.
    let mut host_links = std::collections::HashMap::new();
    for plan in plans {
        let mut link = None;
        for ip in static_pin_hosts(plan)? {
            let luid = secondary(&plan.principal, ip)
                .ok_or("Windows managed pin lacks a verified secondary route")?;
            if host_links
                .insert(ip, luid)
                .is_some_and(|prior| prior != luid)
            {
                return Err("Windows managed users disagree on a shared host route".into());
            }
            if link.replace(luid).is_some_and(|previous| previous != luid) {
                return Err("Windows managed pins disagree on the secondary interface".into());
            }
        }
        filters.extend(lower_route_rules(plan));
        if let Some(luid) = link {
            let pairs = lower_kill_switch(plan, luid.get());
            if pairs.is_empty() {
                return Err("Windows managed pins produced no WFP filters".into());
            }
            filters.extend(pairs);
        }
    }
    validate_static_policy_set(&filters).map_err(|error| error.to_string())?;
    Ok(filters)
}

fn supports_flow(flow: &FlowRule, principal: &UserPrincipal) -> bool {
    matches!(&flow.principal, PrincipalScope::User(user) if user == principal)
        && matches!(flow.app, AppScope::Any)
        && matches!(flow.flow.dst, DstMatch::HostV4(_) | DstMatch::HostV6(_))
        && flow.flow.dst_port.is_none()
        && flow.flow.protocol.is_none()
        && flow.coverage == Coverage::ConnectOnly
        && !flow.observed_by_program
        && matches!(
            (flow.precedence.class, flow.verdict, &flow.egress),
            (
                PrecedenceClass::RouteRule(_),
                Verdict::Permit,
                EgressConstraint::Any
            ) | (
                PrecedenceClass::HardBlock,
                Verdict::Block,
                EgressConstraint::Any
            ) | (
                PrecedenceClass::KillSwitchPermit,
                Verdict::Permit,
                EgressConstraint::OnlyVia(EgressRef::Secondary)
            )
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::enforcement::{FlowMatch, Precedence};

    #[test]
    fn managed_pending_secondary_needs_the_same_bound_interface_for_each_sid_and_host() {
        use super::super::{BoundBatch, BoundScope};
        use nrr_platform_api::enforcement::{managed_plan, RouteIntent, RouteTableRef};
        use nrr_service_runtime::enforcement_planner::plan_kill_switch_destinations;
        use nrr_service_runtime::killswitch_codegen::KillSwitchProtocols;
        use nrr_storage::managed_policy_transition::ManagedTransitionSubject;

        let ips: [IpAddr; 2] = [
            "203.0.113.55".parse().expect("IPv4"),
            "2001:db8::55".parse().expect("IPv6"),
        ];
        let users = [plan(1001).principal, plan(1002).principal];
        let subjects = users
            .iter()
            .map(|user| {
                let mut next = plan(1001);
                next.principal = user.clone();
                next.flows = plan_kill_switch_destinations(
                    user.as_stored(),
                    &ips,
                    KillSwitchProtocols::from_bits(3),
                );
                next.routes = next
                    .flows
                    .iter()
                    .map(|pin| RouteIntent {
                        dst: pin.flow.dst,
                        egress: EgressRef::Secondary,
                        metric: 1,
                        table: RouteTableRef::Main,
                    })
                    .collect();
                let mut old = next.clone();
                old.flows.clear();
                ManagedTransitionSubject {
                    principal: user.clone(),
                    previous_plan: managed_plan::encode(&old).expect("old"),
                    proposed_plan: managed_plan::encode(&next).expect("new"),
                }
            })
            .collect();
        let manifest = ManagedTransitionManifest::new("neutral-enforcement-v1".into(), subjects)
            .expect("manifest");
        let scope = compile_manifest(&manifest).expect("scope");
        assert_eq!(scope.len(), 4);
        let batch = |skip_last: bool| {
            BoundBatch::new(
                1,
                1,
                [7; 32],
                scope
                    .iter()
                    .take(if skip_last { 3 } else { 4 })
                    .map(|entry| BoundScope {
                        sid: entry.principal.as_stored(),
                        destination: entry.destination,
                        old_luid: Some(72),
                        new_luid: Some(72),
                    })
                    .collect(),
            )
            .expect("bound")
        };
        assert!(PinnedStaticPolicy::new(&manifest).is_err());
        let bound = batch(false);
        let pinned =
            PinnedStaticPolicy::for_bound_paths(&manifest, &bound, |_, _| NonZeroU64::new(72))
                .expect("the existing guard and live routes agree for both users and families");
        assert!(pinned.previous.is_empty());
        assert_eq!(pinned.proposed.len(), 8);
        assert_eq!(
            pinned
                .proposed
                .iter()
                .filter(
                    |row| row.action == WfpAction::Permit && row.local_interface_luid == Some(72)
                )
                .count(),
            4
        );
        assert!(
            PinnedStaticPolicy::for_bound_paths(&manifest, &batch(true), |_, _| NonZeroU64::new(
                72
            ))
            .is_err()
        );
        assert!(
            PinnedStaticPolicy::for_bound_paths(&manifest, &bound, |_, _| NonZeroU64::new(73))
                .is_err()
        );
        assert!(
            PinnedStaticPolicy::for_bound_paths(&manifest, &bound, |user, ip| {
                if user == &users[1] && ip == ips[1] {
                    None
                } else {
                    NonZeroU64::new(72)
                }
            })
            .is_err()
        );
    }

    #[test]
    fn managed_activation_cannot_borrow_a_secondary_pin_from_the_other_sid_or_family() {
        use nrr_platform_api::enforcement::{RouteIntent, RouteTableRef};
        use nrr_service_runtime::enforcement_planner::plan_kill_switch_destinations;
        use nrr_service_runtime::killswitch_codegen::KillSwitchProtocols;
        use nrr_service_runtime::managed_policy_manifest::SubjectPlans;
        use nrr_service_runtime::principal_enforcement::PlannedPolicy;
        let hosts: [IpAddr; 2] = [
            "203.0.113.55".parse().expect("IPv4"),
            "2001:db8::55".parse().expect("IPv6"),
        ];
        let planned = |plan| PlannedPolicy {
            plan,
            book_input: None,
            protection_complete: true,
            fail_closed_blocks: 0,
            guard_holding: false,
        };
        for (missing, unchanged_member) in [
            (None, false),
            (Some(0), false),
            (Some(1), false),
            (None, true),
        ] {
            let inputs = [1001, 1002].map(|rid| {
                let mut proposed = plan(rid);
                let principal = proposed.principal.clone();
                let pins = plan_kill_switch_destinations(
                    principal.as_stored(),
                    &hosts,
                    KillSwitchProtocols::from_bits(3),
                );
                assert_eq!(pins.len(), 2);
                proposed.flows.clear();
                for (index, pin) in pins.into_iter().enumerate() {
                    proposed.routes.push(RouteIntent {
                        dst: pin.flow.dst,
                        egress: EgressRef::Secondary,
                        metric: 1,
                        table: RouteTableRef::Main,
                    });
                    let mut permit = pin.clone();
                    permit.precedence.class =
                        PrecedenceClass::RouteRule(nrr_shared::RouteRole::Secondary);
                    permit.egress = EgressConstraint::Any;
                    proposed.flows.push(permit);
                    if rid != 1002 || missing != Some(index) {
                        proposed.flows.push(pin);
                    }
                }
                let mut previous = proposed.clone();
                if rid != 1002 || !unchanged_member {
                    previous.flows.clear();
                }
                SubjectPlans {
                    principal,
                    previous: planned(previous),
                    proposed: planned(proposed),
                }
            });
            let users = inputs.each_ref().map(|input| input.principal.clone());
            let manifest =
                managed_policy_manifest::build_for_subjects(&users, &inputs).expect("manifest");
            let observed = preflight_activation(
                &manifest,
                |_, _| NonZeroU64::new(72),
                |expected| {
                    assert_eq!(expected.is_empty(), !unchanged_member);
                    Ok(StartupBootGuardReadback::Complete)
                },
                || Ok(()),
            );
            if unchanged_member {
                assert!(
                    observed.is_err(),
                    "activation accepted a secondary pin outside the recoverable hold scope"
                );
            } else if missing.is_none() {
                observed.expect("both users have both family pins");
            } else {
                assert!(observed.is_err(), "activation accepted a secondary permit missing its own restart block: {missing:?}");
            }
        }
    }

    #[test]
    fn managed_activation_preflight_rejects_an_absent_boot_guard() {
        use nrr_service_runtime::managed_policy_manifest::SubjectPlans;
        use nrr_service_runtime::principal_enforcement::PlannedPolicy;

        let proposed = plan(1001);
        let principal = proposed.principal.clone();
        let previous = EnforcementPlan {
            flows: Vec::new(),
            ..proposed.clone()
        };
        let planned = |plan| PlannedPolicy {
            plan,
            book_input: None,
            protection_complete: true,
            fail_closed_blocks: 0,
            guard_holding: false,
        };
        let manifest = managed_policy_manifest::build_for_subjects(
            std::slice::from_ref(&principal),
            &[SubjectPlans {
                principal: principal.clone(),
                previous: planned(previous),
                proposed: planned(proposed),
            }],
        )
        .expect("supported static manifest");
        let observed = preflight_activation(
            &manifest,
            |_, _| None,
            |expected| {
                assert!(
                    expected.is_empty(),
                    "activation must read the previous policy"
                );
                Ok(StartupBootGuardReadback::Absent)
            },
            || panic!("a missing boot guard must stop preflight before checking paths"),
        );
        assert_eq!(observed, Err("Windows startup protection is absent".into()));
    }

    #[test]
    fn managed_restart_readback_rejects_individually_valid_but_different_paths() {
        let current = std::cell::Cell::new((1001, 8));
        verify_restart_readback(
            Vec::new(),
            |_| Ok(StartupBootGuardReadback::Complete),
            || Ok(current.get()),
            || Ok(()),
        )
        .expect("an unchanged observation must survive the continuity check");
        let observed = verify_restart_readback(
            Vec::new(),
            |_| Ok(StartupBootGuardReadback::Complete),
            || Ok(current.get()),
            || {
                // Another covered user is now active on a replacement adapter.
                current.set((1002, 17));
                Ok(())
            },
        );
        assert!(observed.is_err(), "restart accepted a different live path");
    }

    #[test]
    fn managed_restart_readback_rejects_a_path_lost_during_continuity_check() {
        let path_available = std::cell::Cell::new(true);
        let observed = verify_restart_readback(
            Vec::new(),
            |_| Ok(StartupBootGuardReadback::Complete),
            || {
                if path_available.get() {
                    Ok(())
                } else {
                    Err("Windows DNS path changed".into())
                }
            },
            || {
                path_available.set(false);
                Ok(())
            },
        );
        assert_eq!(observed, Err("Windows DNS path changed".into()));
    }

    #[test]
    fn managed_hold_refuses_a_changed_context_before_checking_live_enforcement() {
        use nrr_domain::managed_policy::ManagedPolicyConfiguration;
        use nrr_storage::managed_policy::ManagedPolicyRepository;
        use nrr_storage::managed_policy_transition::{
            BeginManagedPolicyTransition, ManagedPolicyTransitionRepository,
            ManagedTransitionSubject,
        };
        use nrr_storage::migration::SqliteMigrationRunner;
        use nrr_storage::repository::MigrationRunner;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ChangedContext(Arc<AtomicBool>);

        impl StaticPolicyObservations for ChangedContext {
            fn guard_context(&mut self) -> Result<[u8; 32], String> {
                Ok([8; 32])
            }

            fn interfaces(&mut self, _: &GuardDestination) -> Result<(u64, u64), String> {
                panic!("a foreign context cannot select an interface")
            }

            fn verify_live_hold(
                &mut self,
                _: &ManagedPolicyTransition,
                _: &[GuardDestination],
            ) -> Result<(), String> {
                self.0.store(true, Ordering::SeqCst);
                Ok(())
            }

            fn verify_live_policy(
                &mut self,
                _: &ManagedPolicyTransition,
                _: &ManagedPolicySnapshot,
            ) -> Result<(), String> {
                panic!("hold verification cannot read the replacement policy")
            }
        }

        let subject = plan(1001).principal;
        let scope = [GuardDestination {
            principal: subject.clone(),
            destination: "192.0.2.55".parse().expect("test destination"),
        }];
        let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
        runner.run_pending_migrations().expect("migrate");
        let conn = runner.into_connection();
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let before = ManagedPolicyRepository::new(&conn).get().expect("policy");
        let next = ManagedPolicyConfiguration::new(true, Some(subject.clone())).expect("owner");
        let manifest = ManagedTransitionManifest::new(
            "test-v1".into(),
            vec![ManagedTransitionSubject {
                principal: subject.clone(),
                previous_plan: vec![1],
                proposed_plan: vec![2],
            }],
        )
        .expect("manifest");
        let BeginManagedPolicyTransition::Prepared(attempt) = journal
            .prepare_bound(&subject, &before, &next, &manifest, [7; 32], 1)
            .expect("prepare")
        else {
            panic!("missing prepared attempt")
        };
        let conn = Arc::new(Mutex::new(conn));
        let checked = Arc::new(AtomicBool::new(false));
        let mut execution =
            StaticPolicyExecution::new(Arc::clone(&conn), ChangedContext(Arc::clone(&checked)));
        fn require_ipc_lifetime<T: ManagedExecutionBackend + Send + 'static>(_: &T) {}
        require_ipc_lifetime(&execution);
        assert!(execution.verify_hold(&attempt, &scope).is_err());
        assert!(
            !checked.load(Ordering::SeqCst),
            "live verification ran for a different context"
        );
    }

    fn plan(rid: u32) -> EnforcementPlan {
        let principal =
            UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{rid}")).expect("SID");
        let rule = FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::HardBlock,
                ordinal: 1,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4([192, 0, 2, 55].into()),
                dst_port: None,
                protocol: None,
            },
            principal: PrincipalScope::User(principal.clone()),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::ConnectOnly,
            observed_by_program: false,
        };
        EnforcementPlan {
            principal,
            flows: vec![rule],
            routes: Vec::new(),
            policy_rules: Vec::new(),
        }
    }

    #[test]
    fn managed_static_readback_requires_both_halves_for_each_users_secondary_hosts() {
        use nrr_platform_api::enforcement::{EgressRef, RouteIntent, RouteTableRef};
        use nrr_platform_api::types::{WfpAction, WfpLayerKey};
        use nrr_service_runtime::enforcement_planner::plan_kill_switch_destinations;
        use nrr_service_runtime::killswitch_codegen::KillSwitchProtocols;
        use std::{net::IpAddr, num::NonZeroU64};

        let hosts: [IpAddr; 2] = [
            "203.0.113.55".parse().expect("IPv4"),
            "2001:db8::55".parse().expect("IPv6"),
        ];
        let mut users = [plan(1001), plan(1002)];
        for user in &mut users {
            user.flows = plan_kill_switch_destinations(
                user.principal.as_stored(),
                &hosts,
                KillSwitchProtocols::from_bits(3),
            );
            assert_eq!(user.flows.len(), 2);
            user.routes = user
                .flows
                .iter()
                .map(|flow| RouteIntent {
                    dst: flow.flow.dst,
                    egress: EgressRef::Secondary,
                    metric: 1,
                    table: RouteTableRef::Main,
                })
                .collect();
        }
        let filters = lower_static_policy_with_paths(users.iter(), |_, _| NonZeroU64::new(72))
            .expect("exact host pins with confirmed routes must be representable");
        assert_eq!(filters.len(), 8);
        for user in &users {
            for layer in [WfpLayerKey::AleAuthConnectV4, WfpLayerKey::AleAuthConnectV6] {
                let pair: Vec<_> = filters
                    .iter()
                    .filter(|row| {
                        row.user_sid.as_deref() == Some(user.principal.as_stored())
                            && row.layer == layer
                    })
                    .collect();
                assert_eq!(pair.len(), 2);
                assert!(pair
                    .iter()
                    .any(|row| row.action == WfpAction::Permit
                        && row.local_interface_luid == Some(72)));
                assert!(pair.iter().any(
                    |row| row.action == WfpAction::Block && row.local_interface_luid.is_none()
                ));
            }
        }
        assert!(lower_static_policy_with_paths(users.iter(), |user, ip| {
            if user == &users[1].principal && ip.is_ipv6() {
                None
            } else {
                NonZeroU64::new(72)
            }
        })
        .is_err());
        assert!(lower_static_policy_with_paths(users.iter(), |_, ip| {
            NonZeroU64::new(if ip.is_ipv4() { 72 } else { 73 })
        })
        .is_err());
        assert!(lower_static_policy(users.iter()).is_err());
        assert!(
            lower_static_policy_with_paths(users.iter(), |user, _| {
                NonZeroU64::new(if user == &users[0].principal { 72 } else { 73 })
            })
            .is_err(),
            "the same exact host cannot use two different machine routes"
        );
    }

    #[test]
    fn managed_secondary_permit_cannot_be_confirmed_by_a_primary_host_route() {
        use nrr_platform_api::enforcement::{EgressRef, RouteIntent, RouteTableRef};
        let mut user = plan(1002);
        user.flows[0].verdict = Verdict::Permit;
        user.flows[0].precedence.class =
            PrecedenceClass::RouteRule(nrr_shared::RouteRole::Secondary);
        user.routes.push(RouteIntent {
            dst: user.flows[0].flow.dst,
            egress: EgressRef::Primary,
            metric: 1,
            table: RouteTableRef::Main,
        });
        assert!(lower_static_policy([&user].into_iter()).is_err());
        user.routes[0].egress = EgressRef::Secondary;
        assert!(lower_static_policy([&user].into_iter()).is_ok());
    }

    #[test]
    fn managed_static_policy_refuses_to_drop_private_route_tables_from_the_readback() {
        use nrr_platform_api::enforcement::{EgressRef, RouteIntent, RouteTableRef};
        let mut second = plan(1002);
        second.routes.push(RouteIntent {
            dst: DstMatch::HostV4([192, 0, 2, 55].into()),
            egress: EgressRef::Secondary,
            metric: 1,
            table: RouteTableRef::Principal(second.principal.clone()),
        });
        assert!(lower_static_policy([&plan(1001), &second].into_iter()).is_err());
    }

    #[test]
    fn managed_static_policy_preserves_subjects_and_rejects_unrepresentable_flow_constraints() {
        let first = plan(1001);
        let mut second = plan(1002);
        let filters = lower_static_policy([&first, &second].into_iter()).expect("static filters");
        assert_eq!(filters.len(), 2);
        assert_eq!(
            filters[0].user_sid.as_deref(),
            Some(first.principal.as_stored())
        );
        assert_eq!(
            filters[1].user_sid.as_deref(),
            Some(second.principal.as_stored())
        );
        second.flows[0].principal = first.flows[0].principal.clone();
        assert!(lower_static_policy([&second].into_iter()).is_err());
        second.flows[0].principal = PrincipalScope::User(second.principal.clone());
        second.flows[0].flow.dst_port = Some(443);
        assert!(lower_static_policy([&second].into_iter()).is_err());
    }
}
