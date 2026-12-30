//! Windows execution for a bounded, static outbound ALE policy.

use super::{validate_native_scope, BatchEvidence};
use nrr_domain::{managed_policy::ManagedPolicySnapshot, user_principal::UserPrincipal};
use nrr_platform_api::enforcement::{
    AppScope, Coverage, DstMatch, EgressConstraint, EnforcementPlan, FlowRule, PrecedenceClass,
    PrincipalScope, Verdict,
};
use nrr_platform_api::types::WfpFilterSpec;
use nrr_platform_windows::lower_windows::lower_route_rules;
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
        preflight_activation(
            manifest,
            crate::runtime_deps::read_managed_startup_filters,
            || {
                crate::runtime_deps::managed_readback::check_live_mode_b(
                    &self.journal,
                    manifest,
                    false,
                )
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
        let filters = startup_stable_static_filters(manifest)?;
        verify_restart_readback(
            filters,
            crate::runtime_deps::read_managed_startup_filters,
            || {
                crate::runtime_deps::managed_readback::check_live_mode_b(
                    &self.journal,
                    manifest,
                    true,
                )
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
        let pinned = PinnedStaticPolicy::new(manifest(attempt)?)?;
        if pinned.scope != scope {
            return Err("managed Windows hold scope differs from the journal".into());
        }
        self.evidence(attempt, scope)
            .ensure_hold_configuration()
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
        let pinned = PinnedStaticPolicy::new(manifest(attempt)?)?;
        let (source, target_filters) = pinned.filters_for(attempt, target, plans)?;
        let mut evidence = self.evidence(attempt, &pinned.scope);
        let batch = evidence
            .expected_batch()
            .map_err(|error| error.to_string())?;
        evidence
            .verify_hold_configuration(&batch)
            .map_err(|error| error.to_string())?;
        self.observations
            .borrow_mut()
            .verify_live_hold(attempt, &pinned.scope)?;
        crate::runtime_deps::managed_readback::check_shared(
            &self.journal,
            manifest(attempt)?,
            target == &attempt.proposed,
        )?;
        batch
            .replace_native_static_policy(source, target_filters, &mut evidence)
            .map_err(|error| error.to_string())
    }

    fn verify_plans(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
        plans: &[EnforcementPlan],
    ) -> Result<(), String> {
        let pinned = PinnedStaticPolicy::new(manifest(attempt)?)?;
        let (_, target_filters) = pinned.filters_for(attempt, target, plans)?;
        let mut evidence = self.evidence(attempt, &pinned.scope);
        let batch = evidence
            .expected_batch()
            .map_err(|error| error.to_string())?;
        evidence
            .verify_static_configuration(&batch, target_filters)
            .map_err(|error| error.to_string())?;
        crate::runtime_deps::managed_readback::check_live_mode_b(
            &self.journal,
            manifest(attempt)?,
            target == &attempt.proposed,
        )?;
        self.observations
            .borrow_mut()
            .verify_live_policy(attempt, target)?;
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
    read_inventory: impl FnMut(Vec<WfpFilterSpec>) -> Result<StartupBootGuardReadback, String>,
    read_paths: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let pinned = PinnedStaticPolicy::new(manifest)?;
    // Both phases have identical routes for this static executor. The live
    // WFP inventory must still match the previous plan before mutation.
    verify_protected_inventory_around(pinned.previous, read_inventory, read_paths)
}

fn verify_restart_readback(
    filters: Vec<WfpFilterSpec>,
    read_inventory: impl FnMut(Vec<WfpFilterSpec>) -> Result<StartupBootGuardReadback, String>,
    mut read_paths: impl FnMut() -> Result<(), String>,
    verify_continuity: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    verify_protected_inventory_around(filters, read_inventory, || {
        read_paths()?;
        verify_continuity()?;
        // The independent continuity check may outlive the session, route,
        // or DNS configuration that was visible when it started.
        read_paths()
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
    attempt
        .require_guard_binding()
        .and_then(|binding| binding.require_platform_context())
        .map_err(|error| error.to_string())?;
    let pinned = PinnedStaticPolicy::new(manifest(attempt)?)?;
    Ok(
        if attempt.phase == ManagedPolicyTransitionPhase::Committed {
            pinned.proposed
        } else {
            pinned.previous
        },
    )
}

/// A retained restart manifest represents one durable configuration and has
/// no transition scope or native hold binding.
pub(crate) fn startup_stable_static_filters(
    manifest: &ManagedTransitionManifest,
) -> Result<Vec<WfpFilterSpec>, String> {
    let plans = managed_policy_manifest::decode(manifest)?;
    if plans.iter().any(|pair| pair.previous != pair.proposed) {
        return Err("managed restart manifest contains different policies".into());
    }
    lower_static_policy(plans.iter().map(|plan| &plan.proposed))
}

struct PinnedStaticPolicy {
    scope: Vec<GuardDestination>,
    plans: Vec<DecodedSubjectPlans>,
    previous: Vec<WfpFilterSpec>,
    proposed: Vec<WfpFilterSpec>,
}

impl PinnedStaticPolicy {
    fn new(manifest: &ManagedTransitionManifest) -> Result<Self, String> {
        let scope = compile_manifest(manifest)?;
        validate_native_scope(&scope)?;
        let plans = managed_policy_manifest::decode(manifest)?;
        let previous = lower_static_policy(plans.iter().map(|plan| &plan.previous))?;
        let proposed = lower_static_policy(plans.iter().map(|plan| &plan.proposed))?;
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

fn lower_static_policy<'a>(
    plans: impl Iterator<Item = &'a EnforcementPlan>,
) -> Result<Vec<WfpFilterSpec>, String> {
    let mut filters = Vec::new();
    for plan in plans {
        if !crate::runtime_deps::managed_readback::supported_routes(plan) {
            return Err(
                "Windows managed policy requires a matching main-table host route for each permit"
                    .into(),
            );
        }
        if !plan
            .flows
            .iter()
            .all(|flow| supports_flow(flow, &plan.principal))
        {
            return Err("Windows managed policy requires static per-SID ALE host rules".into());
        }
        filters.extend(lower_route_rules(plan));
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
        && flow.egress == EgressConstraint::Any
        && flow.coverage == Coverage::ConnectOnly
        && !flow.observed_by_program
        && matches!(
            (flow.precedence.class, flow.verdict),
            (PrecedenceClass::RouteRule(_), Verdict::Permit)
                | (PrecedenceClass::HardBlock, Verdict::Block)
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::enforcement::{FlowMatch, Precedence};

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
