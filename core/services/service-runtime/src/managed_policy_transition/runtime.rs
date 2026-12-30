//! Execute only journal-pinned plans while the independently verified hold is live.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::enforcement::EnforcementPlan;
use nrr_storage::managed_policy_transition::{ManagedPolicyTransition, ManagedTransitionManifest};

use super::{scope_for_attempt, ManagedReleaseAuthorization, ManagedTransitionPort};
use crate::managed_guard_scope::GuardDestination;
use crate::managed_policy_manifest;

/// Platform operations required by a managed transition. Implementations must
/// preserve policies outside the supplied subjects, verify live OS state, and
/// leave the hold in place on every failure. An apply receipt is insufficient
/// for `verify_plans`.
pub trait ManagedExecutionBackend {
    /// Verify that both pinned plans can be installed and reconciled across
    /// restart before allowing a new durable attempt. Never mutate the OS here.
    fn validate_new_change(&mut self, _manifest: &ManagedTransitionManifest) -> Result<(), String> {
        Err("managed policy restart recovery is unavailable".into())
    }
    fn guard_context(&mut self) -> Result<[u8; 32], String>;
    fn verify_restart(
        &mut self,
        _snapshot: &ManagedPolicySnapshot,
        _manifest: &ManagedTransitionManifest,
    ) -> Result<(), String> {
        Err("managed restart evidence is unavailable".into())
    }
    fn verify_owner(&mut self, owner: &UserPrincipal) -> Result<(), String>;
    fn validate_scope(&mut self, scope: &[GuardDestination]) -> Result<(), String>;
    fn hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String>;
    fn verify_hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String>;
    fn apply_plans(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
        plans: &[EnforcementPlan],
    ) -> Result<(), String>;
    fn verify_plans(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
        plans: &[EnforcementPlan],
    ) -> Result<(), String>;
    /// Recheck ownership and context at the native removal boundary. A
    /// failed removal must leave protection in place or report the residue.
    fn release(
        &mut self,
        authorization: &ManagedReleaseAuthorization<'_>,
        scope: &[GuardDestination],
    ) -> Result<(), String>;
}

/// Joins a read-only manifest capture with a platform execution backend.
/// Construction alone does not install protection or enable the IPC operation.
pub struct ManagedTransitionRuntime<C, B> {
    capture: C,
    backend: B,
}

impl<C, B> ManagedTransitionRuntime<C, B> {
    pub fn new(capture: C, backend: B) -> Self {
        Self { capture, backend }
    }
}

impl<C, B: ManagedExecutionBackend> ManagedTransitionRuntime<C, B> {
    fn check_hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String> {
        if scope_for_attempt(attempt).map_err(|e| format!("{e:?}"))? != scope {
            return Err("managed execution scope differs from the pinned manifest".into());
        }
        let expected = *attempt
            .require_guard_binding()
            .and_then(|binding| binding.require_platform_context())
            .map_err(|e| e.to_string())?;
        if self.backend.guard_context()? != expected {
            return Err("managed guard context changed".into());
        }
        self.backend.verify_hold(attempt, scope)?;
        // The platform context can change while the native hold is read back.
        if self.backend.guard_context()? != expected {
            return Err("managed guard context changed during hold verification".into());
        }
        Ok(())
    }

    fn plans(
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
    ) -> Result<Vec<EnforcementPlan>, String> {
        use nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase::*;
        // While applying, a failed change may need to restore the previous plan.
        let use_proposed = match attempt.phase {
            Applying | Committed if target == &attempt.proposed => true,
            Prepared | Guarded | Applying | Verified | Restored if target == &attempt.previous => {
                false
            }
            _ => return Err("managed plan is not authorized by the journal phase".into()),
        };
        let manifest = attempt
            .manifest
            .as_ref()
            .ok_or("managed manifest is missing")?;
        Ok(managed_policy_manifest::decode(manifest)?
            .into_iter()
            .map(|pair| {
                if use_proposed {
                    pair.proposed
                } else {
                    pair.previous
                }
            })
            .collect())
    }
}

impl<C, B> ManagedTransitionPort for ManagedTransitionRuntime<C, B>
where
    C: FnMut(
        &ManagedPolicySnapshot,
        &ManagedPolicyConfiguration,
    ) -> Result<ManagedTransitionManifest, String>,
    B: ManagedExecutionBackend,
{
    fn capture_guard_context(&mut self) -> Result<[u8; 32], String> {
        self.backend.guard_context()
    }

    fn verify_owner(&mut self, owner: &UserPrincipal) -> Result<(), String> {
        self.backend.verify_owner(owner)
    }

    fn verify_restart(
        &mut self,
        snapshot: &ManagedPolicySnapshot,
        manifest: &ManagedTransitionManifest,
    ) -> Result<(), String> {
        self.backend.verify_restart(snapshot, manifest)
    }

    fn capture_manifest(
        &mut self,
        previous: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
    ) -> Result<ManagedTransitionManifest, String> {
        (self.capture)(previous, next)
    }

    fn validate_hold_scope(&mut self, scope: &[GuardDestination]) -> Result<(), String> {
        self.backend.validate_scope(scope)
    }

    fn validate_new_change(&mut self, manifest: &ManagedTransitionManifest) -> Result<(), String> {
        self.backend.validate_new_change(manifest)
    }

    fn hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String> {
        if scope_for_attempt(attempt).map_err(|e| format!("{e:?}"))? != scope {
            return Err("managed hold scope differs from the pinned manifest".into());
        }
        let expected = *attempt
            .require_guard_binding()
            .and_then(|binding| binding.require_platform_context())
            .map_err(|e| e.to_string())?;
        if self.backend.guard_context()? != expected {
            return Err("managed guard context changed".into());
        }
        self.backend.hold(attempt, scope)?;
        self.check_hold(attempt, scope)
    }

    fn verify_hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String> {
        self.check_hold(attempt, scope)
    }

    fn apply(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
    ) -> Result<(), String> {
        let plans = Self::plans(attempt, target)?;
        let scope = scope_for_attempt(attempt).map_err(|e| format!("{e:?}"))?;
        self.check_hold(attempt, &scope)?;
        self.backend.apply_plans(attempt, target, &plans)?;
        self.check_hold(attempt, &scope)
    }

    fn verify(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
    ) -> Result<(), String> {
        let plans = Self::plans(attempt, target)?;
        let scope = scope_for_attempt(attempt).map_err(|e| format!("{e:?}"))?;
        self.check_hold(attempt, &scope)?;
        self.backend.verify_plans(attempt, target, &plans)?;
        self.check_hold(attempt, &scope)
    }

    fn release(&mut self, authorization: &ManagedReleaseAuthorization<'_>) -> Result<(), String> {
        let attempt = authorization.attempt();
        let target = authorization.target();
        let plans = Self::plans(attempt, target)?;
        let scope = scope_for_attempt(attempt).map_err(|e| format!("{e:?}"))?;
        self.check_hold(attempt, &scope)?;
        self.backend.verify_plans(attempt, target, &plans)?;
        self.check_hold(attempt, &scope)?;
        self.backend.release(authorization, &scope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_domain::rules_file::HostPlatform;
    use nrr_platform_api::enforcement::managed_plan;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_transition::{
        BeginManagedPolicyTransition, ManagedPolicyTransitionRepository, ManagedTransitionSubject,
    };
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    fn principal() -> UserPrincipal {
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(1001),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(1001),
        }
    }

    fn attempt() -> ManagedPolicyTransition {
        let principal = principal();
        let plan = EnforcementPlan {
            principal: principal.clone(),
            flows: Vec::new(),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let bytes = managed_plan::encode(&plan).expect("plan");
        let manifest = ManagedTransitionManifest::new(
            "neutral-enforcement-v1".into(),
            vec![ManagedTransitionSubject {
                principal: principal.clone(),
                previous_plan: bytes.clone(),
                proposed_plan: bytes,
            }],
        )
        .expect("manifest");
        let runner = SqliteMigrationRunner::for_state_db(
            rusqlite::Connection::open_in_memory().expect("database"),
        );
        runner.run_pending_migrations().expect("migrate");
        let conn = runner.into_connection();
        let previous = ManagedPolicyRepository::new(&conn).get().expect("policy");
        let next = ManagedPolicyConfiguration::new(true, Some(principal.clone())).expect("owner");
        match ManagedPolicyTransitionRepository::new(&conn)
            .prepare_bound(&principal, &previous, &next, &manifest, [7; 32], 10)
            .expect("prepare")
        {
            BeginManagedPolicyTransition::Prepared(attempt) => *attempt,
            other => panic!("unexpected preparation: {other:?}"),
        }
    }

    #[derive(Default)]
    struct Backend {
        held: bool,
        lose_on_verify: bool,
        change_context_on_hold_verify: bool,
        context_changed: bool,
        applied: usize,
        released: usize,
    }

    impl ManagedExecutionBackend for Backend {
        fn guard_context(&mut self) -> Result<[u8; 32], String> {
            Ok(if self.context_changed {
                [8; 32]
            } else {
                [7; 32]
            })
        }
        fn verify_owner(&mut self, _: &UserPrincipal) -> Result<(), String> {
            Ok(())
        }
        fn validate_scope(&mut self, _: &[GuardDestination]) -> Result<(), String> {
            Ok(())
        }
        fn hold(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &[GuardDestination],
        ) -> Result<(), String> {
            self.held = true;
            Ok(())
        }
        fn verify_hold(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &[GuardDestination],
        ) -> Result<(), String> {
            if self.change_context_on_hold_verify {
                self.context_changed = true;
            }
            if self.held {
                Ok(())
            } else {
                Err("hold missing".into())
            }
        }
        fn apply_plans(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &ManagedPolicySnapshot,
            _: &[EnforcementPlan],
        ) -> Result<(), String> {
            self.applied += 1;
            Ok(())
        }
        fn verify_plans(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &ManagedPolicySnapshot,
            _: &[EnforcementPlan],
        ) -> Result<(), String> {
            if self.lose_on_verify {
                self.held = false;
            }
            Ok(())
        }
        fn release(
            &mut self,
            _: &ManagedReleaseAuthorization<'_>,
            _: &[GuardDestination],
        ) -> Result<(), String> {
            self.released += 1;
            self.held = false;
            Ok(())
        }
    }

    #[test]
    fn backend_without_restart_recovery_cannot_start_a_durable_change() {
        use super::super::{ManagedTransitionCoordinator, TransitionError};
        use nrr_storage::managed_policy_transition::ManagedPolicyRecoveryState;
        use std::sync::Mutex;

        let fixture = attempt();
        let manifest = fixture.manifest.expect("fixture manifest");
        let runner = SqliteMigrationRunner::for_state_db(
            rusqlite::Connection::open_in_memory().expect("database"),
        );
        runner.run_pending_migrations().expect("migrate");
        let conn = Mutex::new(runner.into_connection());
        let mut runtime = ManagedTransitionRuntime::new(
            |_: &ManagedPolicySnapshot, _: &ManagedPolicyConfiguration| Ok(manifest.clone()),
            Backend::default(),
        );
        let result = ManagedTransitionCoordinator::new(&conn, &mut runtime).change(
            &principal(),
            &fixture.previous,
            fixture.proposed.configuration(),
            10,
        );
        assert!(matches!(result, Err(TransitionError::Precondition(_))));
        assert!(!runtime.backend.held);
        assert_eq!(runtime.backend.applied, 0);
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&conn.lock().expect("lock"))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::Stable(fixture.previous)
        );
    }

    #[test]
    fn managed_runtime_refuses_a_pinned_plan_from_the_wrong_journal_phase() {
        use nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase::*;
        let mut attempt = attempt();
        let mut runtime = ManagedTransitionRuntime::new(
            |_: &ManagedPolicySnapshot, _: &ManagedPolicyConfiguration| Err("unused".into()),
            Backend::default(),
        );
        runtime.hold(&attempt, &[]).expect("hold");
        for phase in [Prepared, Guarded, Verified, Restored, Committed] {
            attempt.phase = phase;
            let wrong = if phase == Committed {
                &attempt.previous
            } else {
                &attempt.proposed
            };
            assert!(runtime.apply(&attempt, wrong).is_err(), "{phase:?}");
            assert!(runtime.verify(&attempt, wrong).is_err(), "{phase:?}");
        }
        assert_eq!(runtime.backend.applied, 0);
        assert!(runtime.backend.held);
    }

    #[test]
    fn managed_runtime_refuses_unpinned_targets_and_missing_holds() {
        let mut attempt = attempt();
        attempt.phase =
            nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase::Applying;
        let mut runtime = ManagedTransitionRuntime::new(
            |_: &ManagedPolicySnapshot, _: &ManagedPolicyConfiguration| Err("unused".into()),
            Backend::default(),
        );
        let foreign = ManagedPolicySnapshot::new(ManagedPolicyConfiguration::default(), u64::MAX);
        assert!(runtime.apply(&attempt, &foreign).is_err());
        assert!(runtime.apply(&attempt, &attempt.proposed).is_err());
        assert_eq!(runtime.backend.applied, 0);
        runtime.hold(&attempt, &[]).expect("hold");
        runtime.apply(&attempt, &attempt.proposed).expect("apply");
        assert_eq!(runtime.backend.applied, 1);
    }

    #[test]
    fn managed_runtime_never_releases_after_verification_loses_the_hold() {
        let mut attempt = attempt();
        attempt.phase =
            nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase::Restored;
        let mut runtime = ManagedTransitionRuntime::new(
            |_: &ManagedPolicySnapshot, _: &ManagedPolicyConfiguration| Err("unused".into()),
            Backend {
                lose_on_verify: true,
                ..Backend::default()
            },
        );
        runtime.hold(&attempt, &[]).expect("hold");
        let authorization = ManagedReleaseAuthorization {
            attempt: &attempt,
            target: &attempt.previous,
        };
        assert!(runtime.release(&authorization).is_err());
        assert_eq!(runtime.backend.released, 0);
    }

    #[test]
    fn managed_runtime_refuses_apply_when_context_changes_during_hold_readback() {
        let mut attempt = attempt();
        attempt.phase =
            nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase::Applying;
        let mut runtime = ManagedTransitionRuntime::new(
            |_: &ManagedPolicySnapshot, _: &ManagedPolicyConfiguration| Err("unused".into()),
            Backend::default(),
        );
        runtime.hold(&attempt, &[]).expect("hold");
        runtime.backend.change_context_on_hold_verify = true;
        assert!(runtime.apply(&attempt, &attempt.proposed).is_err());
        assert_eq!(runtime.backend.applied, 0);
        assert!(runtime.backend.held);
    }
}
