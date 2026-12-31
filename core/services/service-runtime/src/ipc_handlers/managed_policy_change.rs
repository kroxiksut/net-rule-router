use std::sync::{Arc, Mutex, TryLockError};

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::ipc_payloads::{
    ManagedPolicyChangeOutcomeDto, ManagedPolicyChangeRequest, ManagedPolicyChangeResponse,
};
use serde::Deserialize;

use crate::activation_coordinator::ActivationCoordinator;
use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};
use crate::managed_policy_transition::{ManagedTransitionPort, TransitionError, TransitionOutcome};
use crate::routing_pause::RoutingPauseCoordinator;

use super::managed_policy_requests::{error, revision};

pub(super) trait Provider: Send + Sync {
    fn coordinator(&self) -> &ActivationCoordinator;
    fn supports_transition(&self) -> bool {
        false
    }
    /// Schedule an optional observation without waiting for its result.
    fn observe_unsupported_activation(&self) {}

    fn snapshot(&self) -> Result<ManagedPolicySnapshot, IpcError> {
        self.coordinator()
            .managed_policy_mutation_configuration()
            .map_err(|_| recovery_required())
    }
    fn change(
        &self,
        caller: &IpcRequestContext,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
    ) -> Result<TransitionOutcome, IpcError>;
}

/// The request result identifies the trigger without passing any account data.
pub type ActivationPreflight = dyn Fn(Result<(), IpcErrorCode>) + Send + Sync;

pub(super) struct OwnerSelection {
    pub coordinator: Arc<ActivationCoordinator>,
    pub verifier: Arc<dyn nrr_platform_api::managed_owner::ManagedOwnerVerifier>,
    pub activation_preflight: Option<Arc<ActivationPreflight>>,
}

impl Provider for OwnerSelection {
    fn coordinator(&self) -> &ActivationCoordinator {
        &self.coordinator
    }

    fn observe_unsupported_activation(&self) {
        if let Some(observe) = self.activation_preflight.as_ref() {
            observe(Err(IpcErrorCode::UnsupportedOperation));
        }
    }

    fn change(
        &self,
        caller: &IpcRequestContext,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
    ) -> Result<TransitionOutcome, IpcError> {
        let outcome = self
            .coordinator
            .select_inactive_managed_owner(caller, expected, next, |owner| {
                self.verifier
                    .verify_managed_owner(owner)
                    .map_err(|err| err.to_string())
            })
            .map_err(|failure| change_error(self, failure))?;
        // The coordinator has committed the selection and released its writer gates.
        if outcome == TransitionOutcome::Applied && next.selected_owner().is_some() {
            if let Some(observe) = self.activation_preflight.as_ref() {
                observe(Ok(()));
            }
        }
        Ok(outcome)
    }
}

pub(super) struct Adapter<P> {
    pub coordinator: Arc<ActivationCoordinator>,
    pub pause: Arc<RoutingPauseCoordinator>,
    pub port: Mutex<P>,
}

impl<P: ManagedTransitionPort + Send> Provider for Adapter<P> {
    fn coordinator(&self) -> &ActivationCoordinator {
        &self.coordinator
    }

    fn supports_transition(&self) -> bool {
        true
    }

    fn change(
        &self,
        caller: &IpcRequestContext,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
    ) -> Result<TransitionOutcome, IpcError> {
        let mut port = self.port.try_lock().map_err(|failure| match failure {
            TryLockError::WouldBlock => busy(),
            TryLockError::Poisoned(_) => recovery_required(),
        })?;
        if !expected.enabled() && !next.enabled() {
            return self
                .coordinator
                .select_inactive_managed_owner(caller, expected, next, |owner| {
                    port.verify_owner(owner)
                })
                .map_err(|failure| change_error(self, failure));
        }
        self.coordinator
            .change_managed_policy(
                caller,
                expected,
                next,
                &self.pause,
                &mut *port,
                crate::timed_window::now_ms(),
            )
            .map_err(|failure| change_error(self, failure))
    }
}

fn change_error(provider: &dyn Provider, failure: TransitionError) -> IpcError {
    match failure {
        TransitionError::Unauthorized => unauthorized(),
        TransitionError::Precondition(_) => {
            // This error can also occur after the hold. Report recovery
            // if the journal is no longer available for a new write.
            provider.snapshot().err().unwrap_or_else(|| {
                error(
                    IpcErrorCode::PreconditionFailed,
                    "managed policy transition precondition failed",
                )
            })
        }
        TransitionError::Platform {
            step: "capture", ..
        } => error(
            IpcErrorCode::PreconditionFailed,
            "managed policy scope cannot be verified",
        ),
        TransitionError::Journal(_)
        | TransitionError::JournalChanged
        | TransitionError::Platform { .. } => recovery_required(),
    }
}

pub(super) struct Change(pub Option<Arc<dyn Provider>>);

pub(super) struct CheckedChange {
    expected: ManagedPolicySnapshot,
    next: ManagedPolicyConfiguration,
}

fn unauthorized() -> IpcError {
    error(IpcErrorCode::Unauthorized, "authenticated user required")
}

fn busy() -> IpcError {
    error(
        IpcErrorCode::BusyConflict,
        "managed policy transition is busy",
    )
}

fn stale() -> IpcError {
    error(
        IpcErrorCode::PreconditionFailed,
        "managed policy revision changed",
    )
}

fn recovery_required() -> IpcError {
    error(
        IpcErrorCode::RecoveryRequired,
        "managed policy transition requires reconciliation",
    )
}

impl CheckedIpcHandler for Change {
    type Checked = CheckedChange;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        if !ctx
            .caller_principal
            .as_ref()
            .is_some_and(UserPrincipal::has_valid_os_user_key)
        {
            return Err(unauthorized());
        }
        if !ctx.caller_is_elevated {
            return Err(error(
                IpcErrorCode::Forbidden,
                "administrative authority required",
            ));
        }
        let provider = self.provider()?;
        let invalid = || {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid managed policy change",
            )
        };
        let payload =
            ManagedPolicyChangeRequest::deserialize(&request.payload).map_err(|_| invalid())?;
        let expected_revision = revision(&payload.expected_revision).ok_or_else(invalid)?;
        let owner = payload
            .selected_owner
            .as_deref()
            .map(UserPrincipal::from_stored)
            .transpose()
            .map_err(|_| invalid())?;
        let next =
            ManagedPolicyConfiguration::new(payload.enabled, owner).map_err(|_| invalid())?;
        let expected = provider.snapshot()?;
        if expected.revision() != expected_revision {
            return Err(stale());
        }
        if !provider.supports_transition() && (next.enabled() || expected.enabled()) {
            if next.enabled() && !expected.enabled() {
                provider.observe_unsupported_activation();
            }
            return Err(error(
                IpcErrorCode::UnsupportedOperation,
                "managed policy enforcement is unavailable",
            ));
        }
        Ok(CheckedChange { expected, next })
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let outcome = match self
            .provider()?
            .change(ctx, &checked.expected, &checked.next)?
        {
            TransitionOutcome::Applied => ManagedPolicyChangeOutcomeDto::Applied,
            TransitionOutcome::Unchanged => ManagedPolicyChangeOutcomeDto::Unchanged,
            TransitionOutcome::Busy => return Err(busy()),
            TransitionOutcome::StalePolicy => return Err(stale()),
            TransitionOutcome::Recovered | TransitionOutcome::Stable => {
                return Err(recovery_required())
            }
        };
        serde_json::to_value(ManagedPolicyChangeResponse { outcome }).map_err(|_| {
            error(
                IpcErrorCode::Internal,
                "managed policy response is unavailable",
            )
        })
    }
}

impl Change {
    fn provider(&self) -> Result<&dyn Provider, IpcError> {
        self.0.as_deref().ok_or_else(|| {
            error(
                IpcErrorCode::UnsupportedOperation,
                "managed policy change is unavailable",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activation_coordinator::{
        ApplyFailurePolicy, CounterIds, FixedClock, InMemoryMarkerStore, NoopActivationAudit,
        ScriptedDispatcher,
    };
    use crate::active_sid_registry::ActiveSidRegistry;
    use crate::ipc::{IpcHandler, IpcOperationClass};
    use crate::managed_policy_transition::ManagedReleaseAuthorization;
    use crate::routing_pause::{NoopRoutingPauseAudit, ScriptedPauseDispatcher};
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName, IPC_PROTOCOL_VERSION};
    use nrr_storage::managed_policy_transition::{
        ManagedPolicyTransition, ManagedTransitionManifest,
    };
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SelectionWithPreflight {
        coordinator: ActivationCoordinator,
        observations: Arc<AtomicUsize>,
    }

    impl Provider for SelectionWithPreflight {
        fn coordinator(&self) -> &ActivationCoordinator {
            &self.coordinator
        }

        fn observe_unsupported_activation(&self) {
            self.observations.fetch_add(1, Ordering::Relaxed);
        }

        fn change(
            &self,
            _: &IpcRequestContext,
            _: &ManagedPolicySnapshot,
            _: &ManagedPolicyConfiguration,
        ) -> Result<TransitionOutcome, IpcError> {
            panic!("a diagnostic request must never enter the mutation path");
        }
    }

    fn selection_fixture() -> (
        ActivationCoordinator,
        IpcRequestContext,
        IpcRequestEnvelope,
        UserPrincipal,
    ) {
        let admin = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1000").expect("admin");
        let owner = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("owner");
        let migration = SqliteMigrationRunner::for_state_db(
            rusqlite::Connection::open_in_memory().expect("open"),
        );
        migration.run_pending_migrations().expect("migrate");
        let state = Arc::new(Mutex::new(migration.into_connection()));
        let coordinator = ActivationCoordinator::new(
            Arc::clone(&state),
            Arc::new(ActiveSidRegistry::new()),
            Arc::new(ScriptedDispatcher::new()),
            Arc::new(InMemoryMarkerStore::new()),
            Arc::new(NoopActivationAudit),
            FixedClock::new(1_700_000_000),
            Arc::new(CounterIds::new()),
            ApplyFailurePolicy::AllOrNothing,
        );
        let context = IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: Some(admin),
            caller_pid: None,
        };
        let request = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "managed-enable".into(),
            correlation_id: None,
            operation: IpcOperationName::ManagedPolicyChange,
            operation_class: IpcOperationClass::MachineScopedConfiguration,
            confirmation_token: None,
            payload: json!({
                "expected-revision": "0",
                "enabled": true,
                "selected-owner": owner.as_stored(),
            }),
        };

        (coordinator, context, request, owner)
    }

    #[test]
    fn inactive_owner_preflight_observes_only_a_committed_new_selection() {
        let (coordinator, mut context, mut request, owner) = selection_fixture();
        let coordinator = Arc::new(coordinator);
        let observations = Arc::new(Mutex::new(Vec::new()));
        let handler = Change(Some(Arc::new(OwnerSelection {
            coordinator: Arc::clone(&coordinator),
            verifier: Arc::new(EligibleUser(owner.clone())),
            activation_preflight: Some(Arc::new({
                let observations = Arc::clone(&observations);
                let coordinator = Arc::clone(&coordinator);
                move |result| {
                    assert_eq!(result, Ok(()));
                    let snapshot = coordinator
                        .managed_policy_mutation_configuration()
                        .expect("stable");
                    observations.lock().expect("observations").push(snapshot);
                }
            })),
        })));
        request.payload["enabled"] = json!(false);
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::Forbidden
        );
        context.caller_is_elevated = true;
        let caller = context.caller_principal.take();
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::Unauthorized
        );
        context.caller_principal = caller;
        request.payload["selected-owner"] = json!("S-1-5-21-1-2-3-1002");
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        assert!(observations.lock().expect("observations").is_empty());

        request.payload["selected-owner"] = json!(owner.as_stored());
        assert_eq!(
            handler.handle(&request, &context).expect("save")["outcome"],
            "applied"
        );
        let selected = ManagedPolicyConfiguration::new(false, Some(owner)).expect("inactive");
        assert_eq!(
            observations.lock().expect("observations").as_slice(),
            &[ManagedPolicySnapshot::new(selected, 1)]
        );
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        request.payload["expected-revision"] = json!("1");
        assert_eq!(
            handler.handle(&request, &context).expect("same")["outcome"],
            "unchanged"
        );
        request.payload["selected-owner"] = serde_json::Value::Null;
        assert_eq!(
            handler.handle(&request, &context).expect("clear")["outcome"],
            "applied"
        );
        assert_eq!(observations.lock().expect("observations").len(), 1);
        assert_eq!(
            coordinator
                .managed_policy_mutation_configuration()
                .expect("cleared"),
            ManagedPolicySnapshot::new(ManagedPolicyConfiguration::default(), 2)
        );
    }

    #[test]
    fn unsupported_managed_activation_observes_only_an_authorized_current_request() {
        let (coordinator, mut context, mut request, _) = selection_fixture();
        let observations = Arc::new(AtomicUsize::new(0));
        let handler = Change(Some(Arc::new(SelectionWithPreflight {
            coordinator,
            observations: Arc::clone(&observations),
        })));
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::Forbidden
        );
        context.caller_is_elevated = true;
        request.payload["expected-revision"] = json!("1");
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        assert_eq!(observations.load(Ordering::Relaxed), 0);

        request.payload["expected-revision"] = json!("0");
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::UnsupportedOperation
        );
        assert_eq!(observations.load(Ordering::Relaxed), 1);
        assert_eq!(
            handler
                .provider()
                .expect("selection")
                .snapshot()
                .expect("stable"),
            ManagedPolicySnapshot::new(ManagedPolicyConfiguration::default(), 0)
        );
    }

    struct RejectUnknownOwner(Arc<Mutex<Vec<UserPrincipal>>>);

    struct EligibleUser(UserPrincipal);

    impl nrr_platform_api::managed_owner::ManagedOwnerVerifier for EligibleUser {
        fn verify_managed_owner(
            &self,
            user: &UserPrincipal,
        ) -> Result<(), nrr_platform_api::PlatformError> {
            if &self.0 == user {
                Ok(())
            } else {
                Err(nrr_platform_api::PlatformError::AccessDenied {
                    operation: "verify user",
                })
            }
        }
    }

    impl ManagedTransitionPort for RejectUnknownOwner {
        fn verify_owner(&mut self, owner: &UserPrincipal) -> Result<(), String> {
            self.0.lock().expect("observed owners").push(owner.clone());
            if owner.as_stored() == "S-1-5-21-1-2-3-1002" {
                return Ok(());
            }
            Err("unknown OS user".into())
        }

        fn capture_manifest(
            &mut self,
            _: &ManagedPolicySnapshot,
            _: &ManagedPolicyConfiguration,
        ) -> Result<ManagedTransitionManifest, String> {
            panic!("must refuse before capture");
        }

        fn hold(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &[crate::managed_guard_scope::GuardDestination],
        ) -> Result<(), String> {
            panic!("must refuse before hold");
        }

        fn apply(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &ManagedPolicySnapshot,
        ) -> Result<(), String> {
            panic!("must refuse before apply");
        }

        fn verify(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &ManagedPolicySnapshot,
        ) -> Result<(), String> {
            panic!("must refuse before verify");
        }

        fn release(&mut self, _: &ManagedReleaseAuthorization<'_>) -> Result<(), String> {
            panic!("must refuse before release");
        }
    }

    #[test]
    fn managed_policy_change_refuses_forgery_staleness_and_an_unknown_owner_before_mutation() {
        let admin = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1000").expect("admin");
        let owner = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("owner");
        let mut context = IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: Some(admin.clone()),
            caller_pid: None,
        };
        let mut request = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "managed-change".into(),
            correlation_id: None,
            operation: IpcOperationName::ManagedPolicyChange,
            operation_class: IpcOperationClass::MachineScopedConfiguration,
            confirmation_token: None,
            payload: json!({"expected-revision":"0", "enabled":true, "selected-owner":owner.as_stored()}),
        };
        assert_eq!(
            Change(None).handle(&request, &context).unwrap_err().code,
            IpcErrorCode::Forbidden
        );
        context.caller_is_elevated = true;
        assert_eq!(
            Change(None).handle(&request, &context).unwrap_err().code,
            IpcErrorCode::UnsupportedOperation
        );

        let migration = SqliteMigrationRunner::for_state_db(
            rusqlite::Connection::open_in_memory().expect("open"),
        );
        migration.run_pending_migrations().expect("migrate");
        let state = Arc::new(Mutex::new(migration.into_connection()));
        let registry = Arc::new(ActiveSidRegistry::new());
        let clock = FixedClock::new(1_700_000_000);
        let coordinator = Arc::new(ActivationCoordinator::new(
            Arc::clone(&state),
            Arc::clone(&registry),
            Arc::new(ScriptedDispatcher::new()),
            Arc::new(InMemoryMarkerStore::new()),
            Arc::new(NoopActivationAudit),
            clock.clone(),
            Arc::new(CounterIds::new()),
            ApplyFailurePolicy::AllOrNothing,
        ));
        let pause = Arc::new(RoutingPauseCoordinator::new(
            Arc::clone(&state),
            registry,
            Arc::new(ScriptedPauseDispatcher::new()),
            Arc::new(NoopRoutingPauseAudit),
            clock,
        ));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler = Change(Some(Arc::new(Adapter {
            coordinator: Arc::clone(&coordinator),
            pause,
            port: Mutex::new(RejectUnknownOwner(Arc::clone(&seen))),
        })));
        request.payload["caller"] = json!(admin.as_stored());
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::MalformedRequest
        );
        request
            .payload
            .as_object_mut()
            .expect("payload")
            .remove("caller");
        request.payload["expected-revision"] = json!("1");
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        assert!(seen.lock().expect("observed owners").is_empty());

        request.payload["expected-revision"] = json!("0");
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        assert_eq!(seen.lock().expect("observed owners").as_slice(), &[owner]);
        let current = coordinator
            .managed_policy_mutation_configuration()
            .expect("no pending transition");
        assert_eq!(
            current,
            ManagedPolicySnapshot::new(ManagedPolicyConfiguration::default(), 0)
        );
        request.payload["enabled"] = json!(false);
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        request.payload["selected-owner"] = json!("S-1-5-21-1-2-3-1002");
        let saved = handler
            .handle(&request, &context)
            .expect("saving an inactive owner must not capture or change network policy");
        assert_eq!(saved["outcome"], "applied");
        let selected = coordinator
            .managed_policy_mutation_configuration()
            .expect("stable");
        assert_eq!(selected.revision(), 1);
        assert!(!selected.enabled());
        assert!(selected.effective_owner().is_none());
        assert_eq!(
            selected.selected_owner().expect("selected").as_stored(),
            "S-1-5-21-1-2-3-1002"
        );
        request.payload["selected-owner"] = serde_json::Value::Null;
        assert_eq!(
            handler.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        request.payload["expected-revision"] = json!("1");
        assert_eq!(
            handler.handle(&request, &context).expect("clear")["outcome"],
            "applied"
        );
        let cleared = coordinator
            .managed_policy_mutation_configuration()
            .expect("stable");
        assert_eq!(cleared.revision(), 2);
        assert!(cleared.selected_owner().is_none());

        let selection = Change(Some(Arc::new(OwnerSelection {
            coordinator: Arc::clone(&coordinator),
            verifier: Arc::new(EligibleUser(admin.clone())),
            activation_preflight: None,
        })));
        request.payload["expected-revision"] = json!("2");
        request.payload["selected-owner"] = json!("S-1-5-21-1-2-3-1002");
        assert_eq!(
            selection.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::PreconditionFailed
        );
        request.payload["selected-owner"] = json!(admin.as_stored());
        request.payload["enabled"] = json!(true);
        assert_eq!(
            selection.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::UnsupportedOperation
        );
        request.payload["enabled"] = json!(false);
        assert_eq!(
            selection.handle(&request, &context).expect("select")["outcome"],
            "applied"
        );
        let draft = coordinator
            .managed_policy_mutation_configuration()
            .expect("draft");
        assert_eq!(draft.effective_owner(), None);
        request.payload["expected-revision"] = json!("3");
        assert_eq!(
            selection.handle(&request, &context).expect("same")["outcome"],
            "unchanged"
        );
        context.caller_is_elevated = false;
        request.payload["selected-owner"] = serde_json::Value::Null;
        assert_eq!(
            selection.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::Forbidden
        );
        context.caller_is_elevated = true;
        let active = ManagedPolicyConfiguration::new(true, Some(admin)).expect("active");
        assert!(nrr_storage::managed_policy::ManagedPolicyRepository::new(
            &crate::state_lock::lock_state(&state)
        )
        .compare_and_set(&draft, &active, 4)
        .expect("fixture"));
        request.payload["expected-revision"] = json!("4");
        assert_eq!(
            selection.handle(&request, &context).unwrap_err().code,
            IpcErrorCode::UnsupportedOperation
        );
        assert!(coordinator
            .managed_policy_mutation_configuration()
            .expect("active")
            .enabled());
    }
}
