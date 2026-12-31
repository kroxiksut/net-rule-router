use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::route_table::RouteTablePort;
use nrr_platform_api::wfp::WfpSession;
use nrr_platform_api::{MockWindowsApi, RouteEntry};
use nrr_storage::managed_policy::ManagedPolicyRepository;
use nrr_storage::managed_policy_transition::{
    BeginManagedPolicyTransition, ManagedPolicyTransition, ManagedPolicyTransitionRepository,
    ManagedTransitionManifest, ManagedTransitionSubject,
};

use super::*;
use crate::enforcement_write_gate::WriteAdmissionError;
use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcAuditEmitter, IpcError, IpcHandlerRegistry,
    IpcOperationClass, IpcRequestContext, IpcRequestEnvelope, IpcRouter, Prechecked,
};
use crate::managed_guard_scope::GuardDestination;
use crate::managed_policy_transition::{
    ManagedDnsScope, ManagedReleaseAuthorization, ManagedTransitionPort, TransitionError,
    TransitionOutcome,
};
use crate::per_sid_orchestrator::{
    ActiveRulesSnapshot, NoopPerSidApplyAudit, NoopRulesProvider, PerSidApplyOrchestrator,
    PerSidPolicySnapshot, RoutePolicySource, RulesProvider,
};
use crate::route_coordinator::{RouteResolution, SecondaryRouteCoordinator};

const SUBJECT: &str = "S-1-5-21-1-2-3-1001";
const WAIT: Duration = Duration::from_secs(5);

fn enabled_fixture() -> (Fixture, UserPrincipal, ManagedPolicySnapshot) {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let owner = UserPrincipal::from_windows_sid(SUBJECT).expect("test owner");
    let config = ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("enabled mode");
    let current = {
        let conn = fx.conn.lock().expect("state DB");
        let settings = ManagedPolicyRepository::new(&conn);
        let before = settings.get().expect("initial mode");
        assert!(settings
            .compare_and_set(&before, &config, 1)
            .expect("store mode"));
        settings.get().expect("store snapshot")
    };
    (fx, owner, current)
}

fn test_dns_users() -> Option<Vec<String>> {
    Some(vec![SUBJECT.into()])
}

#[test]
fn managed_recovery_pause_failure_keeps_ordinary_enforcement_and_dns_held() {
    let (fx, _, _) = enabled_fixture();
    let pause = pause_coordinator_for(&fx);
    {
        let conn = fx.conn.lock().expect("state DB");
        nrr_storage::pause_state::RoutingPauseStateRepository::new(&conn)
            .set_paused(SUBJECT, true, None, 2)
            .expect("a persisted pause left before restart");
    }
    let coordinator = &fx.coordinator;
    coordinator
        .managed_dns
        .publish_for_test(SUBJECT, &[SUBJECT]);
    assert!(matches!(
        coordinator.managed_dns.scope(test_dns_users),
        ManagedDnsScope::Shared(_)
    ));
    let mut port = CaptureProbe::default();
    let outcome = coordinator.recover_managed_policy(&pause, &mut port, 3);

    assert!(
        matches!(outcome, Err(TransitionError::Precondition(message)) if message.contains("resume every paused user's routing"))
    );
    assert_eq!(port.0, 0, "the failure occurred before platform capture");
    assert!(matches!(
        coordinator
            .enforcement_writes
            .ordinary_within(Duration::ZERO),
        Err(WriteAdmissionError::RecoveryRequired)
    ));
    assert!(matches!(
        coordinator.managed_dns.scope(test_dns_users),
        ManagedDnsScope::Unavailable
    ));
}

#[test]
fn managed_final_unreadable_journal_refuses_success_and_revokes_dns() {
    let (fx, _, _) = enabled_fixture();
    let coordinator = &fx.coordinator;
    let pause = pause_coordinator_for(&fx);
    let outcome = coordinator.with_managed_enforcement(None, &pause, |dns| {
        dns.hold();
        dns.publish_for_test(SUBJECT, &[SUBJECT]);
        assert!(matches!(
            coordinator.managed_dns.scope(test_dns_users),
            ManagedDnsScope::Unavailable
        ));
        fx.conn
            .lock()
            .expect("state DB")
            .execute_batch("DROP TABLE managed_policy_transition")
            .expect("make final journal read unavailable");
        Ok(TransitionOutcome::Recovered)
    });
    assert_final_status_refused(coordinator, outcome);
}

#[test]
fn managed_final_pending_journal_refuses_success_and_revokes_dns() {
    let (fx, owner, current) = enabled_fixture();
    let coordinator = &fx.coordinator;
    let pause = pause_coordinator_for(&fx);
    let outcome = coordinator.with_managed_enforcement(None, &pause, |dns| {
        dns.hold();
        dns.publish_for_test(SUBJECT, &[SUBJECT]);
        assert!(matches!(
            coordinator.managed_dns.scope(test_dns_users),
            ManagedDnsScope::Unavailable
        ));
        let next =
            ManagedPolicyConfiguration::new(false, Some(owner.clone())).expect("disabled mode");
        let manifest = ManagedTransitionManifest::new(
            "test".into(),
            vec![ManagedTransitionSubject {
                principal: owner.clone(),
                previous_plan: vec![1],
                proposed_plan: vec![2],
            }],
        )
        .expect("fixture manifest");
        let conn = fx.conn.lock().expect("state DB");
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&conn)
                .prepare_bound(&owner, &current, &next, &manifest, [1; 32], 2)
                .expect("prepare another journal attempt"),
            BeginManagedPolicyTransition::Prepared(_)
        ));
        Ok(TransitionOutcome::Applied)
    });
    assert_final_status_refused(coordinator, outcome);
}

fn assert_final_status_refused(
    coordinator: &ActivationCoordinator,
    outcome: Result<TransitionOutcome, TransitionError>,
) {
    assert!(matches!(
        coordinator
            .enforcement_writes
            .ordinary_within(Duration::ZERO),
        Err(WriteAdmissionError::RecoveryRequired)
    ));
    assert!(
        outcome.is_err(),
        "success requires a verified final journal: {outcome:?}"
    );
    assert!(matches!(
        coordinator.managed_dns.scope(test_dns_users),
        ManagedDnsScope::Unavailable
    ));
}

struct InFlightPolicyRead(Mutex<Option<(Sender<()>, Receiver<()>)>>);

impl InFlightPolicyRead {
    fn new() -> (Arc<Self>, Receiver<()>, Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        (
            Arc::new(Self(Mutex::new(Some((entered_tx, resume_rx))))),
            entered_rx,
            resume_tx,
        )
    }
}

impl RoutePolicySource for InFlightPolicyRead {
    fn load_for_sid(&self, _: &str) -> Option<PerSidPolicySnapshot> {
        let first = self.0.lock().expect("policy read").take();
        if let Some((entered, resume)) = first {
            entered.send(()).expect("tell test that the pass is active");
            resume.recv_timeout(WAIT).expect("resume the policy pass");
        }
        None
    }
}

struct DenyBook;

impl RulesProvider for DenyBook {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        Some(ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                    id: nrr_domain::RuleId("deny".into()),
                    enabled: true,
                    address_match: Some(CanonicalAddressMatch::ExactIp(
                        "203.0.113.1".parse().expect("test IP"),
                    )),
                    app_match: None,
                    comment: String::new(),
                    action: nrr_domain::RuleAction::Block,
                    origin: None,
                }]),
                secondary: CanonicalRuleSet::default(),
            },
        })
    }
}

#[derive(Default)]
struct CaptureProbe(usize);

impl ManagedTransitionPort for CaptureProbe {
    fn verify_owner(&mut self, _: &UserPrincipal) -> Result<(), String> {
        Ok(())
    }

    fn capture_manifest(
        &mut self,
        _: &ManagedPolicySnapshot,
        _: &ManagedPolicyConfiguration,
    ) -> Result<ManagedTransitionManifest, String> {
        self.0 += 1;
        Err("test stopped at capture".into())
    }

    fn hold(&mut self, _: &ManagedPolicyTransition, _: &[GuardDestination]) -> Result<(), String> {
        panic!("a capture that failed cannot install a guard");
    }

    fn apply(
        &mut self,
        _: &ManagedPolicyTransition,
        _: &ManagedPolicySnapshot,
    ) -> Result<(), String> {
        panic!("a capture that failed cannot apply policy");
    }

    fn verify(
        &mut self,
        _: &ManagedPolicyTransition,
        _: &ManagedPolicySnapshot,
    ) -> Result<(), String> {
        panic!("a capture that failed cannot verify policy");
    }

    fn release(&mut self, _: &ManagedReleaseAuthorization<'_>) -> Result<(), String> {
        panic!("a capture that failed cannot release a guard");
    }
}

fn assert_transition_waits_for_pass(
    fx: &Fixture,
    entered: Receiver<()>,
    resume: Sender<()>,
    run_writer: impl FnOnce() + Send,
) {
    let owner = UserPrincipal::from_windows_sid(SUBJECT).expect("test principal");
    let caller = IpcRequestContext {
        client_profile: IpcClientProfile::GuiInteractive,
        caller_is_elevated: true,
        caller_principal: Some(owner.clone()),
        caller_pid: None,
    };
    let expected = fx.coordinator.managed_policy_configuration().expect("mode");
    let next = ManagedPolicyConfiguration::new(true, Some(owner)).expect("managed mode");
    let pause = pause_coordinator_for(fx);
    let mut port = CaptureProbe::default();
    let initial = std::thread::scope(|scope| {
        let writer = scope.spawn(run_writer);
        entered
            .recv_timeout(WAIT)
            .expect("ordinary policy pass started");
        let outcome = fx
            .coordinator
            .change_managed_policy(&caller, &expected, &next, &pause, &mut port, 1);
        resume
            .send(())
            .expect("ordinary policy pass is still active");
        writer.join().expect("ordinary policy pass finishes");
        outcome
    });
    assert_eq!(initial, Ok(TransitionOutcome::Busy));
    assert_eq!(port.0, 0, "managed policy cannot capture an in-flight plan");
    assert!(matches!(
        fx.coordinator
            .change_managed_policy(&caller, &expected, &next, &pause, &mut port, 2),
        Err(TransitionError::Platform { .. })
    ));
    assert_eq!(port.0, 1, "retry reaches capture after the writer drains");
}

#[test]
fn managed_policy_does_not_capture_during_a_wfp_deny_install() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let (source, entered, resume) = InFlightPolicyRead::new();
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(api.clone()).expect("mock WFP session"));
    let orchestrator = PerSidApplyOrchestrator::new(
        session,
        source,
        Arc::new(DenyBook),
        Arc::new(MockFqdnCacheLookup::new()),
        Arc::new(NoopPerSidApplyAudit),
    )
    .with_enforcement_write_gate(fx.coordinator.enforcement_writes.clone())
    .with_teardown_gate(Arc::new(|| false));

    assert_transition_waits_for_pass(&fx, entered, resume, || {
        assert!(
            orchestrator
                .install_for_sid(SUBJECT)
                .expect("deny installed")
                > 0
        );
    });
}

#[test]
fn managed_policy_does_not_capture_during_an_owned_route_withdrawal() {
    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let (source, entered, resume) = InFlightPolicyRead::new();
    let api = Arc::new(MockWindowsApi::new());
    let route = RouteEntry {
        destination: "203.0.113.2".parse().expect("test IP"),
        prefix_length: 32,
        next_hop: "10.0.0.1".parse().expect("test gateway"),
        interface_index: 7,
        metric: 77,
        is_ours: true,
        table: Default::default(),
    };
    api.set_route_table(vec![route.clone()]);
    let coordinator = SecondaryRouteCoordinator::new(
        api.clone(),
        Arc::new(NoopRulesProvider),
        source,
        Arc::new(MockFqdnCacheLookup::new()),
        Arc::new(|| false),
    )
    .with_enforcement_write_gate(fx.coordinator.enforcement_writes.clone());
    coordinator.adopt_owned(vec![route]);

    assert_transition_waits_for_pass(&fx, entered, resume, || {
        let delta = coordinator
            .recompute_for(
                SUBJECT,
                &RouteResolution {
                    mode: nrr_domain::RouteBehaviorMode::PreferPrimary,
                    primary: None,
                    secondary: None,
                },
            )
            .expect("route pass");
        assert_eq!(delta.removed, 1);
        assert!(api.get_ip_forward_table().expect("route table").is_empty());
    });
}

struct AwaitingAudit {
    reached: Sender<()>,
    resume: Mutex<Receiver<()>>,
}

impl IpcAuditEmitter for AwaitingAudit {
    fn record_request(&self, _: &IpcRequestEnvelope, _: &IpcRequestContext) -> Result<(), String> {
        self.reached
            .send(())
            .expect("tell test that authorization passed");
        self.resume
            .lock()
            .expect("audit receiver")
            .recv_timeout(WAIT)
            .expect("complete the audit");
        Ok(())
    }
}

struct SettingsWrite;

impl CheckedIpcHandler for SettingsWrite {
    type Checked = ();

    fn precheck(&self, _: &IpcRequestEnvelope, _: &IpcRequestContext) -> Result<(), IpcError> {
        Ok(())
    }

    fn execute(
        &self,
        _: Prechecked<()>,
        _: &IpcRequestEnvelope,
        _: &IpcRequestContext,
    ) -> HandlerOutcome {
        Ok(serde_json::json!({"updated": true}))
    }
}

#[test]
fn managed_ipc_write_does_not_race_transition_after_authorization() {
    use nrr_shared::ipc::{IpcOperationName, IPC_PROTOCOL_VERSION};

    let fx = build_fixture(ApplyFailurePolicy::AllOrNothing);
    let (reached, entered) = mpsc::channel();
    let (resume, wait) = mpsc::channel();
    let audit = Arc::new(AwaitingAudit {
        reached,
        resume: Mutex::new(wait),
    });
    let mut registry = IpcHandlerRegistry::new();
    registry.register_checked(IpcOperationName::RoutePolicyUpdate, SettingsWrite);
    let router = IpcRouter::new(registry, audit, 2)
        .with_managed_policy_storage(Some(fx.conn.clone()))
        .with_enforcement_write_gate(fx.coordinator.enforcement_writes.clone());

    assert_transition_waits_for_pass(&fx, entered, resume, || {
        let response = router.dispatch(
            IpcRequestEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: "route-policy-edit".into(),
                correlation_id: None,
                operation: IpcOperationName::RoutePolicyUpdate,
                operation_class: IpcOperationClass::UserScopedConfiguration,
                confirmation_token: None,
                payload: serde_json::json!({}),
            },
            IpcRequestContext {
                client_profile: IpcClientProfile::GuiInteractive,
                caller_is_elevated: false,
                caller_principal: Some(
                    UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1002").expect("peer"),
                ),
                caller_pid: None,
            },
        );
        assert!(
            response.ok,
            "the already authorized write completes: {response:?}"
        );
    });
}
