use super::foreign_tunnel::app_connect_action;
use super::*;
use crate::app_observation_lookup::AppObservationStore;
use nrr_domain::canonical::{CanonicalAppMatch, CanonicalAppPattern};
use nrr_domain::LeakProtection;
use nrr_platform_api::app_folders::{AppPath, PathOutcome, PathPrograms};
use nrr_platform_api::MockAppPathResolver;
use std::path::PathBuf;

const SID: &str = "S-1-5-21-A";
const WORKER: &str = r"C:\Apps\worker.exe";
const OTHER: &str = r"C:\Apps\reader.exe";
const OBSERVED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 42);
const UNOBSERVED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 43);
const FIRST: u64 = 10;
const SECOND: u64 = 20;

fn route(
    address: Option<CanonicalAddressMatch>,
    app: Option<CanonicalAppPattern>,
) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(if app.is_some() { "r-app" } else { "r-address" }.into()),
        enabled: true,
        address_match: address,
        app_match: app.map(|pattern| CanonicalAppMatch {
            pattern,
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

struct AppPolicy {
    orch: PerSidApplyOrchestrator,
    api: Arc<MockWindowsApi>,
    source: Arc<ScriptedSource>,
    secondary: Arc<Mutex<Option<u64>>>,
}

impl AppPolicy {
    fn install(
        primary: Vec<CanonicalRule>,
        pattern: CanonicalAppPattern,
        resolver: MockAppPathResolver,
        observations: AppObservationStore,
        protection: LeakProtection,
    ) -> Self {
        let api = Arc::new(MockWindowsApi::new());
        let session = Arc::new(WfpSession::open(api.clone()).unwrap());
        let source = Arc::new(ScriptedSource::default());
        source.set(
            SID,
            snap_with(
                "main",
                "additional",
                PerSidBehaviorMode::PreferPrimary,
                protection,
            ),
        );
        let rules = Arc::new(ScriptedRules::default());
        rules.set(ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(primary),
                secondary: CanonicalRuleSet::from_rules(vec![route(None, Some(pattern))]),
            },
        });
        let cache = Arc::new(MockFqdnCacheLookup::new());
        cache.set_ips("shared.example", vec![OBSERVED]);
        let secondary = Arc::new(Mutex::new(Some(FIRST)));
        let current = Arc::clone(&secondary);
        let orch = PerSidApplyOrchestrator::new(
            session,
            source.clone(),
            rules,
            cache,
            Arc::new(CollectAudit::default()),
        )
        .with_app_observations(Arc::new(observations))
        .with_app_resolver(Arc::new(resolver))
        .with_kill_switch_resolver(Arc::new(move |_, _| {
            (*current.lock().unwrap()).map(|secondary_luid| KillSwitchResolution {
                secondary_luid,
                ..Default::default()
            })
        }));
        orch.install_for_sid(SID).unwrap();
        Self {
            orch,
            api,
            source,
            secondary,
        }
    }

    fn set_secondary(&self, luid: Option<u64>) {
        *self.secondary.lock().unwrap() = luid;
        self.orch.reconcile_secondary_coverage(SID).unwrap();
    }

    fn decision(&self, app: &str, ip: Ipv4Addr, luid: u64) -> Option<WfpAction> {
        app_connect_action(&self.api.wfp_filters.lock().unwrap(), app, ip, luid)
    }
}

fn worker_policy(primary: Vec<CanonicalRule>) -> AppPolicy {
    let observations = AppObservationStore::new();
    assert!(observations.record("worker.exe", OBSERVED));
    AppPolicy::install(
        primary,
        CanonicalAppPattern::Exact("worker.exe".into()),
        MockAppPathResolver::new().with("worker.exe", vec![PathBuf::from(WORKER)]),
        observations,
        LeakProtection::Sites,
    )
}

#[test]
fn a_second_process_at_the_same_address_receives_no_application_permit() {
    let policy = worker_policy(vec![]);
    assert_eq!(
        policy.decision(WORKER, OBSERVED, FIRST),
        Some(WfpAction::Permit)
    );
    assert_eq!(policy.decision(OTHER, UNOBSERVED, FIRST), None);
    assert_eq!(policy.decision(OTHER, OBSERVED, FIRST), None);
}

#[test]
fn swapping_live_channel_bindings_retires_the_old_application_permission() {
    let policy = worker_policy(vec![]);
    assert_eq!(
        policy.decision(WORKER, OBSERVED, FIRST),
        Some(WfpAction::Permit)
    );
    assert_eq!(
        policy.decision(WORKER, OBSERVED, SECOND),
        Some(WfpAction::Block)
    );

    policy.source.set(SID, snap_block("additional", "main"));
    *policy.secondary.lock().unwrap() = Some(SECOND);
    policy.orch.recompile_for_sid(SID).unwrap();
    assert_eq!(
        policy.decision(WORKER, OBSERVED, FIRST),
        Some(WfpAction::Block)
    );
    assert_eq!(
        policy.decision(WORKER, OBSERVED, SECOND),
        Some(WfpAction::Permit)
    );
    assert_eq!(policy.decision(OTHER, OBSERVED, FIRST), None);
    assert_eq!(policy.decision(OTHER, OBSERVED, SECOND), None);
}

#[test]
fn a_returning_secondary_restores_only_the_named_application_on_its_new_adapter() {
    let policy = worker_policy(vec![]);
    assert_eq!(
        policy.decision(WORKER, OBSERVED, FIRST),
        Some(WfpAction::Permit)
    );
    policy.set_secondary(None);
    for luid in [FIRST, SECOND] {
        assert_eq!(
            policy.decision(WORKER, OBSERVED, luid),
            Some(WfpAction::Block)
        );
        assert_eq!(
            policy.decision(WORKER, UNOBSERVED, luid),
            Some(WfpAction::Block)
        );
    }
    policy.set_secondary(Some(SECOND));
    assert_eq!(
        policy.decision(WORKER, OBSERVED, FIRST),
        Some(WfpAction::Block)
    );
    assert_eq!(
        policy.decision(WORKER, OBSERVED, SECOND),
        Some(WfpAction::Permit)
    );
    assert_eq!(
        policy.decision(WORKER, UNOBSERVED, SECOND),
        Some(WfpAction::Permit)
    );
    for luid in [FIRST, SECOND] {
        assert_eq!(policy.decision(OTHER, OBSERVED, luid), None);
    }
}

#[test]
fn an_explicit_main_address_or_hostname_remains_open_to_both_processes_on_main() {
    for address in [
        CanonicalAddressMatch::ExactIp(IpAddr::V4(OBSERVED)),
        CanonicalAddressMatch::ExactFqdn("shared.example".into()),
    ] {
        let policy = worker_policy(vec![route(Some(address), None)]);
        for app in [WORKER, OTHER] {
            assert_eq!(
                policy.decision(app, OBSERVED, SECOND),
                Some(WfpAction::Permit)
            );
        }
        assert_eq!(
            policy.decision(WORKER, UNOBSERVED, SECOND),
            Some(WfpAction::Block)
        );
    }
}

#[test]
fn unresolved_and_script_observations_keep_the_destination_guard_without_granting_a_route() {
    for script in [false, true] {
        for protection in [LeakProtection::Off, LeakProtection::Sites] {
            let observations = AppObservationStore::new();
            let mut resolver = MockAppPathResolver::new();
            let pattern = if script {
                let (folder, program) = if cfg!(windows) {
                    (r"C:\Apps\Worker\*", r"C:\Apps\Worker\worker.exe")
                } else {
                    ("/opt/worker/*", "/opt/worker/worker")
                };
                let path = AppPath::parse(
                    folder,
                    nrr_domain::rules_file::HostPlatform::compiled().path_style(),
                )
                .unwrap();
                assert!(observations.record_for_rule_paths(&[path.as_str().to_string()], OBSERVED));
                resolver = resolver.with_path_programs(
                    path.as_str(),
                    "*",
                    PathPrograms {
                        outcome: PathOutcome::Found,
                        place: Some(path.clone()),
                        programs: vec![PathBuf::from(program)],
                        over_cap: false,
                    },
                );
                CanonicalAppPattern::Path(Box::new(path))
            } else {
                assert!(observations.record("unresolved.exe", OBSERVED));
                CanonicalAppPattern::Exact("unresolved.exe".into())
            };
            let policy = AppPolicy::install(vec![], pattern, resolver, observations, protection);
            policy.set_secondary(None);
            let expected = protection.is_on().then_some(WfpAction::Block);
            assert_eq!(
                policy.decision(OTHER, OBSERVED, SECOND),
                expected,
                "script={script}, protection={protection:?}"
            );
            assert_eq!(policy.decision(OTHER, UNOBSERVED, SECOND), None);
        }
    }
}
