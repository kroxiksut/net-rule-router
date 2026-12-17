use super::*;

use nrr_shared::application_recovery::ApplicationRecoveryComponentOutcome as RecoveryOutcome;

const RECOVERY_SID: &str = "S-ROUTE-RECOVERY";

fn route_recovery_fixture() -> (
    SecondaryRouteCoordinator,
    Arc<MockWindowsApi>,
    Arc<FakeRules>,
    Arc<FakePolicy>,
) {
    let api = Arc::new(MockWindowsApi::new());
    let live = adapter("vpn", 7, true, true, Some([10, 0, 0, 1]));
    let bind_id = format!("win-adapter:{}", live.adapter_name);
    api.set_adapter_infos(vec![live]);
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        RECOVERY_SID,
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary(RECOVERY_SID, &bind_id);
    let coord = coordinator_with_policy(Arc::clone(&api), Arc::clone(&rules), Arc::clone(&policy));
    assert_eq!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Unknown,
        "there is no completed pass yet"
    );
    let report = coord
        .recompute_active_observed(&[RECOVERY_SID.to_owned()])
        .expect("current route pass");
    assert_eq!(report.delta.added, 1);
    assert_eq!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Applied,
        "the current book, policy and adapter did reach a clean table pass"
    );
    (coord, api, rules, policy)
}

#[test]
fn route_recovery_expires_when_the_effective_rule_book_changes() {
    let (coord, _, rules, _) = route_recovery_fixture();
    rules.set_secondary(
        RECOVERY_SID,
        CanonicalRuleSet::from_rules(vec![ip_rule("r2", 198, 51, 100, 2)]),
    );
    assert_eq!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Stale,
        "a route pass for the previous book cannot describe the edited book"
    );
}

#[test]
fn route_recovery_expires_when_the_routing_mode_changes() {
    use crate::per_sid_orchestrator::PerSidBehaviorMode;

    let (coord, _, _, policy) = route_recovery_fixture();
    policy.set_mode(
        RECOVERY_SID,
        PerSidBehaviorMode::PreferSecondaryWhenAvailable,
    );
    assert_eq!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Stale,
        "prefer-primary work cannot stand in for a prefer-secondary pass"
    );
}

#[test]
fn route_recovery_expires_when_policy_changes_during_inspection() {
    use crate::per_sid_orchestrator::PerSidBehaviorMode;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ModeChangeAfterRead {
        policy: Arc<FakePolicy>,
        changed: AtomicBool,
    }

    impl RoutePolicySource for ModeChangeAfterRead {
        fn load_for_sid(&self, sid: &str) -> Option<PerSidPolicySnapshot> {
            let snapshot = self.policy.load_for_sid(sid);
            if !self.changed.swap(true, Ordering::SeqCst) {
                self.policy
                    .set_mode(sid, PerSidBehaviorMode::PreferSecondaryWhenAvailable);
            }
            snapshot
        }
    }

    let (mut coord, _, _, policy) = route_recovery_fixture();
    coord.route_source = Arc::new(ModeChangeAfterRead {
        policy,
        changed: AtomicBool::new(false),
    });

    assert_eq!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Stale,
        "the mode changed after the first read, before inspection completed"
    );
}

#[test]
fn route_recovery_expires_when_a_tunnel_returns_on_a_new_adapter_index() {
    let (coord, api, _, _) = route_recovery_fixture();
    api.set_adapter_infos(vec![adapter("vpn", 19, true, true, Some([10, 0, 0, 1]))]);
    assert_eq!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Stale,
        "the route receipt names the old adapter even though the binding is the same"
    );
}

#[test]
fn route_recovery_cannot_report_applied_without_reading_the_planning_table() {
    let (coord, api, _, _) = route_recovery_fixture();
    api.set_route_table_read_error(Some("transient table read failure"));
    let report = coord
        .recompute_active_observed(&[RECOVERY_SID.to_owned()])
        .expect("best-effort route pass");
    assert_eq!(report.planning_table_read, Some(false));
    assert_ne!(
        coord.application_recovery_for_sid(RECOVERY_SID),
        RecoveryOutcome::Applied,
        "a successful return after a failed planning-table read does not establish a clean apply"
    );
}

#[test]
fn recompute_applies_active_users_secondary_routes() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![
            ip_rule("r1", 198, 51, 100, 1),
            ip_rule("r2", 198, 51, 100, 2),
        ]),
    );
    let coord = coordinator(Arc::clone(&api), Arc::clone(&rules));

    let delta = coord
        .recompute_for("S-IVANOV", &res(Some(target())))
        .unwrap();
    assert_eq!(delta.added, 2);
    assert_eq!(
        table_dests(&api),
        HashSet::from([
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2)
        ])
    );
}

#[test]
fn switching_active_user_replaces_the_route_table() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    rules.set_secondary(
        "S-PETROV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r2", 198, 51, 100, 2)]),
    );
    let coord = coordinator(Arc::clone(&api), Arc::clone(&rules));

    coord
        .recompute_for("S-IVANOV", &res(Some(target())))
        .unwrap();
    assert_eq!(
        table_dests(&api),
        HashSet::from([Ipv4Addr::new(198, 51, 100, 1)])
    );

    // Petrov logs in (becomes active) → Ivanov's routes torn down,
    // Petrov's installed. The machine-wide table follows the active user.
    coord
        .recompute_for("S-PETROV", &res(Some(target())))
        .unwrap();
    assert_eq!(
        table_dests(&api),
        HashSet::from([Ipv4Addr::new(198, 51, 100, 2)])
    );
}

#[test]
fn no_secondary_target_tears_down_routes() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let coord = coordinator(Arc::clone(&api), Arc::clone(&rules));
    coord
        .recompute_for("S-IVANOV", &res(Some(target())))
        .unwrap();
    assert_eq!(coord.owned_count(), 1);

    // Secondary goes away (unbound / adapter down) → routes removed.
    let delta = coord.recompute_for("S-IVANOV", &res(None)).unwrap();
    assert_eq!(delta.removed, 1);
    assert!(table_dests(&api).is_empty());
}

/// An admin edits the shared baseline while the user has a tray connected.
/// The user has not diverged, so the baseline IS their rule book — and the
/// route half must follow, not wait for the periodic safety recompute.
#[test]
fn a_baseline_edit_re_drives_routes_with_a_tray_connected() {
    use crate::ipc_handlers::providers::RoutePolicyApplyTrigger;

    #[derive(Default)]
    struct CountingInner(std::sync::atomic::AtomicUsize);
    impl RoutePolicyApplyTrigger for CountingInner {
        fn on_policy_changed(&self, _sid: &str) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let api = Arc::new(MockWindowsApi::new());
    let live = adapter("vpn", 7, true, true, Some([10, 0, 0, 1]));
    let bind_id = format!("win-adapter:{}", live.adapter_name);
    api.set_adapter_infos(vec![live]);
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary("S-IVANOV", &bind_id);
    let coord = Arc::new(coordinator_with_policy(
        Arc::clone(&api),
        Arc::clone(&rules),
        policy,
    ));

    // A tray is connected: the registry is NOT empty.
    let registry = Arc::new(crate::active_sid_registry::ActiveSidRegistry::new());
    registry.on_connect(
        "S-IVANOV",
        nrr_shared::ipc::IpcClientProfile::TrayLightweight,
    );
    assert!(!registry.active_sids().is_empty());

    let inner = Arc::new(CountingInner::default());
    let trigger = RouteAndFilterApplyTrigger::new(
        Arc::clone(&inner) as Arc<dyn RoutePolicyApplyTrigger>,
        Arc::clone(&coord),
        registry,
    );
    trigger.on_policy_changed(nrr_domain::user_principal::BASELINE_PRINCIPAL);

    assert_eq!(
        table_dests(&api),
        HashSet::from([Ipv4Addr::new(198, 51, 100, 1)]),
        "the baseline edit must reach the route table, not stop at the filters"
    );
    assert_eq!(inner.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn recompute_active_tears_down_when_effective_sid_paused() {
    // Safe-disable ROUTE-half — when the pause predicate reports the
    // effective routing SID paused, `recompute_active` returns a clear()
    // delta and installs no routes, even though rules + a usable secondary
    // would otherwise produce a /32. The gate sits in the single re-drive
    // choke point (recompute_active), so every trigger honours it.
    use std::sync::atomic::{AtomicBool, Ordering};
    let api = Arc::new(MockWindowsApi::new());
    // A live, usable secondary adapter so resolve() yields a route target.
    let live = adapter("vpn", 7, true, true, Some([10, 0, 0, 1]));
    let bind_id = format!("win-adapter:{}", live.adapter_name);
    api.set_adapter_infos(vec![live]);

    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary("S-IVANOV", &bind_id);

    let paused = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&paused);
    let coord = coordinator_with_policy(Arc::clone(&api), Arc::clone(&rules), policy)
        .with_pause_state(Arc::new(move |_sid: &str| {
            if flag.load(Ordering::SeqCst) {
                PausedRouteDisposition::ClearAll
            } else {
                PausedRouteDisposition::Active
            }
        }));

    // Not paused → the /32 secondary route installs.
    coord.recompute_active(&["S-IVANOV".to_string()]).unwrap();
    assert_eq!(coord.owned_count(), 1);
    assert_eq!(
        table_dests(&api),
        HashSet::from([Ipv4Addr::new(198, 51, 100, 1)])
    );

    // Pause the effective routing user (teardown policy) → the next recompute
    // (via ANY re-drive path) tears the route table down instead of
    // reinstalling.
    paused.store(true, Ordering::SeqCst);
    let delta = coord.recompute_active(&["S-IVANOV".to_string()]).unwrap();
    assert_eq!(delta.removed, 1);
    assert_eq!(coord.owned_count(), 0);
    assert!(table_dests(&api).is_empty());
}

#[test]
fn recompute_active_keeps_slash32_when_paused_persist() {
    // Safe-disable ROUTE-half — when the paused user's stop-policy is
    // Persist, the recompute gate must KEEP the
    // /32 secondary rule-routes (it drops only overlays), NOT full-clear them.
    // Before the fix the 30 s safety tick returned clear() unconditionally,
    // silently deleting the /32s `teardown_routes` deliberately kept and
    // defeating the Persist opt-in within ~30 s of pausing.
    use std::sync::atomic::{AtomicBool, Ordering};
    let api = Arc::new(MockWindowsApi::new());
    let live = adapter("vpn", 7, true, true, Some([10, 0, 0, 1]));
    let bind_id = format!("win-adapter:{}", live.adapter_name);
    api.set_adapter_infos(vec![live]);

    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary("S-IVANOV", &bind_id);

    let paused = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&paused);
    let coord = coordinator_with_policy(Arc::clone(&api), Arc::clone(&rules), policy)
        .with_pause_state(Arc::new(move |_sid: &str| {
            if flag.load(Ordering::SeqCst) {
                PausedRouteDisposition::KeepSecondaryHosts
            } else {
                PausedRouteDisposition::Active
            }
        }));

    // Not paused → the /32 secondary route installs.
    coord.recompute_active(&["S-IVANOV".to_string()]).unwrap();
    assert_eq!(coord.owned_count(), 1);

    // Pause with Persist policy → the safety-tick recompute KEEPS the /32.
    paused.store(true, Ordering::SeqCst);
    coord.recompute_active(&["S-IVANOV".to_string()]).unwrap();
    assert_eq!(
        coord.owned_count(),
        1,
        "Persist keeps the /32 rule-route across a paused re-drive"
    );
    assert_eq!(
        table_dests(&api),
        HashSet::from([Ipv4Addr::new(198, 51, 100, 1)]),
        "the matched host still egresses the secondary under Persist pause"
    );
}

/// A pass wedged at the stop does not hold the routes hostage: past the wait
/// our signed rows go straight from the table, a foreign row stays, and the
/// keep-rule-routes stop takes only the overlays.
#[test]
fn a_wedged_pass_does_not_keep_the_stop_from_removing_our_routes() {
    use nrr_platform_api::route_signature::{NETWORK_ROUTE_METRIC, SECONDARY_ROUTE_METRIC};
    let row = |d: [u8; 4], prefix: u8, metric: u32| RouteEntry {
        destination: IpAddr::V4(Ipv4Addr::from(d)),
        prefix_length: prefix,
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        interface_index: 7,
        metric,
        is_ours: false,
        table: nrr_platform_api::RouteTableRef::Main,
    };
    let host = row([198, 51, 100, 1], 32, SECONDARY_ROUTE_METRIC);
    let network = row([10, 20, 0, 0], 16, NETWORK_ROUTE_METRIC);
    let overlay = row([0, 0, 0, 0], 2, SECONDARY_ROUTE_METRIC);
    let foreign = row([0, 0, 0, 0], 1, 1);
    let wait = std::time::Duration::from_millis(50);

    let api = Arc::new(MockWindowsApi::new());
    let coord = coordinator(Arc::clone(&api), Arc::new(FakeRules::new()));
    api.set_route_table(vec![
        host.clone(),
        network.clone(),
        overlay.clone(),
        foreign.clone(),
    ]);
    {
        let _wedged = coord.pass_lock.lock().unwrap();
        let delta = coord.teardown_keep_rule_routes_within(wait).unwrap();
        assert_eq!(delta.removed, 1);
    }
    let left: Vec<(IpAddr, u8)> = api
        .get_ip_forward_table()
        .unwrap()
        .iter()
        .map(|r| (r.destination, r.prefix_length))
        .collect();
    assert!(!left.contains(&(overlay.destination, 2)), "{left:?}");
    assert!(left.contains(&(host.destination, 32)), "{left:?}");
    assert!(left.contains(&(network.destination, 16)), "{left:?}");

    api.set_route_table(vec![host, network, overlay, foreign.clone()]);
    let began = std::time::Instant::now();
    {
        let _wedged = coord.pass_lock.lock().unwrap();
        let delta = coord.teardown_within(wait).unwrap();
        assert_eq!(delta.removed, 3);
    }
    assert!(began.elapsed() < std::time::Duration::from_secs(5));
    let left: Vec<(IpAddr, u8)> = api
        .get_ip_forward_table()
        .unwrap()
        .iter()
        .map(|r| (r.destination, r.prefix_length))
        .collect();
    assert_eq!(left, vec![(foreign.destination, 1)]);
}

fn name_rule(id: &str, host: &str) -> CanonicalRule {
    CanonicalRule {
        address_match: Some(CanonicalAddressMatch::ExactFqdn(host.into())),
        ..ip_rule(id, 0, 0, 0, 0)
    }
}

fn coordinator_with_dns_setting(
    api: Arc<MockWindowsApi>,
    rules: Arc<FakeRules>,
    setting_on: bool,
) -> SecondaryRouteCoordinator {
    coordinator(api, rules)
        .with_dns_via_secondary(Arc::new(std::sync::atomic::AtomicBool::new(setting_on)))
}

/// With "DNS through the tunnel" off the service still asks the additional
/// link's rule hosts through the tunnel, which needs exactly one resolver's
/// route there: a wider set would move other programs' lookups into it.
#[test]
fn with_the_dns_setting_off_one_resolver_rides_the_tunnel_while_a_rule_names_a_host() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![
            name_rule("r1", "tunnel.example"),
            ip_rule("r2", 198, 51, 100, 1),
        ]),
    );
    let coord = coordinator_with_dns_setting(Arc::clone(&api), Arc::clone(&rules), false);

    coord
        .recompute_for("S-IVANOV", &res(Some(target())))
        .unwrap();
    assert_eq!(
        table_dests(&api),
        HashSet::from([
            Ipv4Addr::new(198, 51, 100, 1),
            crate::dns_egress::RULE_HOST_RESOLVER
        ])
    );
    let resolver_route = api
        .get_ip_forward_table()
        .unwrap()
        .into_iter()
        .find(|r| r.destination == IpAddr::V4(crate::dns_egress::RULE_HOST_RESOLVER))
        .expect("the resolver route");
    assert_eq!(
        (resolver_route.prefix_length, resolver_route.interface_index),
        (32, target().interface_index),
        "via the additional link"
    );

    // The last name rule goes: nothing is asked there any more.
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r2", 198, 51, 100, 1)]),
    );
    coord
        .recompute_for("S-IVANOV", &res(Some(target())))
        .unwrap();
    assert_eq!(
        table_dests(&api),
        HashSet::from([Ipv4Addr::new(198, 51, 100, 1)])
    );
}

#[test]
fn with_the_dns_setting_on_the_public_resolvers_ride_the_tunnel_instead() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![name_rule("r1", "tunnel.example")]),
    );
    let tracker = Arc::new(crate::secondary_liveness::SecondaryLivenessTracker::new(10));
    let coord = coordinator_with_dns_setting(Arc::clone(&api), rules, true).with_liveness_probe(
        Arc::clone(&tracker),
        Arc::new(nrr_platform_api::reachability::MockReachabilityProbe::new(
            true,
        )),
    );
    let secondary = target();
    let recompute = || {
        coord
            .recompute_for("S-IVANOV", &res(Some(secondary.clone())))
            .unwrap();
        table_dests(&api)
    };
    let public_dns: HashSet<_> = crate::dns_egress::PUBLIC_DNS_SERVERS
        .iter()
        .copied()
        .collect();
    assert_eq!(recompute(), public_dns);
    tracker.record(
        secondary.interface_index,
        false,
        crate::boot_clock::BootInstant::now(),
    );
    assert!(
        recompute().is_empty(),
        "VPN bootstrap needs the public DNS routes released immediately"
    );
    tracker.record(
        secondary.interface_index,
        true,
        crate::boot_clock::BootInstant::now(),
    );
    assert!(
        recompute().is_empty(),
        "a single response must not cut off VPN bootstrap"
    );
    for _ in 0..2 {
        tracker.record(
            secondary.interface_index,
            true,
            crate::boot_clock::BootInstant::now(),
        );
    }
    assert_eq!(
        recompute(),
        public_dns,
        "stable recovery restores public DNS routes"
    );
}

#[test]
fn a_failed_probe_does_not_expose_the_rule_host_resolver_to_the_primary_route() {
    use crate::boot_clock::{simulate_sleep, BootInstant};
    use std::time::Duration;

    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![name_rule("r1", "tunnel.example")]),
    );
    let tracker = Arc::new(crate::secondary_liveness::SecondaryLivenessTracker::new(10));
    let coord = coordinator_with_dns_setting(Arc::clone(&api), rules, false).with_liveness_probe(
        Arc::clone(&tracker),
        Arc::new(nrr_platform_api::reachability::MockReachabilityProbe::new(
            false,
        )),
    );
    let secondary = target();
    let resolver = IpAddr::V4(crate::dns_egress::RULE_HOST_RESOLVER);
    let recompute = || {
        let resolved = coord.gate_secondary_on_liveness("S-IVANOV", Some(secondary.clone()));
        coord.recompute_for("S-IVANOV", &res(resolved)).unwrap();
        api.get_ip_forward_table()
            .unwrap()
            .into_iter()
            .filter(|route| route.destination == resolver)
            .map(|route| (route.prefix_length, route.interface_index))
            .collect::<Vec<_>>()
    };
    let expected = vec![(32, secondary.interface_index)];
    tracker.record(secondary.interface_index, true, BootInstant::now());
    assert_eq!(
        recompute(),
        expected,
        "the tunnel starts with the resolver route"
    );
    tracker.record(secondary.interface_index, false, BootInstant::now());
    assert_eq!(
        recompute(),
        expected,
        "a probe failure must not expose protected DNS"
    );
    simulate_sleep(Duration::from_secs(10));
    tracker.record(secondary.interface_index, false, BootInstant::now());
    assert!(
        recompute().is_empty(),
        "a dead tunnel must release its resolver route"
    );
    tracker.record(secondary.interface_index, true, BootInstant::now());
    assert_eq!(
        recompute(),
        expected,
        "recovery must restore the protected /32"
    );
}

/// Settings but no rule revision ("Start empty", a reset with no baseline)
/// route exactly as an emptied book: the additional connection still carries
/// what its default route promises, rather than every route coming down.
#[test]
fn no_rule_revision_routes_as_an_emptied_book() {
    let table_for = |rules: Arc<FakeRules>| {
        let api = Arc::new(MockWindowsApi::new());
        let policy = Arc::new(FakePolicy::new());
        policy.bind_secondary("S-IVANOV", "vpn");
        policy.set_mode(
            "S-IVANOV",
            crate::per_sid_orchestrator::PerSidBehaviorMode::PreferSecondaryWhenAvailable,
        );
        let coord = coordinator_with_policy(Arc::clone(&api), rules, policy);
        let resolution = RouteResolution {
            mode: RouteBehaviorMode::PreferSecondaryWhenAvailable,
            primary: None,
            secondary: Some(target()),
        };
        coord.recompute_for("S-IVANOV", &resolution).unwrap();
        table_dests(&api)
    };
    let emptied = Arc::new(FakeRules::new());
    emptied.set_secondary("S-IVANOV", CanonicalRuleSet::from_rules(vec![]));
    let emptied = table_for(emptied);
    assert!(
        !emptied.is_empty(),
        "fixture: an emptied book routes the overlay"
    );
    assert_eq!(table_for(Arc::new(FakeRules::new())), emptied);
}

/// A book that cannot be read is not "no rules": the routes a crashed run
/// left and this one adopted stay until it reads, as the filters do.
#[test]
fn an_unreadable_book_keeps_the_routes_adopted_after_a_crash() {
    struct Unreadable;
    impl RulesProvider for Unreadable {
        fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
            None
        }
        fn rules_read_for(&self, _principal: &str) -> crate::per_sid_orchestrator::RulesRead {
            crate::per_sid_orchestrator::RulesRead::Unreadable("database is locked".into())
        }
    }
    let api = Arc::new(MockWindowsApi::new());
    let ours = RouteEntry {
        destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        prefix_length: 32,
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        interface_index: 9,
        metric: 5,
        is_ours: false,
        table: nrr_platform_api::RouteTableRef::Main,
    };
    api.set_route_table(vec![ours]);
    let sec = adapter("vpn", 9, true, true, Some([10, 0, 0, 1]));
    let sec_id = sec.stable_id();
    api.set_adapter_infos(vec![sec]);
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary("S-IVANOV", &sec_id);
    let coord = SecondaryRouteCoordinator::new(
        Arc::clone(&api) as Arc<dyn RouteTablePort>,
        Arc::new(Unreadable) as Arc<dyn RulesProvider>,
        policy as Arc<dyn RoutePolicySource>,
        Arc::new(MockFqdnCacheLookup::new()) as Arc<dyn FqdnCacheLookup>,
        Arc::new(|| false) as RuleScopeProvider,
    );
    coord.adopt_orphans_from_table();
    assert_eq!(coord.owned_count(), 1, "fixture: the orphan is adopted");

    let report = coord
        .recompute_active_observed(&["S-IVANOV".to_string()])
        .unwrap();
    assert_eq!(
        report.disposition,
        RouteCoordinatorDisposition::HeldUnreadable
    );
    assert!(
        report.table.is_none(),
        "holding did not run a table reconcile"
    );
    assert_ne!(
        coord.application_recovery_for_sid("S-IVANOV"),
        RecoveryOutcome::Applied,
        "a pass that held the old routes cannot claim it applied today's book"
    );
    assert_eq!(
        report.users[0].disposition,
        RouteUserDisposition::HeldUnreadable
    );
    assert!(
        table_dests(&api).contains(&Ipv4Addr::new(198, 51, 100, 1)),
        "an unreadable book took down the routes it could not judge"
    );
}

#[test]
fn coordinator_zero_delta_clear_reports_a_real_table_pass() {
    let coord = coordinator(Arc::new(MockWindowsApi::new()), Arc::new(FakeRules::new()));
    let report = coord.recompute_active_observed(&[]).unwrap();
    assert_eq!(
        report.disposition,
        RouteCoordinatorDisposition::NoServedUsers
    );
    assert!(report.delta.is_noop());
    let table = report
        .table
        .expect("clearing an empty table is still a reconciler invocation");
    assert_eq!(
        table.submission,
        crate::route_reconciler::RouteSubmission::NoActions
    );
    assert!(table.desired().is_empty());
}

#[test]
fn coordinator_reports_created_routes_without_disclosing_the_user_in_debug() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-PRIVATE-ROUTE-OWNER",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let coord = coordinator(api, rules);
    let report = coord
        .recompute_for_observed("S-PRIVATE-ROUTE-OWNER", &res(Some(target())))
        .unwrap();
    assert_eq!(report.disposition, RouteCoordinatorDisposition::Recomputed);
    assert_eq!(report.delta.added, 1);
    let table = report.table.as_ref().expect("actual route result");
    assert_eq!(table.newly_owned, 1);
    assert_eq!(table.desired().len(), 1);
    assert_eq!(report.users[0].sid(), "S-PRIVATE-ROUTE-OWNER");
    let debug = format!("{report:?}");
    assert!(!debug.contains("S-PRIVATE-ROUTE-OWNER"));
    assert!(!debug.contains("198.51.100.1"));
}

#[test]
fn coordinator_deadline_sweep_is_not_reported_as_a_reconciled_table() {
    let api = Arc::new(MockWindowsApi::new());
    let rules = Arc::new(FakeRules::new());
    rules.set_secondary(
        "S-IVANOV",
        CanonicalRuleSet::from_rules(vec![ip_rule("r1", 198, 51, 100, 1)]),
    );
    let coord = coordinator(Arc::clone(&api), rules);
    coord
        .recompute_for("S-IVANOV", &res(Some(target())))
        .unwrap();
    let _held = coord.pass_lock.lock().unwrap();
    let report = coord
        .teardown_observed_within(Duration::ZERO, false)
        .unwrap();
    assert_eq!(
        report.disposition,
        RouteCoordinatorDisposition::EmergencySweep
    );
    assert!(
        report.table.is_none(),
        "a signature sweep is not a reconciler receipt"
    );
    assert_eq!(report.delta.removed, 1);
    assert!(table_dests(&api).is_empty());
}
