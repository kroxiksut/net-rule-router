use super::*;

// ── Route before block ─────────────────────────────────────

/// Fixture whose route-sync hook records how many filters were live in WFP
/// at the instant it ran. A recorded `0` therefore proves the route pass
/// ran BEFORE any pin reached the engine — the ordering under test, without
/// a real route table or a real WFP engine.
#[allow(clippy::type_complexity)]
fn fixture_with_route_sync(
    resolution: Option<KillSwitchResolution>,
) -> (
    Arc<MockWindowsApi>,
    Arc<PerSidApplyOrchestrator>,
    Arc<ScriptedSource>,
    Arc<ScriptedRules>,
    Arc<Mutex<Vec<usize>>>,
) {
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    let observed: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    let hook = {
        let api = Arc::clone(&api);
        let observed = Arc::clone(&observed);
        let hook: RouteSyncHook = Arc::new(move || {
            let live = api
                .wfp_filters
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len();
            observed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(live);
            Ok(())
        });
        hook
    };
    let orch = Arc::new(
        PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            cache,
            Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
        )
        .with_kill_switch_resolver(Arc::new(move |_, _| resolution.clone()))
        .with_route_sync(hook),
    );
    (api, orch, source, rules, observed)
}

#[test]
fn route_sync_runs_before_a_cold_install_lands_destination_pins() {
    let (api, orch, src, rules, observed) = fixture_with_route_sync(Some(full_ks_resolution()));
    rules.set(rules_with_secondary_ip(Ipv4Addr::new(203, 0, 113, 10)));
    src.set("S-1-5-21-A", snap_block("Wi-Fi", "TAP"));

    orch.install_for_sid("S-1-5-21-A").unwrap();

    let live = api.wfp_filters.lock().unwrap().clone();
    assert!(
        live.iter().any(record_is_destination_block),
        "the install must have landed at least one destination-scoped block",
    );
    let calls = observed.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![0],
        "the route pass ran, and ran on an empty engine"
    );
}

#[test]
fn route_sync_is_skipped_when_nothing_destination_scoped_is_blocked() {
    // A primary-only policy emits rule permits and no leak-guard at all —
    // no destination block, so the ordering hook must not fire and the
    // steady state costs nothing.
    let (_api, orch, src, rules, observed) = fixture_with_route_sync(None);
    rules.set(rules_with_n_primary_ips(1));
    src.set("S-1-5-21-A", snap_primary_only("Wi-Fi"));

    orch.install_for_sid("S-1-5-21-A").unwrap();

    assert!(
        observed.lock().unwrap().is_empty(),
        "no new destination block ⇒ no route sync",
    );
}

#[test]
fn route_sync_runs_before_a_reconcile_pins_a_newly_covered_destination() {
    let (api, orch, src, rules, observed) = fixture_with_route_sync(Some(full_ks_resolution()));
    rules.set(rules_with_secondary_ips(&[Ipv4Addr::new(203, 0, 113, 10)]));
    src.set("S-1-5-21-A", snap_block("Wi-Fi", "TAP"));
    orch.install_for_sid("S-1-5-21-A").unwrap();
    let after_install = api.wfp_filters.lock().unwrap().len();
    observed.lock().unwrap().clear();

    // The FQDN/app stores growing a destination is what the reconcile sees;
    // a second rule address is the deterministic stand-in for it.
    rules.set(rules_with_secondary_ips(&[
        Ipv4Addr::new(203, 0, 113, 10),
        Ipv4Addr::new(203, 0, 113, 11),
    ]));
    let added = orch.reconcile_secondary_coverage("S-1-5-21-A").unwrap();

    assert!(added > 0, "the reconcile must have grown the pin set");
    let calls = observed.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![after_install],
        "the route pass ran exactly once, before the new pins reached the engine",
    );
}

#[test]
fn route_sync_is_skipped_when_a_reconcile_changes_nothing() {
    let (_api, orch, src, rules, observed) = fixture_with_route_sync(Some(full_ks_resolution()));
    rules.set(rules_with_secondary_ip(Ipv4Addr::new(203, 0, 113, 10)));
    src.set("S-1-5-21-A", snap_block("Wi-Fi", "TAP"));
    orch.install_for_sid("S-1-5-21-A").unwrap();
    observed.lock().unwrap().clear();

    let added = orch.reconcile_secondary_coverage("S-1-5-21-A").unwrap();

    assert_eq!(added, 0, "coverage is unchanged");
    assert!(
        observed.lock().unwrap().is_empty(),
        "an unchanged reconcile must not drive the route pass",
    );
}

/// What the two hooks were asked, for the scoped-versus-full tests.
struct SyncCalls {
    full: Arc<Mutex<usize>>,
    scoped: Arc<Mutex<Vec<Vec<std::net::IpAddr>>>>,
}

fn orch_with_both_hooks(
    scoped_answer: bool,
) -> (
    Arc<PerSidApplyOrchestrator>,
    Arc<ScriptedSource>,
    Arc<ScriptedRules>,
    SyncCalls,
) {
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    let calls = SyncCalls {
        full: Arc::new(Mutex::new(0)),
        scoped: Arc::new(Mutex::new(Vec::new())),
    };
    let full = Arc::clone(&calls.full);
    let scoped = Arc::clone(&calls.scoped);
    let orch = Arc::new(
        PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            Arc::new(MockFqdnCacheLookup::new()) as Arc<dyn FqdnCacheLookup>,
            Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
        )
        .with_kill_switch_resolver(Arc::new(|_, _| Some(full_ks_resolution())))
        .with_route_sync(Arc::new(move || {
            *full.lock().unwrap() += 1;
            Ok(())
        }))
        .with_scoped_route_sync(Arc::new(move |_, hosts| {
            scoped.lock().unwrap().push(hosts.to_vec());
            scoped_answer
        })),
    );
    (orch, source, rules, calls)
}

#[test]
fn a_few_new_host_pins_route_only_their_own_addresses() {
    let (orch, src, rules, calls) = orch_with_both_hooks(true);
    rules.set(rules_with_secondary_ip(Ipv4Addr::new(203, 0, 113, 10)));
    src.set("S-1-5-21-A", snap_block("Wi-Fi", "TAP"));

    orch.install_for_sid("S-1-5-21-A").unwrap();

    let scoped = calls.scoped.lock().unwrap().clone();
    assert_eq!(scoped.len(), 1, "the narrow sync ran once");
    assert!(scoped[0].contains(&std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))));
    assert_eq!(*calls.full.lock().unwrap(), 0, "no full route plan");
}

#[test]
fn a_declined_narrow_sync_falls_back_to_the_full_route_pass() {
    let (orch, src, rules, calls) = orch_with_both_hooks(false);
    rules.set(rules_with_secondary_ip(Ipv4Addr::new(203, 0, 113, 10)));
    src.set("S-1-5-21-A", snap_block("Wi-Fi", "TAP"));

    orch.install_for_sid("S-1-5-21-A").unwrap();

    assert_eq!(calls.scoped.lock().unwrap().len(), 1);
    assert_eq!(*calls.full.lock().unwrap(), 1);
}

#[test]
fn dns_evidence_is_withdrawn_before_route_sync_without_removing_filters_or_other_users() {
    for reconcile in [false, true] {
        let sid = if reconcile {
            "S-1-5-21-sync-reconcile"
        } else {
            "S-1-5-21-sync-install"
        };
        let other = "S-1-5-21-sync-other";
        let third = "S-1-5-21-sync-third";
        let old = Ipv4Addr::new(192, 0, 2, 70);
        let api = Arc::new(MockWindowsApi::new());
        let session = Arc::new(
            WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).expect("session"),
        );
        let source = Arc::new(ScriptedSource::default());
        let rules = Arc::new(ScriptedRules::default());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let register = crate::enforced_addresses::global_enforced_addresses();
        let hook: RouteSyncHook = {
            let register = Arc::clone(&register);
            let api = Arc::clone(&api);
            let observed = Arc::clone(&observed);
            Arc::new(move || {
                observed.lock().expect("observations").push((
                    register.is_enforced(sid, old),
                    register.is_enforced(other, old),
                    register.is_enforced(third, old),
                    api.wfp_filters.lock().expect("filters").len(),
                ));
                Ok(())
            })
        };
        let orch = PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            Arc::new(MockFqdnCacheLookup::new()) as Arc<dyn FqdnCacheLookup>,
            Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
        )
        .with_kill_switch_resolver(Arc::new(|_, _| Some(full_ks_resolution())))
        .with_route_sync(hook);
        source.set(sid, snap_block("Wi-Fi", "TAP"));
        rules.set(rules_with_secondary_ip(old));
        if reconcile {
            orch.install_for_sid(sid).expect("initial install");
            rules.set(rules_with_secondary_ips(&[
                old,
                Ipv4Addr::new(192, 0, 2, 71),
            ]));
        }
        let live_before = api.wfp_filters.lock().expect("filters").len();
        register.publish(sid, [old]);
        register.publish(other, [old]);
        register.publish(third, [old]);
        observed.lock().expect("observations").clear();
        if reconcile {
            orch.reconcile_secondary_coverage(sid).expect("reconcile");
        } else {
            orch.install_for_sid(sid).expect("install");
        }
        let calls = observed.lock().expect("observations").clone();
        register.forget(sid);
        register.forget(other);
        register.forget(third);
        assert_eq!(
            calls,
            vec![(false, true, true, live_before)],
            "reconcile={reconcile}"
        );
    }
}
