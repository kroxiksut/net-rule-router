use super::*;

#[test]
fn managed_local_tracking_preserves_uncertainty_and_ignores_empty_entries() {
    let (_, orch, _, _, _) = fixture();
    {
        let mut state = orch.state.lock().expect("tracking state");
        for (sid, installed, uncertain, replay_required) in [
            ("S-1-5-21-1-2-3-1001", vec![1], vec![], false),
            ("S-1-5-21-1-2-3-1002", vec![], vec![2], true),
            ("S-1-5-21-1-2-3-1003", vec![], vec![], false),
            ("S-1-5-21-1-2-3-1004", vec![4], vec![], true),
        ] {
            state.insert(
                sid.into(),
                PerSidFilterSet {
                    sid: sid.into(),
                    installed: installed
                        .into_iter()
                        .map(|raw| WfpFilterId { raw })
                        .collect(),
                    uncertain: uncertain
                        .into_iter()
                        .map(|raw| WfpFilterId { raw })
                        .collect(),
                    replay_required,
                    ..PerSidFilterSet::default()
                },
            );
        }
    }
    let snapshot = orch.managed_local_tracking().expect("local snapshot");
    assert_eq!(snapshot.acknowledged, ["S-1-5-21-1-2-3-1001"]);
    assert_eq!(
        snapshot.uncertain,
        ["S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1004"]
    );
}

#[test]
fn managed_local_tracking_refuses_pending_orphans() {
    let (_, orch, _, _, _) = fixture();
    *orch.pending_orphans.lock().expect("pending orphans") = Some(vec![7]);
    assert!(orch.managed_local_tracking().is_err());
}

#[test]
fn unreadable_principal_cache_rejects_filter_computation() {
    use crate::fqdn_cache_lookup::{FqdnCacheLookup, FqdnCacheSnapshot};
    struct UnreadableCache;
    impl FqdnCacheLookup for UnreadableCache {
        fn ips_for_hostname(&self, _: &str) -> Vec<IpAddr> {
            Vec::new()
        }
        fn hostnames_under_suffix(&self, _: &str, _: usize) -> Vec<String> {
            Vec::new()
        }
        fn snapshot_for_principal(
            &self,
            _: &str,
        ) -> Result<Option<Arc<FqdnCacheSnapshot>>, String> {
            Err("test read failure".into())
        }
    }
    let (_, mut orch, policies, rules, _) = fixture();
    let sid = "S-1-5-21-cache-failure";
    policies.set(sid, snap_full("Wi-Fi", "TAP"));
    rules.set(rules_with_n_primary_ips(2));
    Arc::get_mut(&mut orch)
        .expect("exclusive fixture")
        .fqdn_cache = Arc::new(UnreadableCache);
    assert!(matches!(
        orch.compute_filters_for_sid(sid, false, None, ComputeIntent::Preview),
        Err(OrchestratorError::CacheUnreadable(_))
    ));
}

#[test]
fn filter_compute_requests_the_target_principals_cache() {
    use crate::fqdn_cache_lookup::{FqdnCacheLookup, FqdnCacheSnapshot};
    use std::sync::Mutex;

    struct ObservedCache(Mutex<Vec<String>>);
    impl FqdnCacheLookup for ObservedCache {
        fn ips_for_hostname(&self, _: &str) -> Vec<IpAddr> {
            Vec::new()
        }
        fn hostnames_under_suffix(&self, _: &str, _: usize) -> Vec<String> {
            Vec::new()
        }
        fn snapshot_for_principal(
            &self,
            principal: &str,
        ) -> Result<Option<Arc<FqdnCacheSnapshot>>, String> {
            self.0
                .lock()
                .expect("observations")
                .push(principal.to_owned());
            Ok(None)
        }
    }

    let (_, mut orch, policies, rules, _) = fixture();
    let sid = "S-1-5-21-cache-owner";
    policies.set(sid, snap_full("Wi-Fi", "TAP"));
    rules.set(rules_with_n_primary_ips(2));
    let cache = Arc::new(ObservedCache(Mutex::new(Vec::new())));
    Arc::get_mut(&mut orch)
        .expect("exclusive fixture")
        .fqdn_cache = cache.clone();
    orch.compute_filters_for_sid(sid, false, None, ComputeIntent::Preview)
        .expect("compute");
    assert_eq!(*cache.0.lock().expect("observations"), [sid]);
}

#[test]
fn unchanged_filter_ids_require_fresh_readback_for_a_new_book() {
    let sid = "S-1-5-21-book-readback-generation";
    let dest = Ipv4Addr::new(192, 0, 2, 44);
    let (api, orch, policies, rules) = fixture_with_luid(Some(KS_LUID));
    policies.set(sid, snap_full("Wi-Fi", "TAP"));
    rules.set(rules_with_secondary_ip(dest));
    let book = BookSource::Applying {
        owner: sid.to_owned(),
        generation: 1,
        activation: None,
    };
    *rules.source.lock().unwrap() = Some((book.clone(), 1));
    orch.install_for_sid(sid).expect("install first book");
    let register = crate::enforced_addresses::global_enforced_addresses();
    assert!(register.is_enforced(sid, dest));
    let ids = orch.installed_filter_ids(sid);

    *rules.source.lock().unwrap() = Some((book.clone(), 2));
    api.set_incomplete_wfp_enumeration(true);
    orch.reconcile_secondary_coverage(sid)
        .expect("reconcile same filters");
    assert_eq!(orch.installed_filter_ids(sid), ids);
    assert!(
        !register.is_enforced(sid, dest),
        "old readback survived a new book"
    );

    api.set_incomplete_wfp_enumeration(false);
    orch.reconcile_secondary_coverage(sid)
        .expect("retry readback");
    assert!(register.is_enforced(sid, dest));
    let current = crate::enforced_addresses::ReadbackBook::new(&book, 2).expect("book");
    assert!(register.book_matches(sid, Some(&current)));
    register.forget(sid);
}

#[test]
fn install_and_supplied_recompile_report_their_own_filter_inputs() {
    let (_, orch, policies, rules, _) = fixture();
    let sid = "S-1-5-21-filter-report-a";
    policies.set(sid, snap_primary_only("Wi-Fi"));
    let supplied_book = rules_with_n_primary_ips(3);
    let mut initial_book = supplied_book.clone();
    let mut primary = initial_book.rule_book.primary.rules().to_vec();
    // Use the lower slots first so recompile only appends a filter weight.
    primary.sort_by_key(|rule| match rule.address_match {
        Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(ip))) => {
            nrr_platform_api::wfp_slotting::slot_of(ip)
        }
        _ => panic!("the fixture contains only exact IPv4 rules"),
    });
    primary.pop().expect("three initial candidates");
    initial_book.rule_book.primary = CanonicalRuleSet::from_rules(primary);
    rules.set(initial_book);
    let source = BookSource::Applying {
        owner: nrr_storage::BASELINE_PRINCIPAL.to_owned(),
        generation: 6,
        activation: None,
    };
    *rules.source.lock().unwrap() = Some((source.clone(), 6));

    let installed = orch.install_for_sid_observed(sid).expect("install book");
    assert_eq!(installed.book_source, Some(source));
    assert_eq!(installed.book_decode_generation, 6);
    assert_eq!(installed.filters_added, 2);
    assert!(matches!(
        installed.disposition,
        FilterReconcileDisposition::Submitted { .. }
    ));

    let supplied = orch
        .recompile_for_sid_with_rules_observed(sid, &supplied_book)
        .expect("install caller's book");
    assert_eq!(supplied.book_source, Some(BookSource::Untracked));
    assert_eq!(supplied.book_decode_generation, 0);
    assert_eq!(supplied.filters_added, 1);
    assert_eq!(supplied.live_total, 3);
    assert!(matches!(
        supplied.disposition,
        FilterReconcileDisposition::Submitted { .. }
    ));
}

#[test]
fn recompile_reports_earlier_withdrawal_with_its_own_book_source() {
    use std::collections::VecDeque;

    struct SequentialBooks(Mutex<VecDeque<(BookSource, u64)>>);
    impl RulesProvider for SequentialBooks {
        fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
            Some(rules_with_n_primary_ips(2))
        }

        fn rules_read_with_source_for(&self, _: &str) -> RulesRead<SourcedRulesSnapshot> {
            let (source, decode_generation) = self.0.lock().unwrap().pop_front().unwrap();
            RulesRead::Rules(SourcedRulesSnapshot {
                snapshot: rules_with_n_primary_ips(2),
                source,
                decode_generation,
            })
        }
    }

    let sid = "S-1-5-21-withdrawal-report";
    let book_source = |generation| BookSource::Applying {
        owner: if generation == 3 {
            sid.to_owned()
        } else {
            nrr_storage::BASELINE_PRINCIPAL.to_owned()
        },
        generation,
        activation: None,
    };
    let books = [
        (book_source(1), 1),
        (book_source(2), 2),
        (book_source(3), 3),
    ];
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let policies = Arc::new(ScriptedSource::default());
    policies.set(sid, snap_primary_only("Wi-Fi"));
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&policies) as Arc<dyn RoutePolicySource>,
        Arc::new(SequentialBooks(Mutex::new(VecDeque::from(books)))),
        Arc::new(MockFqdnCacheLookup::new()),
        Arc::new(CollectAudit::default()),
    );
    assert_eq!(orch.install_for_sid(sid).expect("initial filters"), 2);
    policies.per_sid.lock().unwrap().remove(sid);

    api.record_wfp_history();
    let report = orch.recompile_for_sid_observed(sid).expect("recompile");
    assert!(api.wfp_filters.lock().unwrap().is_empty());
    assert!(!api.wfp_history().is_empty());
    assert_eq!(
        report.disposition,
        FilterReconcileDisposition::NoFiltersRequired
    );
    assert_eq!(report.book_source, Some(book_source(3)));
    assert_eq!(report.book_decode_generation, 3);
    assert_eq!(report.live_total, 0);
    let withdrawal = report
        .prior_withdrawal
        .expect("report the earlier WFP withdrawal");
    assert_eq!(
        withdrawal.disposition,
        FilterReconcileDisposition::Withdrawn
    );
    assert_eq!(withdrawal.book_source, book_source(2));
    assert_eq!(withdrawal.book_decode_generation, 2);
}

#[test]
fn periodic_filter_reconcile_reports_the_book_used_to_build_its_replacement() {
    use super::super::{compute::FilterReconcileDisposition, types::BookSource};

    let sid = "S-1-5-21-A";
    let (api, orch, policies, rules, _) = fixture();
    policies.set(sid, snap_primary_only("Wi-Fi"));
    let newer = rules_with_n_primary_ips(3);
    let mut initial = newer.rule_book.primary.rules().to_vec();
    // Windows IDs include the packed slot's weight. Append the highest slot
    // so this fixture adds ONE filter without reweighting existing slots.
    initial.sort_by_key(|rule| match rule.address_match {
        Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(ip))) => {
            nrr_platform_api::wfp_slotting::slot_of(ip)
        }
        _ => panic!("the fixture contains only exact IPv4 rules"),
    });
    initial.pop().expect("three initial candidates");
    rules.set(ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(initial),
            secondary: CanonicalRuleSet::default(),
        },
    });
    orch.install_for_sid(sid).expect("install initial filters");

    let baseline = BookSource::Stored {
        owner: nrr_storage::BASELINE_PRINCIPAL.to_owned(),
        revision_id: "rev-baseline".to_owned(),
        content_hash: "content-hash".to_owned(),
        include_subdomains: true,
        verify_generation: 3,
        any_zone_generation: 5,
        override_generation: 7,
    };
    *rules.source.lock().unwrap() = Some((baseline.clone(), 19));
    rules.set(newer);
    let applied = orch
        .reconcile_secondary_coverage_with_source(sid)
        .expect("reconcile the newer book");
    assert_eq!(applied.sid, sid);
    assert_eq!(applied.book_source, Some(baseline.clone()));
    assert_eq!(applied.book_decode_generation, 19);
    assert_eq!(applied.filters_added, 1);
    assert_eq!(
        applied.disposition,
        FilterReconcileDisposition::Submitted {
            skipped_filters: 0,
            retirement_held: false,
        }
    );
    assert_eq!(api.wfp_filters.lock().unwrap().len(), 3);

    let unchanged = orch
        .reconcile_secondary_coverage_with_source(sid)
        .expect("reconcile unchanged filters");
    assert_eq!(unchanged.book_source, Some(baseline));
    assert_eq!(unchanged.book_decode_generation, 19);
    assert_eq!(
        unchanged.disposition,
        FilterReconcileDisposition::MatchedTrackedIds
    );

    let skipped = orch
        .reconcile_secondary_coverage_with_source("S-1-5-21-B")
        .expect("untracked user is left alone");
    assert_eq!(skipped.book_source, None);
    assert_eq!(skipped.disposition, FilterReconcileDisposition::Skipped);
}

#[test]
fn a_skipped_guard_does_not_report_success_while_an_obsolete_permit_remains() {
    for periodic in [false, true] {
        let sid = "S-1-5-21-A";
        let other_sid = "S-1-5-21-B";
        let (api, orch, source, rules, audit) = fixture();
        source.set(sid, snap_full("Wi-Fi", "TAP"));
        source.set(other_sid, snap_full("Wi-Fi", "TAP"));
        orch.install_for_sid(sid).unwrap();
        orch.install_for_sid(other_sid).unwrap();
        let old = orch.installed_filter_ids(sid);
        let other = orch.installed_filter_ids(other_sid);
        assert!(api
            .wfp_filters
            .lock()
            .unwrap()
            .iter()
            .any(|record| { old.contains(&record.id) && record.action == WfpAction::Permit }));
        rules.set(rules_with_secondary_ip(Ipv4Addr::new(192, 0, 2, 11)));
        let ComputedFilterSet::Install(plan) = orch
            .compute_filters_for_sid(sid, false, None, ComputeIntent::Preview)
            .unwrap()
        else {
            panic!("the changed policy must have replacement guards");
        };
        let skipped = plan
            .filters
            .iter()
            .find(|spec| spec.guards_traffic())
            .expect("the secondary rule needs a guarding block")
            .id;
        api.set_fail_add_unmaterializable(&[skipped.raw]);

        let result = if periodic {
            orch.reconcile_secondary_coverage(sid).map(|_| ())
        } else {
            orch.install_for_sid(sid).map(|_| ())
        };
        assert!(
            result.is_err(),
            "periodic={periodic}: a skipped guard kept obsolete permits but apply reported success"
        );
        assert!(matches!(
            audit.snapshot().last().unwrap().kind,
            PerSidApplyAuditKind::Failed
        ));
        let tracked = orch.installed_filter_ids(sid);
        let live = api.wfp_filters.lock().unwrap();
        assert!(old.iter().all(|id| tracked.contains(id)));
        assert!(live
            .iter()
            .filter(|record| record.user_sid.as_deref() == Some(sid))
            .all(|record| tracked.contains(&record.id)));
        assert!(other
            .iter()
            .all(|id| live.iter().any(|record| record.id == *id)));
        drop(live);

        api.set_fail_add_unmaterializable(&[]);
        if periodic {
            orch.reconcile_secondary_coverage(sid).unwrap();
        } else {
            orch.install_for_sid(sid).unwrap();
        }
        let live = api.wfp_filters.lock().unwrap();
        assert!(old
            .iter()
            .all(|id| !live.iter().any(|record| record.id == *id)));
        assert!(live.iter().any(|record| record.id == skipped));
        assert!(other
            .iter()
            .all(|id| live.iter().any(|record| record.id == *id)));
    }
}

#[test]
fn managed_dns_ipv6_only_retry_must_recover_after_an_incomplete_readback() {
    let sid = "S-1-5-21-99-98-97-1019";
    let host = "v6-retry.example";
    let address = "2001:db8::17".parse().expect("IPv6 address");
    let (api, orch, source, rules) = fixture_with_ipv6(Some(KS_LUID), host, vec![address]);
    source.set(sid, snap_full("Wi-Fi", "TAP"));
    rules.set(rules_with_secondary_host(host));
    let book = BookSource::Stored {
        owner: sid.to_owned(),
        revision_id: "ipv6-only".into(),
        content_hash: "test".into(),
        include_subdomains: true,
        verify_generation: 1,
        any_zone_generation: 1,
        override_generation: 1,
    };
    *rules.source.lock().expect("book") = Some((book.clone(), 1));
    let current = crate::enforced_addresses::ReadbackBook::new(&book, 1).expect("stored");
    let register = crate::enforced_addresses::global_enforced_addresses();
    api.set_incomplete_wfp_enumeration(true);
    orch.install_for_sid(sid).expect("initial install");
    assert!(!register.book_matches(sid, Some(&current)));
    let ids = orch.installed_filter_ids(sid);
    assert!(!ids.is_empty());
    api.set_incomplete_wfp_enumeration(false);
    orch.reconcile_secondary_coverage(sid)
        .expect("readback retry");
    assert_eq!(ids, orch.installed_filter_ids(sid));
    assert!(
        register.book_matches(sid, Some(&current)),
        "IPv6 permits need a fresh readback too"
    );
    register.forget(sid);
}

#[test]
fn incomplete_layer_readback_cannot_publish_dns_evidence() {
    let sid = "S-1-5-21-incomplete-readback";
    let dest = Ipv4Addr::new(192, 0, 2, 43);
    let (api, orch, source, rules) = fixture_with_luid(Some(KS_LUID));
    source.set(sid, snap_full("Wi-Fi", "TAP"));
    rules.set(rules_with_secondary_ip(dest));
    api.set_incomplete_wfp_enumeration(true);

    orch.install_for_sid(sid).expect("install policy");
    let register = crate::enforced_addresses::global_enforced_addresses();
    assert!(!register.is_enforced(sid, dest));
    assert!(!api.wfp_filters.lock().expect("live filters").is_empty());

    api.set_incomplete_wfp_enumeration(false);
    orch.reconcile_secondary_coverage(sid)
        .expect("retry readback");
    assert!(register.is_enforced(sid, dest));
    register.forget(sid);
}

#[test]
fn a_skipped_secondary_permit_never_publishes_dns_address_evidence() {
    for periodic in [false, true] {
        let sid = if periodic {
            "S-1-5-21-dns-evidence-reconcile"
        } else {
            "S-1-5-21-dns-evidence-install"
        };
        let dest = Ipv4Addr::new(192, 0, 2, 42);
        let (api, orch, source, rules) = fixture_with_luid(Some(KS_LUID));
        source.set(sid, snap_full("Wi-Fi", "TAP"));
        if periodic {
            rules.set(rules_with_secondary_ip(Ipv4Addr::new(192, 0, 2, 41)));
            orch.install_for_sid(sid).expect("install initial policy");
        }
        rules.set(rules_with_secondary_ip(dest));
        let ComputedFilterSet::Install(plan) = orch
            .compute_filters_for_sid(sid, false, None, ComputeIntent::Preview)
            .expect("compute replacement policy")
        else {
            panic!("the Secondary rule needs a filter plan");
        };
        let permits: Vec<_> = plan
            .filters
            .iter()
            .filter(|spec| {
                spec.action == WfpAction::Permit
                    && (spec.remote_ip == Some(dest) || spec.remote_ip_set.contains(&dest))
            })
            .map(|spec| spec.id.raw)
            .collect();
        assert!(
            !permits.is_empty(),
            "the fixture needs a destination permit"
        );
        api.set_fail_add_unmaterializable(&permits);
        if periodic {
            orch.reconcile_secondary_coverage(sid)
                .expect("reconcile policy");
        } else {
            orch.install_for_sid(sid).expect("install policy");
        }
        assert!(api
            .wfp_filters
            .lock()
            .expect("read live filters")
            .iter()
            .all(|record| !permits.contains(&record.id.raw)));
        assert!(
            !crate::enforced_addresses::global_enforced_addresses().is_enforced(sid, dest),
            "periodic={periodic}: a permit skipped by WFP appeared in DNS evidence"
        );
    }
}

#[test]
fn periodic_reconcile_retries_failed_policy_withdrawal_without_touching_another_user() {
    let sid = "S-1-5-21-A";
    let other_sid = "S-1-5-21-B";
    let (api, orch, source, rules, audit) = fixture();
    source.set(sid, snap_full("Wi-Fi", "TAP"));
    source.set(other_sid, snap_full("Wi-Fi", "TAP"));
    orch.install_for_sid(sid).unwrap();
    orch.install_for_sid(other_sid).unwrap();
    let stale = orch.installed_filter_ids(sid)[0];
    let other_ids = orch.installed_filter_ids(other_sid);
    api.set_fail_delete(&[stale.raw]);
    rules.clear();
    // NoPolicy means no settings row, not merely an empty rule book.
    source.per_sid.lock().unwrap().remove(sid);
    assert!(orch.install_for_sid(sid).is_err());

    // The production periodic hook calls this method for every held SID.
    assert!(
        orch.reconcile_secondary_coverage(sid).is_err(),
        "the periodic pass hid the still-failing withdrawal as a successful no-op"
    );
    assert!(orch.installed_filter_ids(sid).contains(&stale));
    assert!(matches!(
        audit.snapshot().last().unwrap().kind,
        PerSidApplyAuditKind::Failed
    ));

    api.set_fail_delete(&[]);
    orch.reconcile_secondary_coverage(sid).unwrap();
    assert!(orch.installed_filter_ids(sid).is_empty());
    let live = api.wfp_filters.lock().unwrap();
    assert!(!live
        .iter()
        .any(|record| record.user_sid.as_deref() == Some(sid)));
    assert!(other_ids
        .iter()
        .all(|id| live.iter().any(|record| record.id == *id)));
    assert!(matches!(
        audit.snapshot().last().unwrap().kind,
        PerSidApplyAuditKind::Updated
    ));
    drop(live);

    let records = audit.snapshot().len();
    orch.reconcile_secondary_coverage(sid).unwrap();
    assert_eq!(
        audit.snapshot().len(),
        records,
        "quiet no-policy ticks must not spam audits"
    );
}

#[test]
fn removing_the_last_policy_keeps_failed_filter_deletions_tracked_and_reports_failure() {
    for action in [WfpAction::Permit, WfpAction::Block] {
        let sid = "S-1-5-21-A";
        let (api, orch, source, rules, _audit) = fixture();
        source.set(sid, snap_full("Wi-Fi", "TAP"));
        orch.install_for_sid(sid).unwrap();
        let stale = orch.state.lock().unwrap().get(sid).unwrap().installed[0];
        api.wfp_filters
            .lock()
            .unwrap()
            .iter_mut()
            .find(|record| record.id == stale)
            .unwrap()
            .action = action;
        api.set_fail_delete(&[stale.raw]);
        rules.clear();
        source.per_sid.lock().unwrap().remove(sid);

        assert!(
            orch.install_for_sid(sid).is_err(),
            "removing the policy claimed success while a {action:?} filter remained"
        );
        assert!(
            orch.state
                .lock()
                .unwrap()
                .get(sid)
                .unwrap()
                .installed
                .contains(&stale),
            "a failed {action:?} removal was orphaned"
        );
        api.set_fail_delete(&[]);
        assert_eq!(orch.install_for_sid(sid).unwrap(), 0);
        assert!(!api
            .wfp_filters
            .lock()
            .unwrap()
            .iter()
            .any(|record| record.id == stale));
    }
}

#[test]
fn install_does_not_report_success_when_an_old_lan_permit_cannot_be_removed() {
    let sid = "S-1-5-21-A";
    let (api, orch, source, _rules, _audit) = fixture();
    source.set(sid, snap_full("Wi-Fi", "TAP"));
    orch.install_for_sid(sid).unwrap();
    let mut stale = api
        .wfp_filters
        .lock()
        .unwrap()
        .iter()
        .find(|f| f.action == WfpAction::Permit && f.user_sid.as_deref() == Some(sid))
        .expect("fixture has a user permit")
        .clone();
    stale.id = WfpFilterId { raw: 900_001 };
    stale.remote_ip = None;
    stale.remote_ip_set.clear();
    stale.remote_subnet = Some((Ipv4Addr::new(192, 168, 0, 0), 16));
    api.wfp_filters.lock().unwrap().push(stale.clone());
    orch.state
        .lock()
        .unwrap()
        .get_mut(sid)
        .unwrap()
        .installed
        .push(stale.id);
    api.set_fail_delete(&[stale.id.raw]);

    assert!(
        orch.install_for_sid(sid).is_err(),
        "install reported success while an obsolete broad LAN permit remains"
    );
    assert!(
        orch.state
            .lock()
            .unwrap()
            .get(sid)
            .unwrap()
            .installed
            .contains(&stale.id),
        "failed removal must stay tracked for retry"
    );
    api.set_fail_delete(&[]);
    orch.install_for_sid(sid)
        .expect("retry can finish after removal recovers");
    assert!(!api
        .wfp_filters
        .lock()
        .unwrap()
        .iter()
        .any(|f| f.id == stale.id));
}

#[test]
fn a_failed_removal_of_a_broad_lan_permit_is_not_reported_as_applied() {
    let sid = "S-1-5-21-LAN";
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(api.clone() as Arc<dyn WindowsApiPort>).unwrap());
    let filter = |raw, owner: &str, action, subnet, weight| WfpFilterSpec {
        id: WfpFilterId { raw },
        layer: WfpLayerKey::AleAuthConnectV4,
        action,
        user_sid: Some(owner.to_owned()),
        remote_subnet: subnet,
        weight,
        remote_ip: None,
        remote_ip_set: Vec::new(),
        remote_ip_set_v6: Vec::new(),
        remote_port: None,
        app_pattern: None,
        local_interface_luid: None,
        remote_subnet_v6: None,
        ip_protocol: None,
        remote_subnet_set: Vec::new(),
    };
    let broad = filter(
        9001,
        sid,
        WfpAction::Permit,
        Some((Ipv4Addr::new(192, 168, 0, 0), 16)),
        5_242_891,
    );
    let block = filter(9002, sid, WfpAction::Block, None, 1_000_000);
    let other = filter(
        9003,
        "S-1-5-21-OTHER",
        WfpAction::Permit,
        Some((Ipv4Addr::new(192, 168, 0, 0), 16)),
        5_242_891,
    );
    let adjacent = filter(
        9004,
        sid,
        WfpAction::Permit,
        Some((Ipv4Addr::new(192, 168, 2, 0), 24)),
        5_242_891,
    );
    session
        .execute_wfp_plan(
            &[broad.clone(), block.clone(), other.clone()]
                .into_iter()
                .map(WfpFilterAction::AddFilter)
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::new(ScriptedSource::default()),
        Arc::new(ScriptedRules::default()),
        Arc::new(MockFqdnCacheLookup::new()),
        Arc::new(CollectAudit::default()),
    );
    orch.upsert_state(sid, vec![broad.id, block.id]);
    api.set_fail_delete(&[broad.id.raw]);
    let desired = vec![block.clone(), adjacent.clone()];
    let first = orch.reconcile_to_desired(
        sid,
        vec![broad.id, block.id],
        desired.clone(),
        false,
        "refused LAN",
        false,
    );
    assert!(
        first.is_err(),
        "the refused LAN still has a broad permit but reconciliation reported success"
    );
    let tracked = orch
        .state
        .lock()
        .unwrap()
        .get(sid)
        .unwrap()
        .installed
        .clone();
    assert!(
        tracked.contains(&broad.id),
        "the retry lost the stale permit"
    );
    assert!(
        !api.wfp_filters
            .lock()
            .unwrap()
            .iter()
            .any(|record| record.id == adjacent.id),
        "a refused replacement must not publish a partial new permit"
    );
    assert_eq!(
        tracked,
        vec![broad.id, block.id],
        "a refused replacement must keep tracking the previous policy"
    );
    assert!(api
        .wfp_filters
        .lock()
        .unwrap()
        .iter()
        .any(|record| record.id == block.id));
    assert!(api
        .wfp_filters
        .lock()
        .unwrap()
        .iter()
        .any(|record| record.id == other.id));
    api.set_fail_delete(&[]);
    orch.reconcile_to_desired(sid, tracked, desired, false, "retry refused LAN", false)
        .unwrap();
    assert!(!api
        .wfp_filters
        .lock()
        .unwrap()
        .iter()
        .any(|record| record.id == broad.id));
    assert!(api
        .wfp_filters
        .lock()
        .unwrap()
        .iter()
        .any(|record| record.id == other.id));
}

#[test]
fn compute_records_unresolved_app_rules_into_status() {
    // an app rule whose exe resolves to no path (the
    // default NoopAppPathResolver) must publish the app pattern into the
    // shared `AppEnforcementStatus` for the GUI banner, while still
    // computing a (possibly empty) filter set.
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    source.set("S-1-5-21-APP", snap_primary_only("Wi-Fi"));
    let rules = Arc::new(ScriptedRules::default());
    rules.set(rules_with_one_app("ab.exe"));
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    let status = crate::app_enforcement_status::AppEnforcementStatus::new();
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&source) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        cache,
        Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
    )
    .with_app_enforcement_status(status.clone());

    // Empty before any compute.
    assert!(status.unresolved("S-1-5-21-APP").is_empty());

    orch.compute_filters_for_sid("S-1-5-21-APP", true, None, ComputeIntent::Apply)
        .unwrap();

    assert_eq!(
        status.unresolved("S-1-5-21-APP"),
        vec!["ab.exe".to_string()]
    );
}

/// The program is installed and was seen, but its only address belongs to a
/// main-link rule: the banner must say "found, not routed" with why, not list
/// it among programs not on this machine.
#[test]
fn compute_tells_a_found_but_unrouted_app_apart_from_a_missing_one() {
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    source.set("S-1-5-21-APP", snap_full("Wi-Fi", "TAP"));
    let named = Ipv4Addr::new(203, 0, 113, 10);
    let app = |id: &str, exe: &str| CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: None,
        app_match: Some(nrr_domain::canonical::CanonicalAppMatch {
            pattern: nrr_domain::canonical::CanonicalAppPattern::Exact(exe.into()),
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    };
    let rules = Arc::new(ScriptedRules::default());
    rules.set(ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![primary_ip_rule("r-main", named)]),
            secondary: CanonicalRuleSet::from_rules(vec![
                app("r-app", "helper.exe"),
                app("r-gone", "ghost.exe"),
            ]),
        },
    });
    let observations = crate::app_observation_lookup::MockAppObservationLookup::new();
    observations.set_ips("helper.exe", vec![named]);
    observations.set_ips("ghost.exe", vec![named]);
    let resolver = nrr_platform_api::MockAppPathResolver::new().with(
        "helper.exe",
        vec![std::path::PathBuf::from(r"C:\Apps\helper.exe")],
    );
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    let status = crate::app_enforcement_status::AppEnforcementStatus::new();
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&source) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        cache,
        Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
    )
    .with_app_resolver(Arc::new(resolver))
    .with_app_observations(Arc::new(observations))
    .with_app_enforcement_status(status.clone());

    orch.compute_filters_for_sid("S-1-5-21-APP", true, None, ComputeIntent::Apply)
        .unwrap();

    assert_eq!(status.unresolved("S-1-5-21-APP"), vec!["ghost.exe"]);
    assert_eq!(
        status.unrouted("S-1-5-21-APP"),
        [(
            "helper.exe".to_string(),
            "addresses-named-by-rules".to_string()
        )]
        .into()
    );
}

#[test]
fn doh_lockdown_emits_blocks_when_enabled_and_in_scope() {
    use nrr_storage::doh_lockdown::DohLockdownScope;
    let build = |scope: DohLockdownScope, kill_switch: bool| {
        let api = Arc::new(MockWindowsApi::new());
        let session =
            Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
        let source = Arc::new(ScriptedSource::default());
        let mut snap = snap_primary_only("Wi-Fi");
        snap.doh_lockdown_enabled = true;
        snap.doh_lockdown_scope = scope;
        snap.leak_protection = if kill_switch {
            nrr_domain::LeakProtection::Sites
        } else {
            nrr_domain::LeakProtection::Off
        };
        snap.doh_resolver_ips = vec![
            Ipv4Addr::new(198, 51, 100, 8).into(),
            Ipv4Addr::new(198, 51, 100, 1).into(),
            "2001:db8::53".parse().expect("v6"),
        ];
        source.set("S-1-5-21-DOH", snap);
        let rules = Arc::new(ScriptedRules::default());
        rules.set(rules_with_n_primary_ips(1));
        let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
        let audit = Arc::new(CollectAudit::default());
        let orch = PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            cache,
            Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
        );
        let set = orch
            .compute_filters_for_sid("S-1-5-21-DOH", false, None, ComputeIntent::Apply)
            .unwrap();
        let plan = match set {
            ComputedFilterSet::Install(plan) => plan,
            _ => panic!("expected Install filter set"),
        };
        plan.filters
            .iter()
            .filter(|f| f.remote_port == Some(443) || f.remote_port == Some(853))
            .count()
    };
    // Always scope → blocks regardless of the kill-switch. IPv4: two packed
    // chunks × (443 TCP+UDP) + DoT (853 TCP+UDP) = 6; IPv6: one chunk + DoT = 4.
    assert_eq!(build(DohLockdownScope::Always, false), 10);
    // Leak-protection-only + kill-switch ON → applies.
    assert_eq!(build(DohLockdownScope::LeakProtectionOnly, true), 10);
    // Leak-protection-only + kill-switch OFF → does NOT apply.
    assert_eq!(build(DohLockdownScope::LeakProtectionOnly, false), 0);
}

/// With the additional route as the default, the main-route rules are the
/// exceptions, and a DoH browser sends them down the tunnel: the automatic
/// lockdown counts them, as it counts additional-route rules otherwise.
#[test]
fn the_automatic_lockdown_counts_the_exceptions_to_a_tunnel_default() {
    let doh_ports = |mode: PerSidBehaviorMode| {
        let api = Arc::new(MockWindowsApi::new());
        let session =
            Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
        let source = Arc::new(ScriptedSource::default());
        let mut snap = snap_primary_only("Wi-Fi");
        snap.mode = mode;
        snap.doh_lockdown_auto = true;
        snap.leak_protection = nrr_domain::LeakProtection::Off;
        snap.doh_resolver_ips = vec![Ipv4Addr::new(198, 51, 100, 8).into()];
        source.set("S-1-5-21-DOH", snap);
        let rules = Arc::new(ScriptedRules::default());
        rules.set(ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                    id: RuleId("bank".into()),
                    enabled: true,
                    address_match: Some(CanonicalAddressMatch::ExactFqdn("bank.example".into())),
                    app_match: None,
                    comment: String::new(),
                    action: nrr_domain::RuleAction::Route,
                    origin: None,
                }]),
                secondary: CanonicalRuleSet::default(),
            },
        });
        let orch = PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            Arc::new(MockFqdnCacheLookup::new()) as Arc<dyn FqdnCacheLookup>,
            Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
        );
        match orch
            .compute_filters_for_sid("S-1-5-21-DOH", false, None, ComputeIntent::Apply)
            .unwrap()
        {
            ComputedFilterSet::Install(plan) => plan
                .filters
                .iter()
                .filter(|f| f.remote_port == Some(443) || f.remote_port == Some(853))
                .count(),
            _ => 0,
        }
    };
    assert_eq!(
        doh_ports(PerSidBehaviorMode::PreferPrimary),
        0,
        "nothing leaves the default"
    );
    assert!(doh_ports(PerSidBehaviorMode::PreferSecondaryWhenAvailable) > 0);
}

/// A resolver drop must be explainable as the lockdown that caused it. The
/// notice path can only tell it from a rule by id, so the band has to be
/// published — and published SEPARATELY: landing in `all` would role-verify
/// it and report a working tunnel as unavailable.
#[test]
fn doh_lockdown_blocks_are_published_in_their_own_band() {
    use nrr_storage::doh_lockdown::DohLockdownScope;
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    let mut snap = snap_full("Wi-Fi", "TAP");
    snap.doh_lockdown_enabled = true;
    snap.doh_lockdown_scope = DohLockdownScope::Always;
    snap.doh_resolver_ips = vec![
        Ipv4Addr::new(198, 51, 100, 4).into(),
        "2001:db8::53".parse().expect("v6"),
    ];
    source.set("S-1-5-21-DOHBAND", snap);
    let rules = Arc::new(ScriptedRules::default());
    rules.set(rules_with_n_primary_ips(1));
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    let registry = Arc::new(crate::killswitch_drop_registry::KillswitchBlockFilterRegistry::new());
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&source) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        cache,
        Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
    )
    .with_kill_switch_resolver(Arc::new(|_, _| Some(full_ks_resolution())))
    .with_killswitch_drop_registry(Arc::clone(&registry));

    let set = orch
        .compute_filters_for_sid("S-1-5-21-DOHBAND", false, None, ComputeIntent::Apply)
        .unwrap();
    let plan = match set {
        ComputedFilterSet::Install(plan) => plan,
        _ => panic!("expected Install filter set"),
    };
    let doh_blocks: Vec<u64> = plan
        .filters
        .iter()
        .filter(|f| {
            f.action == WfpAction::Block
                && (f.remote_port == Some(443) || f.remote_port == Some(853))
        })
        .map(|f| f.id.raw)
        .collect();
    assert!(
        !doh_blocks.is_empty(),
        "the lockdown must have emitted blocks"
    );
    for id in doh_blocks {
        assert!(registry.is_dns_lockdown(id), "id {id} is not in the band");
        assert!(
            !registry.contains(id),
            "a resolver drop must not role-verify the tunnel"
        );
    }
}

/// The pass installs the neutral plan's rule filters and still reads the
/// codegen's destination sets: the filters in force are the plan's, and the
/// codegen describes the same enforcement, measured through the
/// orchestrator's own compute rather than a hand-built plan.
// Windows-only: the neutral filters are lowered for WFP.
#[cfg(windows)]
#[test]
fn the_pass_installs_the_neutral_plan_and_the_codegen_agrees_with_it() {
    let (_api, orch, src, rules, _audit) = fixture();
    let sid = "S-1-5-21-NEUTRAL";
    src.set(sid, snap_full("Wi-Fi", "TAP"));
    let book = rules_with_n_primary_ips(3);
    rules.set(book.clone());
    let no_denylist = std::collections::HashSet::new();
    let ipv6 = crate::enforcement_planner::Ipv6Guard::Off;

    let installed = match orch
        .compute_filters_for_sid(sid, true, None, ComputeIntent::Preview)
        .expect("compute succeeds")
    {
        ComputedFilterSet::Install(plan) => plan.filters,
        _ => unreachable!("the fixture's rule book is installable"),
    };
    let neutral = orch
        .neutral_route_filters(
            sid,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            orch.app_observations.as_ref(),
            &no_denylist,
            false,
            false,
            ipv6,
        )
        .expect("a well-formed SID is planned")
        .filters;
    assert!(!neutral.is_empty(), "the book compiles to rule filters");
    let installed_ids: std::collections::HashSet<u64> =
        installed.iter().map(|f| f.id.raw).collect();
    assert!(
        neutral.iter().all(|f| installed_ids.contains(&f.id.raw)),
        "the pass did not install the neutral plan's rule filters"
    );

    let codegen = crate::wfp_codegen::generate_filters(crate::wfp_codegen::CodegenInput {
        sid,
        rule_book: &book.rule_book,
        fqdn_cache: orch.fqdn_cache.as_ref(),
        app_observations: orch.app_observations.as_ref(),
        app_resolver: orch.app_resolver.as_ref(),
        secondary_ip_denylist: &no_denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: ipv6.families(),
        packet_blocks: super::super::PACKET_BLOCKS,
    })
    .filters;
    let verdict = super::super::shadow_compare::verdict_of(&neutral, &codegen);
    assert!(
        verdict.same_set,
        "the codegen the pass still reads describes other filters: installed={} codegen={}",
        verdict.live, verdict.neutral
    );
    assert!(
        verdict.same_order,
        "same filters in another arbitration order: WFP resolves overlaps by weight"
    );
}

/// The comparison re-derives the whole plan and lowers it, on a path that
/// fires every 30 s and that DNS answers queue behind. On input it has already
/// evidenced it must not do that work again — and it must resume the moment the
/// input really changes, or the evidence stops arriving.
// Windows-only for the same reason the comparison is: off-Windows there is
// no WFP filter set to compare against.
#[cfg(windows)]
#[test]
fn the_shadow_compare_runs_once_per_distinct_input() {
    let (_api, orch, src, rules, _audit) = fixture();
    let book = rules_with_n_primary_ips(3);
    rules.set(book.clone());

    // A real filter set to compare against. Computing it also runs the compare
    // for THIS sid — the periodic path does exactly that — so the sid under
    // test below is a different, not-yet-evidenced one.
    let seed_sid = "S-1-5-21-NEUTRAL-SEED";
    src.set(seed_sid, snap_full("Wi-Fi", "TAP"));
    let live = match orch
        .compute_filters_for_sid(seed_sid, true, None, ComputeIntent::Preview)
        .expect("compute succeeds")
    {
        ComputedFilterSet::Install(plan) => plan.filters,
        _ => unreachable!("the fixture's rule book is installable"),
    };
    assert!(
        !orch.shadow_compare_neutral_plan(
            seed_sid,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            &std::collections::HashSet::new(),
            false,
            false,
            crate::enforcement_planner::Ipv6Guard::Off,
            &live,
        ),
        "computing the filters already compared this input — the periodic pass must not pay for it twice"
    );

    let sid = "S-1-5-21-NEUTRAL";
    assert!(
        orch.shadow_compare_neutral_plan(
            sid,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            &std::collections::HashSet::new(),
            false,
            false,
            crate::enforcement_planner::Ipv6Guard::Off,
            &live
        ),
        "the first sighting of an input has to be compared"
    );
    assert!(
        !orch.shadow_compare_neutral_plan(
            sid,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            &std::collections::HashSet::new(),
            false,
            false,
            crate::enforcement_planner::Ipv6Guard::Off,
            &live
        ),
        "the same input yields the same verdict — recomputing it buys nothing"
    );

    // A changed filter set inside the sampling window waits for the window.
    let narrower = &live[..live.len().saturating_sub(1)];
    assert!(
        !orch.shadow_compare_neutral_plan(
            sid,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            &std::collections::HashSet::new(),
            false,
            false,
            crate::enforcement_planner::Ipv6Guard::Off,
            narrower
        ),
        "a change inside the window is sampled later, not compared on the spot"
    );

    // Positive control: once the window has passed, changed input is compared
    // again. Without this the test would pass on a compare that never reruns.
    // A machine up for less than one window has no such moment to stand on.
    let Some(a_window_ago) =
        std::time::Instant::now().checked_sub(super::super::shadow_compare::SHADOW_COMPARE_EVERY)
    else {
        return;
    };
    {
        let mut seen = orch
            .shadow_compare_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let entry = seen.get_mut(sid).expect("the first compare was recorded");
        entry.1 = a_window_ago;
    }
    assert!(
        orch.shadow_compare_neutral_plan(
            sid,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            &std::collections::HashSet::new(),
            false,
            false,
            crate::enforcement_planner::Ipv6Guard::Off,
            narrower
        ),
        "a different filter set after the window must be compared again"
    );
}

/// A separate user is separate evidence: folding both into one fingerprint
/// would let the second SID inherit the first one's "already compared".
// Windows-only for the same reason the comparison is: off-Windows there is
// no WFP filter set to compare against.
#[cfg(windows)]
#[test]
fn the_shadow_compare_is_remembered_per_user() {
    let (_api, orch, src, rules, _audit) = fixture();
    let book = rules_with_n_primary_ips(3);
    rules.set(book.clone());

    let seed_sid = "S-1-5-21-PER-USER-SEED";
    src.set(seed_sid, snap_full("Wi-Fi", "TAP"));
    let live = match orch
        .compute_filters_for_sid(seed_sid, true, None, ComputeIntent::Preview)
        .expect("compute succeeds")
    {
        ComputedFilterSet::Install(plan) => plan.filters,
        _ => unreachable!("the fixture's rule book is installable"),
    };

    let first = "S-1-5-21-NEUTRAL-A";
    assert!(orch.shadow_compare_neutral_plan(
        first,
        &book.rule_book,
        orch.fqdn_cache.as_ref(),
        &std::collections::HashSet::new(),
        false,
        false,
        crate::enforcement_planner::Ipv6Guard::Off,
        &live
    ));
    assert!(!orch.shadow_compare_neutral_plan(
        first,
        &book.rule_book,
        orch.fqdn_cache.as_ref(),
        &std::collections::HashSet::new(),
        false,
        false,
        crate::enforcement_planner::Ipv6Guard::Off,
        &live
    ));

    let second = "S-1-5-21-NEUTRAL-B";
    assert!(
        orch.shadow_compare_neutral_plan(
            second,
            &book.rule_book,
            orch.fqdn_cache.as_ref(),
            &std::collections::HashSet::new(),
            false,
            false,
            crate::enforcement_planner::Ipv6Guard::Off,
            &live
        ),
        "another user has not been evidenced yet, whatever the first one's input was"
    );
}

#[test]
fn install_for_sid_with_no_policy_records_empty_state() {
    let (api, orch, _src, _rules, _audit) = fixture();
    let count = orch.install_for_sid("S-1-5-21-X").unwrap();
    assert_eq!(count, 0);
    assert_eq!(orch.installed_sids(), vec!["S-1-5-21-X".to_string()]);
    assert_eq!(api.wfp_filters.lock().unwrap().len(), 0);
}

#[test]
fn install_for_sid_refuses_the_baseline_principal() {
    // the baseline is a per-user default, never a
    // routable per-SID target of its own. Refused with no side effects.
    let (api, orch, src, _rules, _audit) = fixture();
    src.set(
        nrr_domain::user_principal::BASELINE_PRINCIPAL,
        snap_full("Wi-Fi", "TAP"),
    );
    let err = orch
        .install_for_sid(nrr_domain::user_principal::BASELINE_PRINCIPAL)
        .expect_err("baseline must not be routable");
    assert!(matches!(err, OrchestratorError::BaselineNotRoutable));
    assert!(orch.installed_sids().is_empty());
    assert!(api.wfp_filters.lock().unwrap().is_empty());
}

#[test]
fn m1_no_active_user_means_no_enforcement_and_no_baseline_floor() {
    // when nobody is logged in the active-SID set
    // is empty: nothing is installed (routing is passthrough), and the
    // baseline is NOT applied as a machine-wide floor.
    let (api, orch, src, _rules, _audit) = fixture();
    src.set("S-1-5-21-A", snap_full("Wi-Fi", "TAP"));

    // Empty active set on a fresh orchestrator → nothing installed.
    orch.reconcile(&[]).unwrap();
    assert!(orch.installed_sids().is_empty());
    assert!(api.wfp_filters.lock().unwrap().is_empty());

    // A user's tray connects → their filters appear.
    orch.reconcile(&["S-1-5-21-A".to_string()]).unwrap();
    assert_eq!(orch.installed_sids(), vec!["S-1-5-21-A".to_string()]);
    assert_eq!(api.wfp_filters.lock().unwrap().len(), 2 + EXEMPT);

    // Everyone logs off (empty set again) → filters torn down; no
    // baseline floor is left enforcing on the wire.
    orch.reconcile(&[]).unwrap();
    assert!(orch.installed_sids().is_empty());
    assert!(api.wfp_filters.lock().unwrap().is_empty());
}

/// The stop strips the filter set and then the process exits. Our WFP session
/// is not dynamic, so a filter added after the strip stays in the engine with
/// no service left to lift it — which is how a stopped service went on
/// blocking traffic. Deletes must keep working under the same latch.
#[test]
fn no_filter_is_installed_once_the_stop_teardown_has_begun() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (api, orch, src, _rules, _audit) = fixture();
    let stopping = Arc::new(AtomicBool::new(false));
    let orch = Arc::new(
        Arc::try_unwrap(orch)
            .unwrap_or_else(|_| panic!("sole owner"))
            .with_teardown_gate({
                let stopping = Arc::clone(&stopping);
                Arc::new(move || stopping.load(Ordering::SeqCst))
            }),
    );
    src.set("S-1-5-21-A", snap_full("Wi-Fi", "TAP"));
    orch.install_for_sid("S-1-5-21-A").unwrap();
    assert_eq!(api.wfp_filters.lock().unwrap().len(), 2 + EXEMPT);

    stopping.store(true, Ordering::SeqCst);
    orch.cleanup_wfp()
        .expect("the strip still runs while stopping");
    assert!(api.wfp_filters.lock().unwrap().is_empty());

    assert_eq!(orch.install_for_sid("S-1-5-21-A").unwrap(), 0);
    assert_eq!(orch.reconcile_secondary_coverage("S-1-5-21-A").unwrap(), 0);
    assert!(
        api.wfp_filters.lock().unwrap().is_empty(),
        "a pass landing after the strip must not put filters back",
    );
}

#[test]
fn install_for_sid_with_policy_pushes_filters_to_wfp() {
    let (api, orch, src, _rules, _audit) = fixture();
    src.set("S-1-5-21-A", snap_full("Wi-Fi", "TAP"));
    let count = orch.install_for_sid("S-1-5-21-A").unwrap();
    assert_eq!(count, 2 + EXEMPT);
    let filters = api.wfp_filters.lock().unwrap();
    assert_eq!(filters.len(), 2 + EXEMPT);
    // The v6 transport layer has no ALE_USER_ID, so those filters are
    // machine-wide by construction; everything else is this SID's.
    assert!(filters
        .iter()
        .filter(|f| f.layer != nrr_platform_api::types::WfpLayerKey::OutboundTransportV6)
        .all(|f| f.user_sid.as_deref() == Some("S-1-5-21-A")));
}

/// A socket opened before the rule keeps its interface for life, so an
/// activation has to break the connections to the destinations it just
/// started enforcing — otherwise the page the user added a rule for
/// finishes over the old link and only a manual reload fixes it.
#[test]
fn activation_tears_down_connections_to_the_destinations_it_starts_enforcing() {
    let (_api, orch, src, _rules, _audit) = fixture();
    let reset = Arc::new(nrr_platform_api::fake_ip::stale_flows::MockStaleFlowReset::new());
    let orch = Arc::new(
        Arc::try_unwrap(orch)
            .unwrap_or_else(|_| panic!("sole owner"))
            .with_stale_flow_reset(Arc::clone(&reset)
                as Arc<dyn nrr_platform_api::fake_ip::stale_flows::StaleFlowReset>),
    );
    src.set("S-1-5-21-A", snap_full("Wi-Fi", "TAP"));

    orch.install_for_sid("S-1-5-21-A").unwrap();
    assert!(
        !reset.queried().is_empty(),
        "the destinations of a first install are all newly enforced"
    );

    // Re-applying the same policy must NOT tear the same connections down
    // again — those are the ones the first teardown just re-established.
    let before = reset.queried().len();
    orch.install_for_sid("S-1-5-21-A").unwrap();
    assert_eq!(
        reset.queried().len(),
        before,
        "an unchanged destination set is not re-torn-down"
    );
}

/// A coverage reconcile maintains the SAME record an install does. It used
/// to leave the coverage fields alone, so the destinations it started
/// enforcing were never swept — the sockets already running to them
/// finished on the old link — and the next install then saw them as new and
/// swept connections that had already been re-established.
#[test]
fn a_coverage_reconcile_records_and_sweeps_what_it_starts_covering() {
    let first_ip = Ipv4Addr::new(203, 0, 113, 9);
    let second_ip = Ipv4Addr::new(203, 0, 113, 10);
    let (_api, orch, src, rules) = fixture_with_luid(Some(0x0001_0000_0000_0007));
    rules.set(rules_with_secondary_ip(first_ip));
    src.set("S-1-5-21-A", snap_block("Wi-Fi", "TAP"));
    let reset = Arc::new(nrr_platform_api::fake_ip::stale_flows::MockStaleFlowReset::new());
    let orch = Arc::new(
        Arc::try_unwrap(orch)
            .unwrap_or_else(|_| panic!("sole owner"))
            .with_stale_flow_reset(Arc::clone(&reset)
                as Arc<dyn nrr_platform_api::fake_ip::stale_flows::StaleFlowReset>),
    );

    orch.install_for_sid("S-1-5-21-A").unwrap();
    let after_install = reset.queried();
    assert!(after_install.contains(&IpAddr::V4(first_ip)));

    // A rule appears between passes; the coverage reconcile is what installs
    // its filters, so it is also what must break the flows already running
    // to that address.
    rules.set(rules_with_secondary_ips(&[first_ip, second_ip]));
    orch.reconcile_secondary_coverage("S-1-5-21-A").unwrap();
    let swept = reset.queried();
    assert!(
        swept.contains(&IpAddr::V4(second_ip)),
        "the address this pass started enforcing must be swept by it"
    );

    // And the install that follows must not re-sweep what the reconcile
    // already recorded as covered.
    let before = reset.queried().len();
    orch.install_for_sid("S-1-5-21-A").unwrap();
    assert_eq!(
        reset.queried().len(),
        before,
        "an unchanged coverage set is not re-torn-down"
    );
}

/// The tunnel coming up changes no address, so the "only new destinations"
/// rule would sweep nothing — and every socket the browser opened while the
/// link was down would finish on the main link. The edge itself has to
/// count as a reason to sweep, but only for what the link now carries: a
/// destination of the main link, or a connection on a tunnel the user runs
/// beside ours, has nowhere new to go.
#[test]
fn the_additional_link_coming_up_sweeps_what_is_steered_onto_it_and_nothing_else() {
    use nrr_platform_api::fake_ip::stale_flows::{EstablishedFlow, FlowLinks};
    use std::net::{SocketAddr, SocketAddrV4};
    let tunnel_ip = Ipv4Addr::new(203, 0, 113, 9);
    let direct_ip = Ipv4Addr::new(203, 0, 113, 20);
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let src = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    // The adapter appears between the two installs, exactly as a tunnel
    // that finishes connecting does.
    let live = Arc::new(Mutex::new(None::<KillSwitchResolution>));
    let resolver_state = Arc::clone(&live);
    let reset = Arc::new(nrr_platform_api::fake_ip::stale_flows::MockStaleFlowReset::new());
    let main_link = Ipv4Addr::new(192, 0, 2, 7);
    let corporate_link = Ipv4Addr::new(172, 16, 0, 150);
    let orch = Arc::new(
        PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&src) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            cache,
            Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
        )
        .with_kill_switch_resolver(Arc::new(move |_, _| {
            resolver_state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }))
        .with_flow_links_resolver(Arc::new(move |_, _| {
            FlowLinks::new(
                vec![
                    (IpAddr::V4(main_link), 23),
                    (IpAddr::V4(corporate_link), 20),
                ],
                Some(23),
                Some(28),
            )
        }))
        .with_stale_flow_reset(
            Arc::clone(&reset) as Arc<dyn nrr_platform_api::fake_ip::stale_flows::StaleFlowReset>
        ),
    );
    let mut book = rules_with_secondary_ip(tunnel_ip);
    book.rule_book.primary =
        CanonicalRuleSet::from_rules(vec![primary_ip_rule("r-pri", direct_ip)]);
    rules.set(book);
    src.set("S-1-5-21-A", snap_full("Wi-Fi", "TAP"));

    orch.install_for_sid("S-1-5-21-A").unwrap();
    let after_first = reset.queried().len();

    let flow = |local: Ipv4Addr, remote: Ipv4Addr, port: u16| EstablishedFlow {
        local: SocketAddr::V4(SocketAddrV4::new(local, port)),
        remote: SocketAddr::V4(SocketAddrV4::new(remote, 443)),
        owner: Some("S-1-5-21-A".to_owned()),
        pid: None,
        image: None,
    };
    let stranded = flow(main_link, tunnel_ip, 50_001);
    reset.set_flows(vec![
        stranded.clone(),
        flow(corporate_link, tunnel_ip, 50_002),
        flow(main_link, direct_ip, 50_003),
    ]);
    *live.lock().unwrap_or_else(|p| p.into_inner()) = Some(full_ks_resolution());
    orch.install_for_sid("S-1-5-21-A").unwrap();

    let swept: Vec<IpAddr> = reset.queried().into_iter().skip(after_first).collect();
    assert!(
        swept.contains(&IpAddr::V4(tunnel_ip)),
        "the destination was pinned before and after, so only the up-edge can explain sweeping it: {swept:?}"
    );
    assert!(
        !swept.contains(&IpAddr::V4(direct_ip)),
        "the main link's destination has nowhere new to go: {swept:?}"
    );
    assert_eq!(reset.reset_flows(), vec![stranded]);

    // Steady state afterwards: the same install must not keep tearing the
    // reconnected sockets down.
    let before_third = reset.queried().len();
    orch.install_for_sid("S-1-5-21-A").unwrap();
    assert_eq!(
        reset.queried().len(),
        before_third,
        "an unchanged, already-up link sweeps nothing"
    );
}

/// A host a rule just pinned to the main link, reached over a corporate
/// tunnel the user runs beside ours (an RD gateway, say), stays connected:
/// none of our routes moves it. One already on the main link stays too; one
/// on the additional link is off course and goes.
#[test]
fn a_new_destination_spares_connections_on_another_link_and_on_course() {
    use nrr_platform_api::fake_ip::stale_flows::{
        EstablishedFlow, FlowLinks, MockStaleFlowReset, StaleFlowReset,
    };
    use std::net::{SocketAddr, SocketAddrV4};
    const OWNER: &str = "S-1-5-21-A";
    let gateway = Ipv4Addr::new(203, 0, 113, 25);
    let main_link = Ipv4Addr::new(192, 0, 2, 7);
    let tunnel_link = Ipv4Addr::new(198, 51, 100, 41);
    let corporate_link = Ipv4Addr::new(172, 16, 0, 150);
    let flow = |local: Ipv4Addr, port: u16| EstablishedFlow {
        local: SocketAddr::V4(SocketAddrV4::new(local, port)),
        remote: SocketAddr::V4(SocketAddrV4::new(gateway, 443)),
        owner: Some(OWNER.to_owned()),
        pid: None,
        image: None,
    };
    let off_course = flow(tunnel_link, 50_003);
    let reset = Arc::new(MockStaleFlowReset::new());
    reset.set_flows(vec![
        flow(corporate_link, 50_001),
        flow(main_link, 50_002),
        off_course.clone(),
    ]);
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let rules = Arc::new(ScriptedRules::default());
    let src = Arc::new(ScriptedSource::default());
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&src) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        Arc::new(SharedCensus(Default::default())) as Arc<dyn FqdnCacheLookup>,
        Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
    )
    .with_flow_links_resolver(Arc::new(move |_, _| {
        FlowLinks::new(
            vec![
                (IpAddr::V4(main_link), 23),
                (IpAddr::V4(tunnel_link), 28),
                (IpAddr::V4(corporate_link), 20),
            ],
            Some(23),
            Some(28),
        )
    }))
    .with_stale_flow_reset(Arc::clone(&reset) as Arc<dyn StaleFlowReset>);
    rules.set(ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![primary_ip_rule("r-pri", gateway)]),
            secondary: CanonicalRuleSet::default(),
        },
    });
    src.set(OWNER, snap_full("Wi-Fi", "TAP"));

    orch.install_for_sid(OWNER).unwrap();

    assert!(
        reset.queried().contains(&IpAddr::V4(gateway)),
        "the address is newly enforced"
    );
    assert_eq!(reset.reset_flows(), vec![off_course]);
}

/// A cache whose only answer is the shared-address census.
struct SharedCensus(std::collections::HashSet<Ipv4Addr>);

impl FqdnCacheLookup for SharedCensus {
    fn ips_for_hostname(&self, _hostname: &str) -> Vec<IpAddr> {
        Vec::new()
    }

    fn hostnames_under_suffix(&self, _suffix: &str, _limit: usize) -> Vec<String> {
        Vec::new()
    }

    fn shared_direct_ips(&self) -> std::collections::HashSet<Ipv4Addr> {
        self.0.clone()
    }
}

/// These filters are one user's, so the activation edge tears down that
/// user's connections only: another user's, an unattributed one and one to an
/// address a direct host shares all stay up.
#[test]
fn activation_tears_down_only_the_owners_connections_off_shared_addresses() {
    use nrr_platform_api::fake_ip::stale_flows::{
        EstablishedFlow, MockStaleFlowReset, StaleFlowReset,
    };
    use std::net::{SocketAddr, SocketAddrV4};
    const OWNER: &str = "S-1-5-21-A";
    let routed = Ipv4Addr::new(203, 0, 113, 9);
    let shared = Ipv4Addr::new(203, 0, 113, 10);
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let src = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(SharedCensus([shared].into_iter().collect()));
    let reset = Arc::new(MockStaleFlowReset::new());
    let flow = |remote: Ipv4Addr, port: u16, owner: Option<&str>| EstablishedFlow {
        local: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), port)),
        remote: SocketAddr::V4(SocketAddrV4::new(remote, 443)),
        owner: owner.map(str::to_owned),
        pid: None,
        image: None,
    };
    let owners = flow(routed, 50_001, Some("s-1-5-21-a"));
    reset.set_flows(vec![
        owners.clone(),
        flow(routed, 50_002, Some("S-1-5-21-B")),
        flow(routed, 50_003, None),
        flow(shared, 50_004, Some(OWNER)),
    ]);
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&src) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        cache,
        Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
    )
    .with_stale_flow_reset(Arc::clone(&reset) as Arc<dyn StaleFlowReset>);
    rules.set(rules_with_secondary_ips(&[routed, shared]));
    src.set(OWNER, snap_full("Wi-Fi", "TAP"));

    orch.install_for_sid(OWNER).unwrap();

    let queried = reset.queried();
    assert!(
        queried.contains(&IpAddr::V4(routed)) && queried.contains(&IpAddr::V4(shared)),
        "both addresses are new destinations, so both are candidates: {queried:?}"
    );
    assert_eq!(reset.reset_flows(), vec![owners]);
}

/// Without the port wired, the activation edge is silent and the reactive
/// path in the connection observer stays the only repair — no panic, no
/// difference in what installs.
#[test]
fn an_unwired_flow_reset_changes_nothing_about_the_install() {
    let (api, orch, src, _rules, _audit) = fixture();
    src.set("S-1-5-21-A", snap_full("Wi-Fi", "TAP"));
    let count = orch.install_for_sid("S-1-5-21-A").unwrap();
    assert_eq!(count, 2 + EXEMPT);
    assert_eq!(api.wfp_filters.lock().unwrap().len(), 2 + EXEMPT);
}

/// A network a rule just started pinning is swept for its owner alone, and
/// only once: re-listing it would cut the connections the first sweep let
/// reconnect.
#[test]
fn a_new_rule_network_tears_down_only_the_owners_connections_inside_it() {
    use nrr_platform_api::fake_ip::stale_flows::{
        EstablishedFlow, MockStaleFlowReset, StaleFlowReset,
    };
    use nrr_shared::ip_block::IpBlock;
    use std::net::{SocketAddr, SocketAddrV4};
    const OWNER: &str = "S-1-5-21-A";
    let net = IpBlock::parse("198.51.100.0/24").unwrap();
    let flow = |remote: Ipv4Addr, port: u16, owner: &str| EstablishedFlow {
        local: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), port)),
        remote: SocketAddr::V4(SocketAddrV4::new(remote, 443)),
        owner: Some(owner.to_owned()),
        pid: None,
        image: None,
    };
    let inside = Ipv4Addr::new(198, 51, 100, 77);
    let owners = flow(inside, 50_001, OWNER);
    let reset = Arc::new(MockStaleFlowReset::new());
    reset.set_flows(vec![
        owners.clone(),
        flow(inside, 50_002, "S-1-5-21-B"),
        flow(Ipv4Addr::new(203, 0, 113, 5), 50_003, OWNER),
    ]);
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(SharedCensus(Default::default()));
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::new(ScriptedSource::default()) as Arc<dyn RoutePolicySource>,
        Arc::new(ScriptedRules::default()) as Arc<dyn RulesProvider>,
        cache,
        Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
    )
    .with_stale_flow_reset(Arc::clone(&reset) as Arc<dyn StaleFlowReset>);

    orch.tear_down_flows_to_new_destinations(OWNER, &[], &[], &[net], false);
    assert_eq!(reset.queried_networks(), vec![net]);
    assert_eq!(reset.reset_flows(), vec![owners]);

    orch.upsert_state_with_destinations(OWNER, Vec::new(), Vec::new(), vec![net], false);
    orch.tear_down_flows_to_new_destinations(OWNER, &[], &[], &[net], false);
    assert_eq!(
        reset.queried_networks(),
        vec![net],
        "a network already enforced is not swept again"
    );
}

/// The v6 hosts a filter set names are part of what it covers: the sweep
/// that follows an install lists them, and a stranded v6 connection of the
/// owner is torn down like a v4 one — another user's is not.
#[test]
fn coverage_names_v6_hosts_and_the_sweep_tears_down_the_owners_v6_connection() {
    use nrr_platform_api::fake_ip::stale_flows::{
        EstablishedFlow, MockStaleFlowReset, StaleFlowReset,
    };
    use nrr_platform_api::types::{WfpAction, WfpFilterSpec, WfpLayerKey};
    use std::net::{Ipv6Addr, SocketAddr};
    const OWNER: &str = "S-1-5-21-A";
    let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let v4 = Ipv4Addr::new(203, 0, 113, 9);
    let spec = |layer: WfpLayerKey, ip: Option<Ipv4Addr>, set_v6: Vec<Ipv6Addr>| WfpFilterSpec {
        layer,
        action: WfpAction::Permit,
        remote_ip: ip,
        remote_ip_set: Vec::new(),
        remote_ip_set_v6: set_v6,
        remote_port: None,
        weight: 0,
        id: WfpFilterId { raw: 1 },
        user_sid: None,
        app_pattern: None,
        local_interface_luid: None,
        remote_subnet: None,
        remote_subnet_v6: None,
        ip_protocol: None,
        remote_subnet_set: Vec::new(),
    };
    let spec6 = spec(WfpLayerKey::AleAuthConnectV6, None, vec![v6]);
    let spec4 = spec(WfpLayerKey::AleAuthConnectV4, Some(v4), Vec::new());
    let (destinations, _) = PerSidApplyOrchestrator::coverage_of(&[spec4, spec6.clone()]);
    assert_eq!(destinations, vec![IpAddr::V4(v4), IpAddr::V6(v6)]);

    let flow = |port: u16, owner: &str| EstablishedFlow {
        local: SocketAddr::new(IpAddr::V6("2001:db8::2".parse().unwrap()), port),
        remote: SocketAddr::new(IpAddr::V6(v6), 443),
        owner: Some(owner.to_owned()),
        pid: None,
        image: None,
    };
    let owners = flow(50_001, OWNER);
    let reset = Arc::new(MockStaleFlowReset::new());
    reset.set_flows(vec![owners.clone(), flow(50_002, "S-1-5-21-B")]);
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::new(ScriptedSource::default()) as Arc<dyn RoutePolicySource>,
        Arc::new(ScriptedRules::default()) as Arc<dyn RulesProvider>,
        Arc::new(SharedCensus(Default::default())) as Arc<dyn FqdnCacheLookup>,
        Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
    )
    .with_stale_flow_reset(Arc::clone(&reset) as Arc<dyn StaleFlowReset>);

    orch.tear_down_flows_to_new_destinations(OWNER, &[spec6], &[IpAddr::V6(v6)], &[], false);

    assert_eq!(reset.queried(), vec![IpAddr::V6(v6)]);
    assert_eq!(reset.reset_flows(), vec![owners]);
}

/// An apply that fails inside the engine still leaves its planned ids on disk:
/// whatever the engine took before the failure is reaped by id at the next start.
#[test]
fn a_failed_apply_still_journals_the_filters_it_planned() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("wfp-filters.ledger");
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    source.set("S-1-5-21-LEDGER", snap_primary_only("Wi-Fi"));
    let rules = Arc::new(ScriptedRules::default());
    rules.set(rules_with_n_primary_ips(2));
    let orch = PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&source) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        Arc::new(MockFqdnCacheLookup::new()) as Arc<dyn FqdnCacheLookup>,
        Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
    )
    .with_filter_ledger(Arc::new(crate::wfp_filter_ledger::WfpFilterLedger::new(
        path.clone(),
    )));

    api.set_force_error(Some(nrr_platform_api::error::PlatformError::Transient {
        operation: "wfp_add_filter",
        detail: "engine refused".to_string(),
    }));
    assert!(orch.install_for_sid("S-1-5-21-LEDGER").is_err());

    let journalled = crate::wfp_filter_ledger::WfpFilterLedger::new(path).read();
    assert!(
        !journalled.is_empty(),
        "the planned ids must be on disk before the engine is asked"
    );
    assert!(orch.installed_sids().is_empty(), "nothing is tracked");
}

/// The stored zone-versus-address order reaches the filters, as it reaches
/// the routes and the address arbiter: a zone on the main link and an exact
/// address on the additional one name the same host, and which link the
/// filters give it follows the user's setting.
#[test]
fn the_stored_zone_priority_reaches_the_filters() {
    let ip = Ipv4Addr::new(203, 0, 113, 7);
    let installed = |zone_first: bool| {
        let api = Arc::new(MockWindowsApi::new());
        let session =
            Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
        let src = Arc::new(ScriptedSource::default());
        let rules = Arc::new(ScriptedRules::default());
        let cache = Arc::new(MockFqdnCacheLookup::new());
        cache.set_ips("shop.example.com", vec![ip]);
        let orch = PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&src) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            cache,
            Arc::new(CollectAudit::default()) as Arc<dyn PerSidApplyAudit>,
        );
        let zone = CanonicalRule {
            id: RuleId("p-zone".into()),
            enabled: true,
            address_match: Some(CanonicalAddressMatch::Zone("com".into())),
            app_match: None,
            comment: String::new(),
            action: nrr_domain::RuleAction::Route,
            origin: None,
        };
        rules.set(ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(vec![zone]),
                secondary: CanonicalRuleSet::from_rules(vec![primary_ip_rule("s-ip", ip)]),
            },
        });
        src.set(
            "S-1-5-21-A",
            PerSidPolicySnapshot {
                zone_priority_over_ip: zone_first,
                ..snap_full("Wi-Fi", "TAP")
            },
        );
        orch.install_for_sid("S-1-5-21-A").unwrap();
        let mut shape: Vec<String> = api
            .wfp_filters
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.remote_ip == Some(ip) || f.remote_ip_set.contains(&ip))
            .map(|f| format!("{:?} {:?} {}", f.layer, f.action, f.weight))
            .collect();
        shape.sort();
        shape
    };
    assert_ne!(
        installed(false),
        installed(true),
        "the filters ignore the user's zone-versus-address order"
    );
}
