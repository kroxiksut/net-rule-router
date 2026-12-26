use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
};
use nrr_domain::decision_lookup::FreshnessThresholds;
use nrr_domain::user_principal::UserPrincipal;
use nrr_domain::{LeakProtection, RouteRole, RuleAction, RuleId};
use nrr_platform_api::enforcement::{ChannelAvailability, DstMatch, PrincipalScope};
use nrr_service_runtime::app_observation_lookup::MockAppObservationLookup;
use nrr_service_runtime::fqdn_cache_lookup::SqliteFqdnCacheLookup;
use nrr_service_runtime::per_sid_orchestrator::RoutePolicySource;
use nrr_service_runtime::per_sid_orchestrator::{
    ActiveRulesSnapshot, BookSource, PerSidBehaviorMode, PerSidPolicySnapshot, RulesProvider,
    RulesRead, SourcedRulesSnapshot,
};
use nrr_service_runtime::principal_enforcement::{PlanRead, PrincipalPlanSource};
use nrr_service_runtime::production_principal_plan::ProductionPrincipalPlanSource;
use nrr_storage::dto::ResolutionEntry;
use nrr_storage::migration::SqliteMigrationRunner;
use nrr_storage::repository::{CacheRepository, MigrationRunner};
use nrr_storage::resolution_source::StorageResolutionSource;
use nrr_storage::store::SqliteCacheStore;

struct OwnerBook;

impl OwnerBook {
    fn snapshot() -> ActiveRulesSnapshot {
        ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(Vec::new()),
                secondary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                    id: RuleId("owner-host".into()),
                    enabled: true,
                    address_match: Some(CanonicalAddressMatch::ExactFqdn("same.example".into())),
                    app_match: None,
                    comment: String::new(),
                    action: RuleAction::Route,
                    origin: None,
                }]),
            },
        }
    }
}

impl RulesProvider for OwnerBook {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        Some(Self::snapshot())
    }

    fn rules_read_with_source_for(&self, _principal: &str) -> RulesRead<SourcedRulesSnapshot> {
        RulesRead::Rules(SourcedRulesSnapshot {
            snapshot: Self::snapshot(),
            source: BookSource::Stored {
                owner: "S-1-5-21-1".into(),
                revision_id: "owner-revision".into(),
                content_hash: "owner-hash".into(),
                include_subdomains: false,
                verify_generation: 0,
                any_zone_generation: 0,
                override_generation: 0,
            },
            decode_generation: 1,
        })
    }
}

struct Policy;

impl RoutePolicySource for Policy {
    fn load_for_sid(&self, _sid: &str) -> Option<PerSidPolicySnapshot> {
        Some(PerSidPolicySnapshot {
            primary: None,
            secondary: None,
            mode: PerSidBehaviorMode::PreferPrimary,
            leak_protection: LeakProtection::Sites,
            kill_switch_protocols: 127,
            allow_dns_over_primary: false,
            shared_ip_policy: Default::default(),
            kill_switch_strict_shared_ips: false,
            link_provider_exe_paths: Vec::new(),
            doh_lockdown_enabled: false,
            doh_lockdown_scope: Default::default(),
            doh_lockdown_auto: false,
            doh_resolver_ips: Vec::new(),
            auto_rules_mode: Default::default(),
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            guard_forwarded_traffic: true,
        })
    }
}

#[test]
fn shared_book_plans_each_consumers_own_dns_answers() {
    let runner = SqliteMigrationRunner::for_cache_db(
        rusqlite::Connection::open_in_memory().expect("open cache"),
    );
    runner.run_pending_migrations().expect("migrate cache");
    let thresholds = FreshnessThresholds::default_production();
    let store = SqliteCacheStore::new(runner.into_connection(), thresholds.clone());
    for (sid, last) in [("S-1-5-21-2", 2), ("S-1-5-21-3", 3)] {
        store
            .upsert_resolution_for(
                sid,
                ResolutionEntry {
                    canonical_hostname: "same.example".into(),
                    raw_hostname_sample: None,
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 1, 1, last))],
                    ttl_seconds: Some(300),
                    source: StorageResolutionSource::Dns,
                    resolved_at: SystemTime::now(),
                    active_revision_id: None,
                },
            )
            .expect("store scoped answer");
    }
    let cache: Arc<Mutex<dyn CacheRepository + Send>> = Arc::new(Mutex::new(store));
    let lookup = SqliteFqdnCacheLookup::new(cache, thresholds).with_principal_cache();
    let planner = ProductionPrincipalPlanSource::new(
        Arc::new(OwnerBook),
        Arc::new(Policy),
        Arc::new(lookup),
        Arc::new(nrr_platform_api::app_path_resolver::NoopAppPathResolver),
        Arc::new(MockAppObservationLookup::default()),
    );
    for (sid, last) in [("S-1-5-21-2", 2), ("S-1-5-21-3", 3)] {
        let principal = UserPrincipal::from_windows_sid(sid).expect("user");
        let PlanRead::Planned(planned) = planner.plan_read_for(
            &principal,
            ChannelAvailability {
                primary: true,
                secondary: true,
            },
        ) else {
            panic!("expected a plan for {sid}");
        };
        let input = planned.book_input.expect("book input");
        assert_eq!(input.consumer, sid);
        assert!(
            matches!(input.source, BookSource::Stored { ref owner, .. } if owner == "S-1-5-21-1")
        );
        assert_eq!(planned.plan.principal, principal);
        let expected = DstMatch::HostV4(Ipv4Addr::new(10, 1, 1, last));
        let other = DstMatch::HostV4(Ipv4Addr::new(10, 1, 1, if last == 2 { 3 } else { 2 }));
        assert!(planned.plan.flows.iter().any(|flow| flow.precedence.class
            == nrr_platform_api::enforcement::PrecedenceClass::RouteRule(RouteRole::Secondary)
            && flow.principal == PrincipalScope::User(principal.clone())
            && flow.flow.dst == expected));
        assert!(!planned.plan.flows.iter().any(|flow| flow.flow.dst == other));
    }
}
