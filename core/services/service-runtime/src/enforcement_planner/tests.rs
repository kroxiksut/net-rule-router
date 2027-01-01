use super::*;

/// Fixture helper: a v4 address as the cache now stores it.
fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}
use nrr_domain::canonical::{CanonicalRule, CanonicalRuleSet};
use nrr_domain::RuleId;
use std::collections::HashMap;

fn rule(id: &str, m: CanonicalAddressMatch, action: RuleAction) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(m),
        app_match: None,
        comment: String::new(),
        action,
        origin: None,
    }
}

fn exact_ip_rule(id: &str, addr: Ipv4Addr) -> CanonicalRule {
    rule(
        id,
        CanonicalAddressMatch::ExactIp(IpAddr::V4(addr)),
        RuleAction::Route,
    )
}

fn book(primary: Vec<CanonicalRule>, secondary: Vec<CanonicalRule>) -> CanonicalRuleBook {
    CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(primary),
        secondary: CanonicalRuleSet::from_rules(secondary),
    }
}

/// In-memory cache mock (host→IPs, suffix→subdomains) for the fan-out tests.
#[derive(Default)]
struct MapCache {
    hosts: HashMap<String, Vec<IpAddr>>,
    suffixes: HashMap<String, Vec<String>>,
}
impl FqdnCacheLookup for MapCache {
    fn ips_for_hostname(&self, h: &str) -> Vec<IpAddr> {
        self.hosts.get(h).cloned().unwrap_or_default()
    }
    fn hostnames_under_suffix(&self, s: &str, _limit: usize) -> Vec<String> {
        self.suffixes.get(s).cloned().unwrap_or_default()
    }
}

#[derive(Default)]
struct MapResolver(HashMap<String, Vec<std::path::PathBuf>>);
impl AppPathResolver for MapResolver {
    fn resolve(&self, pat: &str) -> Vec<std::path::PathBuf> {
        self.0.get(pat).cloned().unwrap_or_default()
    }
}

#[derive(Default)]
struct MapObs(HashMap<String, Vec<Ipv4Addr>>);
impl AppObservationLookup for MapObs {
    fn ips_for_app(&self, app: &str) -> Vec<Ipv4Addr> {
        self.0.get(app).cloned().unwrap_or_default()
    }
}

/// A `PlannerInput` from a cache, resolver, and observations.
fn planner_input<'a>(
    cache: &'a MapCache,
    resolver: &'a MapResolver,
    obs: &'a MapObs,
) -> PlannerInput<'a> {
    PlannerInput {
        ipv6: Ipv6Guard::Off,
        secondary_ip_denylist: NO_DENYLIST.get_or_init(HashSet::new),
        fqdn_cache: cache,
        app_resolver: resolver,
        app_observations: obs,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        packet_blocks: true,
    }
}

/// The shared-IP policy decides what the tunnel may claim, and the plan has
/// to be built behind that decision — the Windows codegen reads a
/// denylist-filtered cache for secondary rules and the raw one for primary.
/// Planning without it put declined addresses back on the tunnel, and
/// shifted every ordinal after them, which is what made the live and
/// neutral pipelines disagree on real data.
#[test]
fn a_declined_shared_address_is_kept_off_the_tunnel() {
    let shared = Ipv4Addr::new(203, 0, 113, 7);
    let own = Ipv4Addr::new(203, 0, 113, 8);
    let cache = MapCache {
        hosts: HashMap::from([(
            "site.test".to_string(),
            vec![IpAddr::V4(shared), IpAddr::V4(own)],
        )]),
        suffixes: HashMap::new(),
    };
    let resolver = MapResolver::default();
    let obs = MapObs::default();
    let declined: HashSet<Ipv4Addr> = HashSet::from([shared]);
    // One rule, on the additional route: the policy is about what the
    // TUNNEL may claim. (A main-link rule naming the same host would settle
    // the address by ownership instead, which is a different mechanism.)
    let rule_book = book(
        Vec::new(),
        vec![rule(
            "r-2",
            CanonicalAddressMatch::ExactFqdn("site.test".into()),
            RuleAction::Route,
        )],
    );

    let planned = |denylist: &HashSet<Ipv4Addr>| -> Vec<(RouteRole, Ipv4Addr)> {
        let input = PlannerInput {
            ipv6: Ipv6Guard::Off,
            fqdn_cache: &cache,
            app_resolver: &resolver,
            app_observations: &obs,
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            secondary_ip_denylist: denylist,
            packet_blocks: true,
        };
        plan_route_rules(&rule_book, "S-1-5-21-DENY", &input)
            .0
            .into_iter()
            .filter_map(|f| match (f.precedence.class, f.flow.dst) {
                (PrecedenceClass::RouteRule(role), DstMatch::HostV4(ip)) => Some((role, ip)),
                _ => None,
            })
            .collect()
    };

    let with_policy = planned(&declined);
    assert!(
        !with_policy.contains(&(RouteRole::Secondary, shared)),
        "the tunnel must not claim an address the policy declined: {with_policy:?}",
    );
    assert!(with_policy.contains(&(RouteRole::Secondary, own)));

    // Positive control: without the denylist the tunnel claims it, which is
    // exactly the plan the live pipeline does NOT produce.
    let without_policy = planned(&HashSet::new());
    assert!(without_policy.contains(&(RouteRole::Secondary, shared)));
}

fn app_rule(id: &str, pattern: &str, action: RuleAction) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: None,
        app_match: Some(nrr_domain::canonical::CanonicalAppMatch {
            pattern: CanonicalAppPattern::Exact(pattern.into()),
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action,
        origin: None,
    }
}

/// A Linux principal must survive planning. Parsing the partition key as a
/// Windows SID silently produced an UNSCOPED rule, and unscoped means "every
/// user on this machine" — one user's routing policy would have governed
/// everyone else's traffic.
#[test]
fn a_unix_principal_scopes_the_flows_it_plans() {
    let rb = book(
        vec![exact_ip_rule("p-0", Ipv4Addr::new(203, 0, 113, 1))],
        vec![],
    );
    let (cache, resolver, obs) = (
        MapCache::default(),
        MapResolver::default(),
        MapObs::default(),
    );
    let flows = plan_route_rules(
        &rb,
        "unix:uid:1000",
        &planner_input(&cache, &resolver, &obs),
    )
    .0;

    assert!(!flows.is_empty(), "the rule must plan at least one flow");
    for flow in &flows {
        let scoped = flow
            .principal
            .user()
            .and_then(|p| p.as_unix_uid())
            .expect("every flow must carry the uid it was planned for");
        assert_eq!(scoped, 1000);
    }
}

/// The baseline belongs to no user, so it plans unscoped on purpose — the
/// one case where a missing principal is the answer rather than a bug.
#[test]
fn the_baseline_plans_without_a_principal() {
    let rb = book(
        vec![exact_ip_rule("p-0", Ipv4Addr::new(203, 0, 113, 1))],
        vec![],
    );
    let (cache, resolver, obs) = (
        MapCache::default(),
        MapResolver::default(),
        MapObs::default(),
    );
    let flows = plan_route_rules(
        &rb,
        nrr_domain::user_principal::BASELINE_PRINCIPAL,
        &planner_input(&cache, &resolver, &obs),
    )
    .0;

    assert!(!flows.is_empty());
    assert!(flows.iter().all(|f| f.principal.user().is_none()));
}

#[test]
fn plans_exact_ip_permits_primary_then_secondary_with_slot_ordinals() {
    let rb = book(
        vec![
            exact_ip_rule("p-0", Ipv4Addr::new(203, 0, 113, 1)),
            exact_ip_rule("p-1", Ipv4Addr::new(203, 0, 113, 2)),
        ],
        vec![exact_ip_rule("s-0", Ipv4Addr::new(198, 51, 100, 9))],
    );
    let flows = plan_route_rules(
        &rb,
        "S-1-5-21-A",
        &planner_input(
            &MapCache::default(),
            &MapResolver::default(),
            &MapObs::default(),
        ),
    )
    .0;
    assert_eq!(flows.len(), 3);
    assert_eq!(
        flows[0].precedence.class,
        PrecedenceClass::RouteRule(RouteRole::Primary)
    );
    assert_eq!(flows[0].precedence.ordinal, 0);
    assert_eq!(flows[1].precedence.ordinal, SLOTS_PER_RULE);
    assert_eq!(
        flows[2].precedence.class,
        PrecedenceClass::RouteRule(RouteRole::Secondary)
    );
    assert_eq!(flows[2].precedence.ordinal, 0);
    assert_eq!(
        flows[0].principal.user().map(|p| p.as_stored()),
        Some("S-1-5-21-A")
    );
    assert!(flows.iter().all(|f| f.verdict == Verdict::Permit));
}

#[test]
fn plans_fqdn_fanout_and_block() {
    let mut cache = MapCache::default();
    cache.hosts.insert(
        "api.example.com".into(),
        vec![v4(203, 0, 113, 1), v4(203, 0, 113, 2)],
    );
    let rb = book(
        vec![rule(
            "p-fqdn",
            CanonicalAddressMatch::ExactFqdn("api.example.com".into()),
            RuleAction::Route,
        )],
        vec![rule(
            "s-block",
            CanonicalAddressMatch::ExactIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
            RuleAction::Block,
        )],
    );
    let flows = plan_route_rules(
        &rb,
        "S-1-5-21-A",
        &planner_input(&cache, &MapResolver::default(), &MapObs::default()),
    )
    .0;
    // Two fan-out permits (ordinals 0,1) + one block flow.
    assert_eq!(flows.len(), 3);
    assert_eq!(flows[0].precedence.ordinal, 0);
    assert_eq!(flows[1].precedence.ordinal, 1);
    assert!(flows[..2].iter().all(|f| f.verdict == Verdict::Permit));
    let blk = &flows[2];
    assert_eq!(blk.verdict, Verdict::Block);
    assert_eq!(blk.precedence.class, PrecedenceClass::HardBlock);
    assert_eq!(blk.coverage, Coverage::AllPackets);
}

/// The cache answers most-recent first, and every refresh reorders it. A plan
/// built in that order renumbered the same addresses on every pass, so the
/// platform saw a changed policy where nothing had changed.
#[test]
fn the_same_addresses_in_another_recency_order_plan_the_same() {
    let plan_with = |ips: Vec<IpAddr>| {
        let mut cache = MapCache::default();
        cache.hosts.insert("cdn.example.com".into(), ips);
        let rb = book(
            vec![],
            vec![rule(
                "s-fqdn",
                CanonicalAddressMatch::ExactFqdn("cdn.example.com".into()),
                RuleAction::Route,
            )],
        );
        plan_route_rules(
            &rb,
            "S-1-5-21-A",
            &planner_input(&cache, &MapResolver::default(), &MapObs::default()),
        )
        .0
    };
    let a = v4(198, 51, 100, 7);
    let b = v4(198, 51, 100, 3);
    let c = v4(203, 0, 113, 9);
    let first = plan_with(vec![a, b, c]);
    assert_eq!(first.len(), 3);
    assert_eq!(first, plan_with(vec![c, a, b]));
    assert_eq!(first, plan_with(vec![b, c, a]));
}

/// An IPv6 exact-address rule is named only when a link carries the family;
/// under `Off` the plan is exactly what it was before the rule existed.
#[test]
fn an_ipv6_exact_address_rule_is_planned_only_when_a_link_carries_ipv6() {
    let v6: std::net::Ipv6Addr = "2001:db8::7".parse().expect("v6");
    let rb = book(
        vec![],
        vec![rule(
            "s-v6",
            CanonicalAddressMatch::ExactIp(IpAddr::V6(v6)),
            RuleAction::Route,
        )],
    );
    let cache = MapCache::default();
    let resolver = MapResolver::default();
    let obs = MapObs::default();

    let off = planner_input(&cache, &resolver, &obs);
    let (flows, _) = plan_route_rules(&rb, "S-1-5-21-A", &off);
    assert!(flows.is_empty(), "{flows:?}");

    let carried = PlannerInput {
        ipv6: Ipv6Guard::FiltersAndRoutes,
        ..planner_input(&cache, &resolver, &obs)
    };
    let (flows, _) = plan_route_rules(&rb, "S-1-5-21-A", &carried);
    assert!(
        flows.iter().any(|f| f.flow.dst == DstMatch::HostV6(v6)),
        "{flows:?}"
    );
}

#[test]
fn skips_disabled_and_unresolved_rules() {
    let mut disabled = exact_ip_rule("d", Ipv4Addr::new(10, 0, 0, 1));
    disabled.enabled = false;
    // An app rule with no resolved exe/observed IP → no flow (like the
    // current codegen's diagnostic-only path).
    let app = app_rule("a", "notinstalled.exe", RuleAction::Route);
    // A cold-cache ExactFqdn resolves to nothing → no flow.
    let cold = rule(
        "f",
        CanonicalAddressMatch::ExactFqdn("uncached.example".into()),
        RuleAction::Route,
    );
    let rb = book(vec![disabled, app, cold], vec![]);
    assert!(plan_route_rules(
        &rb,
        "S-1-5-21-A",
        &planner_input(
            &MapCache::default(),
            &MapResolver::default(),
            &MapObs::default()
        )
    )
    .0
    .is_empty());
}

// ── EQUIVALENCE — route rules (Windows only) ─────────────────────────────────
// The neutral pipeline `plan_route_rules` → `lower_windows::lower_route_rules`
// must produce the SAME enforcement as today's `wfp_codegen::generate_filters`
// for the full rule-driven surface (ExactIp + ExactFqdn/Suffix fan-out + Block
// + Application: per-exe ALE_APP_ID filters and observed destinations), checked
// by the behavioral oracle (weights/ids ignored, arbitration order preserved).
// `lower_windows` lives in the Windows backend → this proof is `#[cfg(windows)]`.
#[cfg(windows)]
#[test]
fn slices123_neutral_pipeline_matches_current_codegen() {
    use crate::wfp_codegen::{generate_filters, CodegenInput};
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::types::WfpAction;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let mut cache = MapCache::default();
    cache.hosts.insert(
        "api.example.com".into(),
        vec![v4(203, 0, 113, 1), v4(203, 0, 113, 2)],
    );
    cache.suffixes.insert(
        "corp.example".into(),
        vec!["a.corp.example".into(), "b.corp.example".into()],
    );
    cache
        .hosts
        .insert("a.corp.example".into(), vec![v4(198, 51, 100, 1)]);
    cache
        .hosts
        .insert("b.corp.example".into(), vec![v4(198, 51, 100, 2)]);

    // App rule: resolves to two exe paths + one observed destination IP.
    let mut resolver = MapResolver::default();
    resolver.0.insert(
        "aiclient.exe".into(),
        vec![
            std::path::PathBuf::from(r"C:\Apps\aiclient.exe"),
            std::path::PathBuf::from(r"C:\Apps2\aiclient.exe"),
        ],
    );
    let mut obs = MapObs::default();
    obs.0
        .insert("aiclient.exe".into(), vec![Ipv4Addr::new(203, 0, 113, 159)]);

    let sid = "S-1-5-21-1-2-3-1001";
    let rb = book(
        vec![
            exact_ip_rule("p-ip", Ipv4Addr::new(192, 0, 2, 5)),
            rule(
                "p-fqdn",
                CanonicalAddressMatch::ExactFqdn("api.example.com".into()),
                RuleAction::Route,
            ),
        ],
        vec![
            rule(
                "s-suffix",
                CanonicalAddressMatch::SuffixDomain("corp.example".into()),
                RuleAction::Route,
            ),
            rule(
                "s-block",
                CanonicalAddressMatch::ExactIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
                RuleAction::Block,
            ),
            app_rule("s-app", "aiclient.exe", RuleAction::Route),
        ],
    );

    let denylist = std::collections::HashSet::new();
    let current = generate_filters(CodegenInput {
        sid,
        rule_book: &rb,
        fqdn_cache: &cache,
        app_observations: &obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });

    let plan = EnforcementPlan {
        principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
            .expect("valid sid"),
        flows: plan_route_rules(&rb, sid, &planner_input(&cache, &resolver, &obs)).0,
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    let lowered = nrr_platform_windows::lower_windows::lower_route_rules(&plan);

    let observed = Ipv4Addr::new(203, 0, 113, 159);
    assert!(route_destinations(&plan.flows, RouteRole::Secondary).contains(&IpAddr::V4(observed)));
    let user_permit_for = |ip| {
        lowered
            .iter()
            .any(|f| f.action == WfpAction::Permit && f.app_pattern.is_none() && f.covers_v4(ip))
    };
    assert!(user_permit_for(Ipv4Addr::new(192, 0, 2, 5)));
    assert!(user_permit_for(Ipv4Addr::new(203, 0, 113, 1)));
    assert!(
        !user_permit_for(observed),
        "observation widened the app permit"
    );
    assert!(lowered.iter().any(|f| {
        f.action == WfpAction::Permit && f.app_pattern.as_deref() == Some(r"C:\Apps\aiclient.exe")
    }));
    // Five explicit address permits, two block filters, and two app-id permits.
    assert_eq!(current.filters.len(), 9);
    assert!(
        behaviorally_equivalent(&current.filters, &lowered),
        "neutral pipeline must install the SAME filters as the current codegen"
    );
    assert!(
        arbitration_order_preserved(&current.filters, &lowered),
        "neutral pipeline must preserve the arbitration order"
    );
}

// A rule that names no program can still carry more than sixteen addresses; they
// are the rule's own, and pack exactly as the codegen packs them.
#[cfg(windows)]
#[test]
fn a_suffix_rule_with_many_addresses_packs_like_the_codegen() {
    use crate::wfp_codegen::{generate_filters, CodegenInput};
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let mut cache = MapCache::default();
    let names: Vec<String> = (0..20).map(|i| format!("h{i}.big.example")).collect();
    for (i, name) in names.iter().enumerate() {
        cache
            .hosts
            .insert(name.clone(), vec![v4(198, 51, 100, i as u8 + 1)]);
    }
    cache.suffixes.insert("big.example".into(), names);
    let resolver = MapResolver::default();
    let obs = MapObs::default();

    let sid = "S-1-5-21-1-2-3-1001";
    let rb = book(
        Vec::new(),
        vec![rule(
            "s-suffix",
            CanonicalAddressMatch::SuffixDomain("big.example".into()),
            RuleAction::Route,
        )],
    );
    let denylist = std::collections::HashSet::new();
    let current = generate_filters(CodegenInput {
        sid,
        rule_book: &rb,
        fqdn_cache: &cache,
        app_observations: &obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let flows = plan_route_rules(&rb, sid, &planner_input(&cache, &resolver, &obs)).0;
    assert!(
        flows.len() > APP_PATH_FANOUT_CAP as usize + 1,
        "sanity: the rule runs past the program slots"
    );
    assert!(
        flows.iter().all(|f| !f.observed_by_program),
        "no program observed any of them"
    );
    let plan = EnforcementPlan {
        principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
            .expect("valid sid"),
        flows,
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    let lowered = nrr_platform_windows::lower_windows::lower_route_rules(&plan);
    assert!(
        behaviorally_equivalent(&current.filters, &lowered),
        "the neutral lowering packs the same addresses into the same filters"
    );
    assert!(arbitration_order_preserved(&current.filters, &lowered));
}

// ── EQUIVALENCE — per-destination kill-switch (Windows only) ────────────────
// `plan_kill_switch_destinations` → `lower_windows::lower_kill_switch` must
// produce the SAME leak-proof pins as `killswitch_codegen::kill_switch_filters`
// for the ALE (TCP/UDP) case: each protected IP → a permit(luid) + block pair.
#[cfg(windows)]
#[test]
fn slice4a_kill_switch_matches_current_codegen() {
    use crate::killswitch_codegen::{kill_switch_filters, KillSwitchProtocols};
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let sid = "S-1-5-21-1-2-3-1001";
    let luid = 0x1234_5678_u64;
    let ips = [
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
    ];
    // TCP/UDP only → ALE pairs, no packet-layer (multi-protocol) pairs.
    let protos = KillSwitchProtocols {
        tcp: true,
        udp: true,
        icmp: false,
        igmp: false,
        gre: false,
        esp: false,
        other: false,
    };
    let current = kill_switch_filters(sid, &ips, luid, protos);

    let plan = EnforcementPlan {
        principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
            .expect("valid sid"),
        flows: plan_kill_switch_destinations(sid, &ips, protos),
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    let lowered = nrr_platform_windows::lower_windows::lower_kill_switch(&plan, luid);

    assert_eq!(current.len(), 4, "2 destinations × (permit + block)");
    assert!(
        behaviorally_equivalent(&current, &lowered),
        "kill-switch pins must be behaviourally equivalent"
    );
    assert!(
        arbitration_order_preserved(&current, &lowered),
        "kill-switch permit must still outrank its block"
    );
}

/// The pool is the machinery every fake-routed host is served through, so
/// the neutral pipeline has to reproduce it exactly — including the UDP
/// veto that must sit ABOVE the permit it qualifies. Both switch positions
/// are exercised: with the relay on, the vetoes are absent, and a pipeline
/// that emitted them unconditionally would still pass the off-case alone.
#[cfg(windows)]
#[test]
fn slice6_fake_ip_pool_matches_current_codegen() {
    use crate::killswitch_codegen::fake_ip_pool_permit_filters;
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::fake_ip::FakeIpPoolConfig;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let sid = "S-1-5-21-1-2-3-1001";
    let pool = FakeIpPoolConfig::default();

    for udp_relay_enabled in [false, true] {
        let current = fake_ip_pool_permit_filters(sid, &pool, udp_relay_enabled);
        let plan = EnforcementPlan {
            principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
                .expect("valid sid"),
            flows: plan_fake_ip_pool(sid, &pool, udp_relay_enabled),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let lowered = nrr_platform_windows::lower_windows::lower_fake_ip_pool(&plan);

        assert!(
            !current.is_empty(),
            "the pool always permits itself — otherwise this proves nothing"
        );
        assert!(
            behaviorally_equivalent(&current, &lowered),
            "pool filters must match (udp_relay_enabled={udp_relay_enabled}):
current={current:#?}
lowered={lowered:#?}"
        );
        assert!(
            arbitration_order_preserved(&current, &lowered),
            "the UDP veto must keep outranking the pool permit"
        );
    }
}

/// The kill switch and the GUI do not consume the plan — they consume sets
/// READ BACK off it. Until those sets come from the plan, the live codegen
/// cannot be switched off no matter how equal the filters are.
#[test]
fn slice8_derived_sets_match_current_codegen() {
    use crate::wfp_codegen::{generate_filters, CodegenInput};

    let mut cache = MapCache::default();
    cache.hosts.insert(
        "api.example.com".into(),
        vec![v4(203, 0, 113, 1), v4(203, 0, 113, 2)],
    );
    cache.suffixes.insert(
        "corp.example".into(),
        vec!["a.corp.example".into(), "b.corp.example".into()],
    );
    cache
        .hosts
        .insert("a.corp.example".into(), vec![v4(198, 51, 100, 1)]);
    cache
        .hosts
        .insert("b.corp.example".into(), vec![v4(198, 51, 100, 2)]);
    let mut resolver = MapResolver::default();
    resolver.0.insert(
        "aiclient.exe".into(),
        vec![
            std::path::PathBuf::from(r"C:\Apps\aiclient.exe"),
            std::path::PathBuf::from(r"C:\Apps2\aiclient.exe"),
        ],
    );
    // One of the built-in VPN globs resolves here, so the exemption set is
    // NOT empty — two empty lists would agree about nothing.
    resolver.0.insert(
        "*vpn*".into(),
        vec![std::path::PathBuf::from(
            r"C:\Program Files\Acme VPN\acmevpn.exe",
        )],
    );
    let mut obs = MapObs::default();
    obs.0
        .insert("aiclient.exe".into(), vec![Ipv4Addr::new(203, 0, 113, 159)]);

    let sid = "S-1-5-21-1-2-3-1001";
    let rb = book(
        vec![
            exact_ip_rule("p-ip", Ipv4Addr::new(192, 0, 2, 5)),
            rule(
                "p-fqdn",
                CanonicalAddressMatch::ExactFqdn("api.example.com".into()),
                RuleAction::Route,
            ),
        ],
        vec![
            rule(
                "s-suffix",
                CanonicalAddressMatch::SuffixDomain("corp.example".into()),
                RuleAction::Route,
            ),
            rule(
                "s-block",
                CanonicalAddressMatch::ExactIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
                RuleAction::Block,
            ),
            app_rule("s-app", "aiclient.exe", RuleAction::Route),
        ],
    );
    let denylist = std::collections::HashSet::new();
    let current = generate_filters(CodegenInput {
        sid,
        rule_book: &rb,
        fqdn_cache: &cache,
        app_observations: &obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let flows = plan_route_rules(&rb, sid, &planner_input(&cache, &resolver, &obs)).0;

    // Compared as SETS. The shipped order is an artefact of WFP slot
    // packing — the codegen reads its addresses back out of packed chunks,
    // whose bucket order comes from an FNV hash — while the plan keeps them
    // in planning order. Neither order carries policy: these addresses each
    // get their own permit/block pair, and pairs for different destinations
    // never arbitrate against each other. What the switch-over WILL change
    // is the ordinals, hence the literal weights, hence a one-off churn on
    // the first apply after it.
    let sorted = |mut v: Vec<IpAddr>| {
        v.sort_unstable();
        v
    };
    // App observations stay IPv4 on both sides of the comparison.
    let sorted_v4 = |mut v: Vec<Ipv4Addr>| {
        v.sort_unstable();
        v
    };
    assert_eq!(
        sorted(route_destinations(&flows, RouteRole::Secondary)),
        sorted(current.secondary_dest_ips.clone()),
        "the kill switch protects what the tunnel routes"
    );
    assert_eq!(
        sorted(route_destinations(&flows, RouteRole::Primary)),
        sorted(current.primary_dest_ips.clone()),
        "the block-all spares what the main link routes"
    );
    assert_eq!(
        route_app_paths(&flows, RouteRole::Secondary),
        current.secondary_app_patterns,
        "an app the tunnel routes is pinned by its own pair"
    );
    assert_eq!(
        route_app_paths(&flows, RouteRole::Primary),
        current.primary_app_patterns,
        "an app the main link routes is never a leak to cut"
    );
    assert_eq!(
        sorted_v4(app_observed_destinations(&flows, RouteRole::Secondary)),
        sorted_v4(current.app_observed_secondary_ips.clone()),
        "an address learned from watching an app is guarded by that app's pair"
    );
    // Positive control for the ordinal window: the fixture's app rule DOES
    // contribute an observed address, so an empty answer would be a passing
    // test that proves nothing.
    assert_eq!(
        app_observed_destinations(&flows, RouteRole::Secondary),
        vec![Ipv4Addr::new(203, 0, 113, 159)],
    );
    assert_eq!(
        vpn_default_exempt_paths(&resolver),
        current.vpn_default_exempt_paths,
        "the tunnel client's own exemption set is resolved the same way"
    );
    assert!(
        !current.vpn_default_exempt_paths.is_empty(),
        "positive control: the fixture resolves one VPN client"
    );
}

/// The report is the half of the codegen's answer the plan cannot carry: a
/// rule that resolved to nothing emits no flow, and silence reads as "no
/// such rule". Every list here has a fixture behind it — an app that does
/// not resolve, a host nobody cached, a zone with nothing under it and an
/// address both links claim — so an empty report would fail the test.
#[test]
fn slice9_plan_report_matches_current_codegen_diagnostics() {
    use crate::wfp_codegen::{generate_filters, CodegenDiagnostic, CodegenInput};

    let mut cache = MapCache::default();
    cache
        .hosts
        .insert("known.example".into(), vec![v4(203, 0, 113, 9)]);
    let mut resolver = MapResolver::default();
    resolver.0.insert(
        "known.exe".into(),
        vec![std::path::PathBuf::from(r"C:\Apps\known.exe")],
    );
    let mut obs = MapObs::default();
    // The app watched an address the MAIN link's own rule names: the app
    // rule does not take it over, and the user is told which one it was.
    obs.0
        .insert("known.exe".into(), vec![Ipv4Addr::new(203, 0, 113, 9)]);

    let sid = "S-1-5-21-1-2-3-1001";
    let rb = book(
        vec![rule(
            "p-known",
            CanonicalAddressMatch::ExactFqdn("known.example".into()),
            RuleAction::Route,
        )],
        vec![
            rule(
                "s-cold",
                CanonicalAddressMatch::ExactFqdn("cold.example".into()),
                RuleAction::Route,
            ),
            rule(
                "s-zone",
                CanonicalAddressMatch::Zone("empty.zone".into()),
                RuleAction::Route,
            ),
            app_rule("s-missing-app", "ghost.exe", RuleAction::Route),
            app_rule("s-app", "known.exe", RuleAction::Route),
        ],
    );

    let denylist = std::collections::HashSet::new();
    let current = generate_filters(CodegenInput {
        sid,
        rule_book: &rb,
        fqdn_cache: &cache,
        app_observations: &obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let (_, report) = plan_route_rules(&rb, sid, &planner_input(&cache, &resolver, &obs));

    let mut codegen_apps: Vec<String> = Vec::new();
    let mut codegen_hosts: Vec<String> = Vec::new();
    let mut codegen_claimed: Vec<(String, Ipv4Addr)> = Vec::new();
    let mut codegen_unrouted = Vec::new();
    for diag in &current.diagnostics {
        match diag {
            CodegenDiagnostic::AppUnresolved { app, .. } => codegen_apps.push(app.clone()),
            CodegenDiagnostic::AppTrafficTakenElsewhere { app, reason, .. } => {
                codegen_unrouted.push((app.clone(), *reason))
            }
            CodegenDiagnostic::HostnameUnresolved { hostname, .. } => {
                codegen_hosts.push(hostname.clone())
            }
            CodegenDiagnostic::SuffixEmpty { suffix, .. } => codegen_hosts.push(suffix.clone()),
            CodegenDiagnostic::ZoneEmpty { zone, .. } => codegen_hosts.push(zone.clone()),
            CodegenDiagnostic::AppDestinationClaimedByPrimary { app, ip, .. } => {
                codegen_claimed.push((app.clone(), *ip))
            }
            _ => {}
        }
    }

    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    assert_eq!(
        sorted(report.unresolved_apps.clone()),
        sorted(codegen_apps.clone()),
        "an app rule pointing at nothing installed"
    );
    assert_eq!(
        sorted(report.unresolved_hosts.clone()),
        sorted(codegen_hosts.clone()),
        "a rule waiting on DNS, and a zone with nothing under it"
    );
    assert_eq!(
        report.claimed_by_main.clone(),
        codegen_claimed.clone(),
        "an address the main link named is not the app rule's to take"
    );

    // Positive controls: each list is non-empty, so an all-empty report
    // could not pass this test by agreeing about nothing.
    assert_eq!(codegen_apps, vec!["ghost.exe".to_string()]);
    assert_eq!(sorted(codegen_hosts), vec!["cold.example", "empty.zone"]);
    assert_eq!(
        codegen_claimed,
        vec![("known.exe".to_string(), Ipv4Addr::new(203, 0, 113, 9))]
    );
    // Found, but its only address belongs to the main link's rule: both
    // planners say the rule carries nothing, and the missing app is not that.
    assert_eq!(
        report.unrouted_apps, codegen_unrouted,
        "a found program whose rule carries none of its traffic"
    );
    assert_eq!(
        codegen_unrouted,
        vec![(
            "known.exe".to_string(),
            crate::address_ownership::AppTrafficElsewhere::NamedByAddressRules
        )]
    );
}

/// The two caps in the report. Both are silent truncations in the plan —
/// filters simply stop appearing — so the only place a user can learn that
/// a rule was cut short is this report.
#[test]
fn slice9_plan_report_names_both_caps() {
    use crate::wfp_codegen::{generate_filters, CodegenDiagnostic, CodegenInput};

    let mut cache = MapCache::default();
    // A zone whose fan-out hits the backstop.
    let hosts: Vec<String> = (0..SUFFIX_FANOUT_BACKSTOP)
        .map(|i| format!("h{i}.wide.zone"))
        .collect();
    for (i, h) in hosts.iter().enumerate() {
        cache.hosts.insert(
            h.clone(),
            vec![IpAddr::V4(Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ))],
        );
    }
    cache.suffixes.insert("wide.zone".into(), hosts);

    // An app resolving to more executables than the fan-out allows.
    let mut resolver = MapResolver::default();
    resolver.0.insert(
        "many.exe".into(),
        (0..(APP_PATH_FANOUT_CAP + 1))
            .map(|i| std::path::PathBuf::from(format!(r"C:\Apps\{i}\many.exe")))
            .collect(),
    );
    let obs = MapObs::default();

    let sid = "S-1-5-21-1-2-3-1001";
    let rb = book(
        Vec::new(),
        vec![
            rule(
                "s-wide",
                CanonicalAddressMatch::Zone("wide.zone".into()),
                RuleAction::Route,
            ),
            app_rule("s-many", "many.exe", RuleAction::Route),
        ],
    );
    let denylist = std::collections::HashSet::new();
    let current = generate_filters(CodegenInput {
        sid,
        rule_book: &rb,
        fqdn_cache: &cache,
        app_observations: &obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let (_, report) = plan_route_rules(&rb, sid, &planner_input(&cache, &resolver, &obs));

    let codegen_truncated: Vec<(String, String, usize)> = current
        .diagnostics
        .iter()
        .filter_map(|d| match d {
            CodegenDiagnostic::SuffixTruncated {
                rule_id,
                suffix,
                cap,
            } => Some((rule_id.clone(), suffix.clone(), *cap)),
            _ => None,
        })
        .collect();
    let codegen_over_capped: Vec<(String, usize, usize)> = current
        .diagnostics
        .iter()
        .filter_map(|d| match d {
            CodegenDiagnostic::AppOverCapped {
                app, cap, resolved, ..
            } => Some((app.clone(), *cap as usize, *resolved)),
            _ => None,
        })
        .collect();

    assert_eq!(report.truncated_suffixes, codegen_truncated);
    assert_eq!(report.over_capped_apps, codegen_over_capped);
    // Positive controls: both caps really fired in this fixture.
    assert_eq!(
        codegen_truncated,
        vec![(
            "s-wide".to_string(),
            "wide.zone".to_string(),
            SUFFIX_FANOUT_BACKSTOP
        )]
    );
    assert_eq!(
        codegen_over_capped,
        vec![(
            "many.exe".to_string(),
            APP_PATH_FANOUT_CAP as usize,
            APP_PATH_FANOUT_CAP as usize + 1
        )]
    );
}

// ── DoH/DoT lockdown on LINUX ───────────────────────────────────────────────
// Windows needs its own `lower_doh_dot_block` because WFP packs addresses
// into OR-condition slots; nftables has no such shape, so the lockdown
// lowers through the ordinary flow path. This test is what says so — the
// generic path was believed to swallow `DohBlock`, and nothing measured it.
#[cfg(not(windows))]
#[test]
fn the_doh_lockdown_lowers_to_nftables_through_the_ordinary_flow_path() {
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_linux::lower_linux::{lower_plan, EgressNames};
    use nrr_platform_linux::nft_ir::NftMatch;
    use nrr_shared::ip_block::IpBlock;

    let principal = nrr_platform_api::enforcement::UserPrincipal::from_linux_uid(1000);
    let sid = principal.as_stored().to_string();
    let resolvers = [
        Ipv4Addr::new(198, 51, 100, 8),
        Ipv4Addr::new(203, 0, 113, 53),
    ];
    let resolvers_v6 = [Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)];
    let all: Vec<IpAddr> = resolvers
        .iter()
        .map(|ip| IpAddr::V4(*ip))
        .chain(resolvers_v6.iter().map(|ip| IpAddr::V6(*ip)))
        .collect();
    let plan = EnforcementPlan {
        principal,
        flows: plan_doh_dot_block(&sid, &all, true),
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    let lowered = lower_plan(
        &plan,
        &EgressNames {
            primary: Some("eth0".into()),
            secondary: Some("nrrtun0".into()),
        },
    );
    assert!(
        lowered.unsupported.is_empty(),
        "no DoH flow may be reported unsupported: {:?}",
        lowered.unsupported
    );

    // Every resolver is cut on 443 for both transports, and the global DoT
    // port is cut for both — the same twelve verdicts the Windows codegen
    // installs. The resolvers of one family and transport share a set; the two
    // `Any:853` cuts carry no address.
    let rules = &lowered.ruleset.rules;
    let names = |r: &nrr_platform_linux::nft_ir::NftRule, ip: IpAddr| {
        r.matches.iter().any(|m| match m {
            NftMatch::DstV4 { net, prefix } => {
                IpBlock::new(IpAddr::V4(*net), *prefix).is_some_and(|b| b.contains(ip))
            }
            NftMatch::DstV6 { net, prefix } => {
                IpBlock::new(IpAddr::V6(*net), *prefix).is_some_and(|b| b.contains(ip))
            }
            NftMatch::DstSetV4(blocks) | NftMatch::DstSetV6(blocks) => {
                blocks.iter().any(|b| b.contains(ip))
            }
            _ => false,
        })
    };
    for ip in resolvers {
        for proto in [6u8, 17u8] {
            assert!(
                rules.iter().any(|r| {
                    r.verdict.is_drop()
                        && r.comment.starts_with("doh-block#")
                        && names(r, IpAddr::V4(ip))
                        && r.matches.contains(&NftMatch::Protocol(proto))
                        && r.matches.contains(&NftMatch::DstPort(443))
                }),
                "no 443 drop for {ip} proto {proto} in {rules:#?}"
            );
        }
    }
    // A dual-stack browser reaches the resolver over IPv6 too: `ip6 daddr`.
    for ip in resolvers_v6 {
        for proto in [6u8, 17u8] {
            assert!(
                rules.iter().any(|r| {
                    r.verdict.is_drop()
                        && r.comment.starts_with("doh-block#")
                        && names(r, IpAddr::V6(ip))
                        && r.matches.contains(&NftMatch::Protocol(proto))
                        && r.matches.contains(&NftMatch::DstPort(443))
                }),
                "no v6 443 drop for {ip} proto {proto} in {rules:#?}"
            );
        }
    }
    // No address match at all: the table is `inet`, so one rule cuts DoT over
    // both families.
    for proto in [6u8, 17u8] {
        assert!(
            rules.iter().any(|r| {
                r.verdict.is_drop()
                    && r.matches.contains(&NftMatch::Protocol(proto))
                    && r.matches.contains(&NftMatch::DstPort(853))
                    && !r.matches.iter().any(|m| {
                        matches!(
                            m,
                            NftMatch::DstV4 { .. }
                                | NftMatch::DstV6 { .. }
                                | NftMatch::DstSetV4(_)
                                | NftMatch::DstSetV6(_)
                        )
                    })
            }),
            "the DoT cut must be global, not per-resolver: {rules:#?}"
        );
    }
}

// ── DoH/DoT lockdown EQUIVALENCE (Windows only) ─────────────────────────────
// `plan_doh_dot_block` → `lower_windows::lower_doh_dot_block` must produce the
// SAME per-resolver 443 blocks + global 853 blocks as
// `killswitch_codegen::doh_dot_block_filters`.
#[cfg(windows)]
#[test]
fn slice_doh_dot_matches_current_codegen() {
    use crate::killswitch_codegen::doh_dot_block_filters;
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let sid = "S-1-5-21-1-2-3-1001";
    let ips = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x8888)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)),
    ];

    let check = |block_dot: bool, expected_len: usize| {
        let current = doh_dot_block_filters(sid, &ips, block_dot);
        assert_eq!(
            current.len(),
            expected_len,
            "codegen DoH filter count (block_dot={block_dot})"
        );
        let plan = EnforcementPlan {
            principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
                .expect("valid sid"),
            flows: plan_doh_dot_block(sid, &ips, block_dot),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let lowered = nrr_platform_windows::lower_windows::lower_doh_dot_block(&plan);
        assert!(
            behaviorally_equivalent(&current, &lowered),
            "neutral pipeline must install the SAME DoH/DoT blocks as the codegen \
                 (block_dot={block_dot})"
        );
        assert!(
            arbitration_order_preserved(&current, &lowered),
            "DoH/DoT block arbitration order must be preserved (block_dot={block_dot})"
        );
    };

    // Per packed chunk: TCP+UDP on 443; + global DoT (TCP+UDP on 853) per family.
    let chunks = nrr_platform_api::wfp_slotting::pack_both(ips).len();
    check(true, chunks * 2 + 4);
    // Without DoT: only the packed 443 blocks.
    check(false, chunks * 2);
}

// A loopback / link-local resolver IP is never blocked (safety valve).
#[test]
fn doh_lockdown_skips_exempt_resolver_ips() {
    use crate::killswitch_codegen::doh_dot_block_filters;
    let sid = "S-1-5-21-1-2-3-1001";
    let ips: [IpAddr; 5] = [
        Ipv4Addr::new(127, 0, 0, 1).into(),   // loopback — skipped
        Ipv4Addr::new(169, 254, 1, 1).into(), // link-local — skipped
        Ipv6Addr::LOCALHOST.into(),           // loopback — skipped
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(), // link-local — skipped
        Ipv4Addr::new(198, 51, 100, 9).into(), // public — blocked
    ];
    let filters = doh_dot_block_filters(sid, &ips, false);
    assert_eq!(filters.len(), 2, "only the public IP yields TCP+UDP blocks");
    assert!(filters
        .iter()
        .all(|f| f.covers_v4(Ipv4Addr::new(198, 51, 100, 9))));
    assert!(!filters
        .iter()
        .any(|f| f.covers_v4(Ipv4Addr::new(127, 0, 0, 1))
            || f.covers_v4(Ipv4Addr::new(169, 254, 1, 1))));
}

// A dual-stack browser reaches the same resolver over IPv6. The v6 half lives
// at the v6 ALE layer with the v4 half's band, ports and protocols, and adding
// it leaves every v4 filter exactly as a v4-only list produced it.
#[test]
fn doh_lockdown_covers_ipv6_without_moving_the_v4_filters() {
    use crate::killswitch_codegen::doh_dot_block_filters;
    use crate::wfp_bands::DOH_BLOCK_BASE;
    use nrr_platform_api::types::{WfpAction, WfpLayerKey};

    let sid = "S-1-5-21-1-2-3-1001";
    let v4: [IpAddr; 2] = [
        Ipv4Addr::new(198, 51, 100, 8).into(),
        Ipv4Addr::new(198, 51, 100, 1).into(),
    ];
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x8888);
    let mixed: Vec<IpAddr> = v4.iter().copied().chain([IpAddr::V6(v6)]).collect();

    let before = doh_dot_block_filters(sid, &v4, true);
    let after = doh_dot_block_filters(sid, &mixed, true);

    let v4_half = |filters: &[nrr_platform_api::types::WfpFilterSpec]| {
        filters
            .iter()
            .filter(|f| f.layer == WfpLayerKey::AleAuthConnectV4)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        v4_half(&after),
        v4_half(&before),
        "the v4 half must not move"
    );

    let v6_filters: Vec<_> = after
        .iter()
        .filter(|f| f.layer == WfpLayerKey::AleAuthConnectV6)
        .collect();
    // One packed chunk × TCP/UDP on 443, then the v6 DoT pair.
    assert_eq!(v6_filters.len(), 4, "{v6_filters:#?}");
    for (i, (port, proto)) in [(443, 6), (443, 17), (853, 6), (853, 17)]
        .into_iter()
        .enumerate()
    {
        let f = v6_filters[i];
        assert_eq!(f.action, WfpAction::Block);
        assert_eq!(f.weight, DOH_BLOCK_BASE + i as u64);
        assert_eq!(f.remote_port, Some(port));
        assert_eq!(f.ip_protocol, Some(proto));
        assert_eq!(f.user_sid.as_deref(), Some(sid));
        assert!(f.remote_ip_set.is_empty());
        assert_eq!(f.covers_v6(v6), port == 443);
        f.validate_layer_conditions()
            .expect("expressible at its layer");
    }
    // The two global DoT cuts are distinct filters, not one id twice.
    let mut ids: Vec<_> = after.iter().map(|f| f.id).collect();
    ids.sort_unstable_by_key(|id| id.raw);
    ids.dedup();
    assert_eq!(ids.len(), after.len(), "filter ids must be unique");

    // With no v6 resolver listed, DoT is still cut over IPv6.
    assert!(before
        .iter()
        .any(|f| f.layer == WfpLayerKey::AleAuthConnectV6 && f.remote_port == Some(853)));
}

// ── EQUIVALENCE — multi-protocol kill-switch (Windows only) ─────────────────
// `plan_kill_switch_destinations` → `lower_windows::lower_kill_switch` must
// reproduce `killswitch_codegen::kill_switch_filters` for the FULL protocol
// surface, not just TCP/UDP: the ALL default (proto-agnostic ALE + packet
// pairs), an ICMP-only selection (`other == false`, one named packet pair, no
// ALE), and an all-except-ICMP selection (`other == true`, block-all + an ICMP
// permit exception). Two destinations exercise the per-destination `idx * 16`
// packet slot window.
#[cfg(windows)]
#[test]
fn slice4b_multiprotocol_kill_switch_matches_current_codegen() {
    use crate::killswitch_codegen::{kill_switch_filters, KillSwitchProtocols};
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let sid = "S-1-5-21-1-2-3-1001";
    let luid = 0x1234_5678_u64;
    let ips = [
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
    ];

    // A helper: lower the neutral plan for `protos` and compare to the codegen.
    let check = |protos: KillSwitchProtocols, expected_len: usize| {
        let current = kill_switch_filters(sid, &ips, luid, protos);
        assert_eq!(
            current.len(),
            expected_len,
            "codegen filter count for {protos:?}"
        );
        let plan = EnforcementPlan {
            principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
                .expect("valid sid"),
            flows: plan_kill_switch_destinations(sid, &ips, protos),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let lowered = nrr_platform_windows::lower_windows::lower_kill_switch(&plan, luid);
        assert!(
            behaviorally_equivalent(&current, &lowered),
            "neutral pipeline must install the SAME kill-switch filters as the \
                 codegen for {protos:?}"
        );
        assert!(
            arbitration_order_preserved(&current, &lowered),
            "arbitration order must be preserved for {protos:?}"
        );
    };

    // ALL (the 127 default): per dest, ALE pair (proto-agnostic) + one packet
    // pair per NAMED protocol (ICMP/IGMP/GRE/ESP, no agnostic
    // pair) = 2 + 8 = 10; two dests = 20.
    check(KillSwitchProtocols::ALL, 20);

    // ICMP only: no ALE pair, one packet egress pair per dest = 2; two = 4.
    check(
        KillSwitchProtocols {
            tcp: false,
            udp: false,
            icmp: true,
            igmp: false,
            gre: false,
            esp: false,
            other: false,
        },
        4,
    );

    // All-except-ICMP: ALE pair (tcp/udp) + one packet pair per remaining
    // named protocol (IGMP/GRE/ESP — unchecked ICMP simply gets
    // no filter) = 2 + 6 = 8 per dest; two = 16.
    check(
        KillSwitchProtocols {
            icmp: false,
            ..KillSwitchProtocols::ALL
        },
        16,
    );
}

// ── EQUIVALENCE — catch-all (Mode-B) kill-switch (Windows only) ─────────────
// `plan_catch_all_kill_switch` → `lower_windows::lower_catch_all_kill_switch`
// must reproduce `killswitch_codegen::catch_all_kill_switch_filters` — the
// blanket block-everything-not-exempted with its loopback/link-local/broadcast/
// server/LAN exemptions, the ALE + packet catch-all blocks, and the IPv6 cut —
// across the ALL default, a TCP/UDP-only mask (no V4 packet layer), and an
// all-except-ICMP mask (block-all + an ICMP permit exception).
#[cfg(windows)]
#[test]
fn slice4c_catch_all_kill_switch_matches_current_codegen() {
    use crate::killswitch_codegen::{
        catch_all_kill_switch_filters, KillSwitchProtocols, KillSwitchResolution,
    };
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let sid = "S-1-5-21-1-2-3-1001";
    let luid = 0x0001_0000_0000_0007_u64;
    let servers = [Ipv4Addr::new(203, 0, 113, 7)];
    let local_subnets = [(Ipv4Addr::new(192, 168, 1, 0), 24)];
    let resolution = KillSwitchResolution {
        secondary_luid: luid,
        bootstrap_server_ips: servers.to_vec(),
        bootstrap_server_ips_v6: Vec::new(),
        local_subnets: local_subnets.to_vec(),
        local_subnets_v6: Vec::new(),
        foreign_tunnel_luids: Vec::new(),
        foreign_tunnel_networks: Vec::new(),
    };

    let check = |protos: KillSwitchProtocols, expected_len: usize| {
        let current = catch_all_kill_switch_filters(
            sid,
            &resolution,
            &crate::killswitch_codegen::FailClosedExemptions::default(),
            protos,
        );
        assert_eq!(
            current.len(),
            expected_len,
            "codegen catch-all filter count for {protos:?}"
        );
        let plan = EnforcementPlan {
            principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
                .expect("valid sid"),
            flows: plan_catch_all_kill_switch(
                sid,
                &servers,
                &local_subnets,
                Ipv6Exemptions::default(),
                protos,
            ),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let lowered = nrr_platform_windows::lower_windows::lower_catch_all_kill_switch(&plan, luid);
        assert!(
            behaviorally_equivalent(&current, &lowered),
            "neutral pipeline must install the SAME catch-all filters as the \
                 codegen for {protos:?}"
        );
        assert!(
            arbitration_order_preserved(&current, &lowered),
            "catch-all arbitration order must be preserved for {protos:?}"
        );
    };

    // ALL: ALE 8 (egress+loopback+link-local+broadcast+local-network-
    // control+server+subnet+block) + packet 11 (7 mirror exempts + 4 named
    // blocks — no agnostic block-all) + IPv6 12 (ALE: egress, 3 exemptions,
    // the block-all; transport: egress, 3 exemptions, ICMPv6/GRE/ESP) = 31.
    check(KillSwitchProtocols::ALL, 31);

    // TCP/UDP only: nothing below ALE in either family → ALE 8 + IPv6 5 = 13.
    check(KillSwitchProtocols::from_bits(0x03), 13);

    // All-except-ICMP: ALE 8 + packet 10 (7 mirror exempts + IGMP/GRE/ESP
    // named blocks; unchecked ICMP simply gets no filter) + IPv6 11 (no
    // ICMPv6 block) = 29.
    check(
        KillSwitchProtocols {
            icmp: false,
            ..KillSwitchProtocols::ALL
        },
        29,
    );
}

// ── EQUIVALENCE — fail-closed + app kill-switch + app exempt (Windows only) ─
// The neutral pipeline must reproduce `killswitch_codegen`'s
// `app_kill_switch_filters` / `primary_app_exempt_filters` /
// `fail_closed_block_destinations` / `fail_closed_block_apps` /
// `fail_closed_block_all_filters` across the ALL / TCP-UDP-only / all-except-ICMP
// masks (and DNS-over-primary on/off for the block-all).
#[cfg(windows)]
#[test]
fn slice4d_fail_closed_and_app_kill_switch_match_current_codegen() {
    use crate::killswitch_codegen::{
        app_kill_switch_filters, fail_closed_block_all_filters, fail_closed_block_apps,
        fail_closed_block_destinations, primary_app_exempt_filters, FailClosedExemptions,
        KillSwitchProtocols,
    };
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::types::WfpFilterSpec;
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};
    use nrr_platform_windows::lower_windows::{lower_catch_all_kill_switch, lower_kill_switch};

    let sid = "S-1-5-21-1-2-3-1001";
    let luid = 0x0001_0000_0000_0007_u64;
    let apps = vec![r"C:\Games\game.exe".to_string(), "*vpn*".to_string()];
    // Both families: the oracle has to see the v6 half of the pin set, or
    // it only ever proves the two pipelines agree about IPv4.
    let ips = [
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
    ];
    let servers = [Ipv4Addr::new(203, 0, 113, 7)];
    let subnets = [(Ipv4Addr::new(192, 168, 1, 0), 24)];

    let plan = |flows: Vec<FlowRule>| EnforcementPlan {
        principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
            .expect("valid sid"),
        flows,
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    let assert_equiv = |current: &[WfpFilterSpec], lowered: &[WfpFilterSpec], label: &str| {
        assert!(
            !current.is_empty(),
            "{label}: codegen produced no filters (test would be vacuous)"
        );
        assert!(
            behaviorally_equivalent(current, lowered),
            "{label}: neutral pipeline must install the SAME filters as the codegen"
        );
        assert!(
            arbitration_order_preserved(current, lowered),
            "{label}: arbitration order must be preserved"
        );
    };

    // (A) per-app kill-switch — ALE pair per app. Main-named addresses no
    // longer earn rescue permits: the block sits below the primary rule
    // band, so the primary rules' own permits carry them.
    let cur = app_kill_switch_filters(sid, &apps, luid, KillSwitchProtocols::ALL);
    assert_eq!(cur.len(), 8, "2 apps × 2 families × (permit + block)");
    let low = lower_kill_switch(
        &plan(plan_app_kill_switch(sid, &apps, KillSwitchProtocols::ALL)),
        luid,
    );
    assert_equiv(&cur, &low, "app-kill-switch");

    // (B) primary-app exemption — one unconditional ALE permit per app.
    let cur = primary_app_exempt_filters(sid, &apps);
    assert_eq!(
        cur.len(),
        4,
        "one exempt permit per app and family, no block"
    );
    let low = lower_catch_all_kill_switch(&plan(plan_primary_app_exempt(sid, &apps)), luid);
    assert_equiv(&cur, &low, "primary-app-exempt");

    // (D) fail-closed per-app blocks.
    let cur = fail_closed_block_apps(sid, &apps, KillSwitchProtocols::ALL);
    assert_eq!(cur.len(), 4, "one block per app and family");
    let low = lower_kill_switch(
        &plan(plan_fail_closed_apps(sid, &apps, KillSwitchProtocols::ALL)),
        luid,
    );
    assert_equiv(&cur, &low, "fail-closed-apps");

    // (C) fail-closed per-destination blocks + (E) fail-closed block-all,
    // across several protocol masks and DNS-over-primary.
    let masks = [
        KillSwitchProtocols::ALL,
        KillSwitchProtocols::from_bits(0x03),
        KillSwitchProtocols {
            icmp: false,
            ..KillSwitchProtocols::ALL
        },
    ];
    for protos in masks {
        let cur = fail_closed_block_destinations(sid, &ips, protos);
        let low = lower_kill_switch(
            &plan(plan_fail_closed_destinations(sid, &ips, protos)),
            luid,
        );
        assert_equiv(&cur, &low, "fail-closed-destinations");

        let primaries = [
            Ipv4Addr::new(203, 0, 113, 50),
            Ipv4Addr::new(203, 0, 113, 51),
        ];
        // The liveness-probe target (tunnel next-hop) rides the
        // same parity check as every other exemption.
        let probes = [Ipv4Addr::new(10, 91, 192, 1)];
        let dns = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)];
        for allow_dns in [false, true] {
            let ex = FailClosedExemptions {
                bootstrap_server_ips: servers.to_vec(),
                bootstrap_server_ips_v6: Vec::new(),
                local_subnets: subnets.to_vec(),
                local_subnets_v6: Vec::new(),
                foreign_tunnel_luids: Vec::new(),
                foreign_tunnel_networks: Vec::new(),
                primary_dest_ips: primaries.to_vec(),
                allow_dns_over_primary: allow_dns,
                dns_servers: dns.iter().copied().map(IpAddr::V4).collect(),
                probe_target_ips: probes.to_vec(),
                secondary_luid: 0,
                guest_network_luids: Vec::new(),
            };
            let cur = fail_closed_block_all_filters(sid, &ex, protos);
            let low = lower_catch_all_kill_switch(
                &plan(plan_fail_closed_block_all(
                    sid,
                    &servers,
                    &probes,
                    &subnets,
                    &primaries,
                    &[],
                    Ipv6Exemptions::default(),
                    allow_dns,
                    &dns,
                    protos,
                )),
                luid,
            );
            assert_equiv(&cur, &low, "fail-closed-block-all");
        }
    }
}

/// With application rules taking all their addresses, a pinned app's block
/// outranks the main-link rule permits: the app reaches a main-named address
/// only through the tunnel, and not at all while it is down. The neutral plan
/// must say so, or the neutral path would hand that address back to the app
/// directly. Off, both keep the block below those permits, as before. A
/// main-link permit sits in both sets: only against it does the band show.
#[cfg(windows)]
#[test]
fn the_takeover_setting_raises_the_app_block_over_main_rules_in_the_neutral_plan_too() {
    use crate::killswitch_codegen::{app_kill_switch_filters_for, fail_closed_block_apps_for};
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::types::{WfpAction, WfpFilterId, WfpFilterSpec, WfpLayerKey};
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};
    use nrr_platform_windows::lower_windows::lower_kill_switch;

    let sid = "S-1-5-21-1-2-3-1001";
    let luid = 0x0001_0000_0000_0007_u64;
    let apps = vec![r"C:\VMs\VirtualBoxVM.exe".to_string(), "*game*".to_string()];
    let main_permit = |layer, remote_ip, remote_subnet_v6| WfpFilterSpec {
        layer,
        action: WfpAction::Permit,
        remote_ip,
        remote_ip_set: Vec::new(),
        remote_ip_set_v6: Vec::new(),
        remote_port: None,
        weight: crate::wfp_bands::BASE_PRIMARY,
        id: WfpFilterId::from_raw(7),
        user_sid: Some(sid.to_string()),
        app_pattern: None,
        local_interface_luid: None,
        remote_subnet: None,
        remote_subnet_v6,
        ip_protocol: None,
        remote_subnet_set: Vec::new(),
    };
    let main_named = [
        main_permit(
            WfpLayerKey::AleAuthConnectV4,
            Some(Ipv4Addr::new(203, 0, 113, 5)),
            None,
        ),
        main_permit(
            WfpLayerKey::AleAuthConnectV6,
            None,
            Some((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5), 128)),
        ),
    ];
    let with_main = |mut filters: Vec<WfpFilterSpec>| {
        filters.extend(main_named.iter().cloned());
        filters
    };
    let plan = |flows: Vec<FlowRule>| EnforcementPlan {
        principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
            .expect("valid sid"),
        flows,
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    for takeover in [false, true] {
        let live = with_main(app_kill_switch_filters_for(
            sid,
            &apps,
            luid,
            KillSwitchProtocols::ALL,
            takeover,
        ));
        let neutral = with_main(lower_kill_switch(
            &plan(plan_app_kill_switch_for(
                sid,
                &apps,
                KillSwitchProtocols::ALL,
                takeover,
            )),
            luid,
        ));
        assert!(behaviorally_equivalent(&live, &neutral), "pin, {takeover}");
        assert!(
            arbitration_order_preserved(&live, &neutral),
            "pin, takeover {takeover}: the app block must sit where the live one does"
        );

        let live = with_main(fail_closed_block_apps_for(
            sid,
            &apps,
            KillSwitchProtocols::ALL,
            takeover,
        ));
        let neutral = with_main(lower_kill_switch(
            &plan(plan_fail_closed_apps_for(
                sid,
                &apps,
                KillSwitchProtocols::ALL,
                takeover,
            )),
            luid,
        ));
        assert!(
            behaviorally_equivalent(&live, &neutral),
            "fail-closed, {takeover}"
        );
        assert!(
            arbitration_order_preserved(&live, &neutral),
            "fail-closed, takeover {takeover}: the app block must sit where the live one does"
        );
    }
}

// ── EQUIVALENCE — foreign tunnels and another VPN's handshake (Windows only) ─
// The neutral permits through somebody else's tunnel (`EgressRef::Adapter`)
// must lower to what `killswitch_codegen::foreign_tunnel_permits` installs on
// every layer each posture blocks, with the pin vetoes, the lockdown restated
// over the tunnel and the handshake permits beside them.
#[cfg(windows)]
#[test]
fn foreign_tunnels_and_vpn_handshakes_match_current_codegen() {
    use crate::killswitch_codegen::{
        catch_all_kill_switch_filters, doh_dot_block_filters, doh_foreign_vetoes,
        fail_closed_block_all_filters, foreign_tunnel_permits, ike_service_filters,
        kill_switch_filters, service_account_filters, vpn_handshake_filters, FailClosedExemptions,
        ForeignTunnelNetwork, KillSwitchProtocols, KillSwitchResolution,
    };
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::types::{WfpFilterSpec, WfpLayerKey};
    use nrr_platform_api::wfp_behavioral::{
        arbitration_order_preserved, behavioral_difference, behaviorally_equivalent,
    };
    use nrr_platform_windows::lower_windows::{lower_plan, lower_vpn_handshake, EgressLuids};
    use nrr_shared::ip_block::IpBlock;

    let sid = "S-1-5-21-1-2-3-1001";
    let own = 0x0001_0000_0000_0007_u64;
    let corp = 0x0001_0000_0000_0009_u64;
    let lab = 0x0001_0000_0000_000b_u64;
    let block = |s: &str| IpBlock::parse(s).expect("block");
    let links = vec![
        ForeignTunnelLink {
            name: "corp0".into(),
            networks: vec![
                block("10.20.0.0/16"),
                block("10.30.0.0/16"),
                block("fd00:20::/48"),
            ],
        },
        ForeignTunnelLink {
            name: "lab0".into(),
            networks: vec![block("172.20.0.0/16")],
        },
    ];
    let networks: Vec<ForeignTunnelNetwork> = [(corp, &links[0]), (lab, &links[1])]
        .into_iter()
        .flat_map(|(luid, link)| {
            link.networks
                .iter()
                .map(move |network| ForeignTunnelNetwork {
                    luid,
                    network: *network,
                })
        })
        .collect();
    let egress = EgressLuids {
        secondary: own,
        adapters: vec![("corp0".into(), corp), ("lab0".into(), lab)],
    };
    let servers = [Ipv4Addr::new(203, 0, 113, 7)];
    let subnets = [(Ipv4Addr::new(192, 168, 1, 0), 24)];
    let plan = |flows: Vec<FlowRule>| EnforcementPlan {
        principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(sid)
            .expect("valid sid"),
        flows,
        routes: Vec::new(),
        policy_rules: Vec::new(),
    };
    let assert_equiv = |current: &[WfpFilterSpec], lowered: &[WfpFilterSpec], label: &str| {
        assert!(
            behaviorally_equivalent(current, lowered),
            "{label}: {:?}",
            behavioral_difference(current, lowered)
        );
        assert!(
            arbitration_order_preserved(current, lowered),
            "{label}: arbitration order must be preserved"
        );
    };
    // The codegen's composition: the posture, then the tunnels' permits read
    // off it.
    let spared = |mut current: Vec<WfpFilterSpec>| {
        let permits = foreign_tunnel_permits(sid, &current, &networks, own);
        assert!(!permits.is_empty(), "nothing to compare without permits");
        current.extend(permits);
        current
    };
    let with_permits = |mut flows: Vec<FlowRule>| {
        let permits = plan_foreign_tunnel_permits(sid, &flows, &links);
        flows.extend(permits);
        flows
    };

    // (A) "Everything" with the tunnel up, a confirmed gateway of each family
    // and the DoH lockdown: every layer the blanket blocks spares both tunnels.
    let gateways = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20)),
    ];
    let resolvers = [
        IpAddr::V4(Ipv4Addr::new(10, 20, 0, 53)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    ];
    let resolution = KillSwitchResolution {
        secondary_luid: own,
        bootstrap_server_ips: servers.to_vec(),
        bootstrap_server_ips_v6: Vec::new(),
        local_subnets: subnets.to_vec(),
        local_subnets_v6: Vec::new(),
        foreign_tunnel_luids: vec![corp, lab],
        foreign_tunnel_networks: networks.clone(),
    };
    let mut current = spared(catch_all_kill_switch_filters(
        sid,
        &resolution,
        &FailClosedExemptions::default(),
        KillSwitchProtocols::ALL,
    ));
    for layer in [
        WfpLayerKey::AleAuthConnectV4,
        WfpLayerKey::OutboundTransportV4,
        WfpLayerKey::AleAuthConnectV6,
        WfpLayerKey::OutboundTransportV6,
    ] {
        assert!(
            current
                .iter()
                .any(|f| f.layer == layer && f.local_interface_luid == Some(corp)),
            "the codegen spares the tunnel on {layer:?}"
        );
    }
    current.extend(vpn_handshake_filters(sid, &gateways));
    let doh = doh_dot_block_filters(sid, &resolvers, true);
    let vetoes = doh_foreign_vetoes(sid, &doh, &current, &[corp, lab], own);
    assert!(!vetoes.is_empty());
    current.extend(doh);
    current.extend(vetoes);
    let mut flows = with_permits(plan_catch_all_kill_switch(
        sid,
        &servers,
        &subnets,
        Ipv6Exemptions::default(),
        KillSwitchProtocols::ALL,
    ));
    let handshake = plan_vpn_handshake_permits(sid, &flows, &gateways);
    flows.extend(handshake);
    let lockdown = plan_doh_dot_block(sid, &resolvers, true);
    let restated = plan_doh_foreign_vetoes(sid, &lockdown, &flows);
    flows.extend(lockdown);
    flows.extend(restated);
    assert_equiv(&current, &lower_plan(&plan(flows), &egress), "catch-all");

    // (B) "Routed sites": a pinned address inside the corporate network stays
    // the tunnel's own, on ALE and on the transport layer alike.
    let pinned = [
        IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
    ];
    let current = spared(kill_switch_filters(
        sid,
        &pinned,
        own,
        KillSwitchProtocols::ALL,
    ));
    assert!(
        current
            .iter()
            .any(|f| f.layer == WfpLayerKey::OutboundTransportV4
                && f.action == nrr_platform_api::types::WfpAction::Block
                && f.local_interface_luid == Some(corp)),
        "the codegen vetoes the pin on the transport layer"
    );
    let flows = with_permits(plan_kill_switch_destinations(
        sid,
        &pinned,
        KillSwitchProtocols::ALL,
    ));
    assert_equiv(&current, &lower_plan(&plan(flows), &egress), "pins");

    // (C) The block-all with the tunnel gone.
    let exemptions = FailClosedExemptions {
        bootstrap_server_ips: servers.to_vec(),
        local_subnets: subnets.to_vec(),
        ..FailClosedExemptions::default()
    };
    let current = spared(fail_closed_block_all_filters(
        sid,
        &exemptions,
        KillSwitchProtocols::ALL,
    ));
    let flows = with_permits(plan_fail_closed_block_all(
        sid,
        &servers,
        &[],
        &subnets,
        &[],
        &[],
        Ipv6Exemptions::default(),
        false,
        &[],
        KillSwitchProtocols::ALL,
    ));
    assert_equiv(&current, &lower_plan(&plan(flows), &egress), "block-all");

    // (D) A link the caller cannot name a LUID for is opened on no link, and
    // its restatements do not read as user rules: the posture alone is left.
    let unnamed = with_permits(plan_kill_switch_destinations(
        sid,
        &pinned,
        KillSwitchProtocols::ALL,
    ));
    let lowered = lower_plan(
        &plan(unnamed),
        &EgressLuids {
            secondary: own,
            adapters: Vec::new(),
        },
    );
    assert_equiv(
        &kill_switch_filters(sid, &pinned, own, KillSwitchProtocols::ALL),
        &lowered,
        "unnamed link",
    );

    // (E) The OS IKE service's share, by image, for the service accounts.
    let holds = NetworkHolds::default();
    let guard = service_account_guard(&ServiceAccountInput {
        is_route_table_owner: true,
        posture: Some(ServiceAccountPosture::Block),
        destinations: &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80))],
        holds: &holds,
        tunnel_servers: &[],
        local_subnets: &[],
        primary_dns: &[],
    })
    .expect("owner with a guard");
    let images = [
        r"C:\Windows\System32\svchost.exe".to_string(),
        r"C:\Windows\SysWOW64\svchost.exe".to_string(),
    ];
    let service = service_account_filters(sid, &guard, own, KillSwitchProtocols::ALL, &[], &[]);
    let current = ike_service_filters(sid, &service, &images);
    assert_eq!(current.len(), 8, "two images, two ports, two families");
    let service_flows = plan_service_account_flows(sid, &guard, KillSwitchProtocols::ALL, &[]);
    let ike = plan_ike_service_permits(&service_flows, IkeServiceMatch::Images(&images));
    assert_equiv(&current, &lower_vpn_handshake(&plan(ike)), "ike");
}

// ── EQUIVALENCE — system route table (Windows only) ──────────────────────────
// `plan_routes` → `lower_windows::lower_routes` must produce the SAME route SET
// as `route_codegen::generate_routes` across both behavior modes, with/without a
// primary target, and through the shared-IP denylist — covering the /32 host
// fan-out (ExactIp / ExactFqdn / Suffix), dedup, non-routable skip, the /1 and
// /2 overlays, and the primary exceptions.
#[cfg(windows)]
#[test]
fn slice5_routes_match_current_codegen() {
    use crate::route_codegen::{generate_routes, SecondaryRouteTarget};
    use nrr_platform_api::enforcement::EnforcementPlan;
    use nrr_platform_api::RouteEntry;
    use nrr_platform_windows::lower_windows::{lower_routes, RouteTarget};

    fn route_sets_equal(a: &[RouteEntry], b: &[RouteEntry]) -> bool {
        a.len() == b.len() && a.iter().all(|r| b.contains(r)) && b.iter().all(|r| a.contains(r))
    }

    let mut cache = MapCache::default();
    cache.hosts.insert(
        "api.example.com".into(),
        vec![v4(203, 0, 113, 1), v4(203, 0, 113, 2)],
    );
    cache.suffixes.insert(
        "corp.example".into(),
        vec!["a.corp.example".into(), "b.corp.example".into()],
    );
    cache
        .hosts
        .insert("a.corp.example".into(), vec![v4(198, 51, 100, 1)]);
    cache
        .hosts
        .insert("b.corp.example".into(), vec![v4(198, 51, 100, 2)]);

    // Secondary: an ExactIp, a duplicate of it (dedup), a Suffix fan-out, a
    // loopback (non-routable skip). Primary: an ExactIp + an ExactFqdn fan-out.
    let rb = book(
        vec![
            exact_ip_rule("p-ip", Ipv4Addr::new(198, 51, 100, 8)),
            rule(
                "p-fqdn",
                CanonicalAddressMatch::ExactFqdn("api.example.com".into()),
                RuleAction::Route,
            ),
        ],
        vec![
            exact_ip_rule("s-ip", Ipv4Addr::new(198, 51, 100, 1)),
            exact_ip_rule("s-ip-dup", Ipv4Addr::new(198, 51, 100, 1)),
            rule(
                "s-suffix",
                CanonicalAddressMatch::SuffixDomain("corp.example".into()),
                RuleAction::Route,
            ),
            exact_ip_rule("s-loop", Ipv4Addr::new(127, 0, 0, 1)),
            // An app-only rule: routed from observations on both sides, so
            // the equivalence covers the destinations the Windows codegen
            // learns rather than resolves.
            CanonicalRule {
                id: nrr_domain::RuleId("s-app".into()),
                enabled: true,
                address_match: None,
                app_match: Some(nrr_domain::canonical::CanonicalAppMatch {
                    pattern: CanonicalAppPattern::Exact("messenger.exe".into()),
                    include_child_processes: false,
                    override_requested: false,
                }),
                comment: String::new(),
                action: RuleAction::Route,
                origin: None,
            },
        ],
    );

    let sec = SecondaryRouteTarget {
        gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
        gateway_v6: None,
        interface_index: 7,
    };
    let pri = SecondaryRouteTarget {
        gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        gateway_v6: None,
        interface_index: 12,
    };
    let sec_target = RouteTarget {
        gateway: sec.gateway.expect("IPv4 fixture"),
        gateway_v6: Ipv6Addr::UNSPECIFIED,
        interface_index: sec.interface_index,
    };
    let pri_target = RouteTarget {
        gateway: pri.gateway.expect("IPv4 fixture"),
        gateway_v6: Ipv6Addr::UNSPECIFIED,
        interface_index: pri.interface_index,
    };

    // A shared-IP denylist that drops one secondary destination (mode A only).
    let denied: std::collections::HashSet<Ipv4Addr> =
        [Ipv4Addr::new(198, 51, 100, 2)].into_iter().collect();

    // A redirect SET narrower and wider than a `/1` pair: the fixed `/2`s lose
    // to it, so both sides must shape the counter-overlay from it.
    let redirect_set = [
        (Ipv4Addr::new(0, 0, 0, 0), 5),
        (Ipv4Addr::new(8, 0, 0, 0), 7),
        (Ipv4Addr::new(64, 0, 0, 0), 2),
        (Ipv4Addr::new(192, 0, 0, 0), 9),
    ];
    for (denylist, catch_alls) in [
        (std::collections::HashSet::new(), &[][..]),
        (denied.clone(), &[][..]),
        (std::collections::HashSet::new(), &redirect_set[..]),
        (denied, &redirect_set[..]),
    ] {
        for mode in [
            RouteBehaviorMode::PreferPrimary,
            RouteBehaviorMode::PreferSecondaryWhenAvailable,
        ] {
            for has_primary in [false, true] {
                let primary_opt = has_primary.then_some(&pri);
                let apps = crate::app_observation_lookup::MockAppObservationLookup::new();
                apps.set_ips("messenger.exe", vec![Ipv4Addr::new(203, 0, 113, 7)]);
                let current = generate_routes(
                    mode,
                    &rb,
                    primary_opt,
                    &sec,
                    &cache,
                    &apps,
                    &denylist,
                    crate::address_ownership::ZoneVsIpOrder::default(),
                    catch_alls,
                );
                let plan = EnforcementPlan {
                    principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid(
                        "S-1-5-21-A",
                    )
                    .expect("valid sid"),
                    flows: Vec::new(),
                    routes: plan_routes(
                        mode,
                        &rb,
                        has_primary,
                        &cache,
                        &apps,
                        &denylist,
                        FamilyScope::V4Only,
                        crate::address_ownership::ZoneVsIpOrder::default(),
                        catch_alls,
                    ),
                    policy_rules: Vec::new(),
                };
                let lowered = lower_routes(&plan, sec_target, has_primary.then_some(pri_target));
                assert!(
                    route_sets_equal(&current.routes, &lowered),
                    "route set mismatch for mode {mode:?}, has_primary {has_primary}, catch-alls {catch_alls:?}\n\
                         codegen: {:#?}\nlowered: {:#?}",
                    current.routes,
                    lowered
                );
            }
        }
    }
}

/// Mode A's counter-overlay comes from the one function the codegen uses, on
/// every OS: the neutral plan is what Linux enforces, and a fixed `/2` set there
/// loses to a tunnel that redirects with narrower prefixes.
/// The neutral twin of the codegen's gate: a LAN host behind a name is not
/// planned into the tunnel, a literal address is.
#[test]
fn a_lan_address_behind_a_name_is_not_planned_into_the_tunnel() {
    let mut cache = MapCache::default();
    cache.hosts.insert(
        "nas.home.example".into(),
        vec![v4(192, 168, 1, 5), v4(203, 0, 113, 5)],
    );
    let rb = book(
        Vec::new(),
        vec![
            rule(
                "R-nas",
                CanonicalAddressMatch::ExactFqdn("nas.home.example".into()),
                RuleAction::Route,
            ),
            exact_ip_rule("R-literal", Ipv4Addr::new(192, 168, 1, 6)),
        ],
    );
    let networks = crate::route_codegen::network_routes::NetworkRouteFacts {
        lan_segments: vec![nrr_shared::ip_block::IpBlock::parse("192.168.1.0/24").expect("block")],
        ..Default::default()
    };
    let routes = plan_routes_with(
        RouteBehaviorMode::PreferPrimary,
        &rb,
        false,
        &cache,
        &MapObs::default(),
        &std::collections::HashSet::new(),
        FamilyScope::V4Only,
        crate::address_ownership::ZoneVsIpOrder::default(),
        &[],
        &networks,
        crate::wfp_codegen::current_rule_shape_support(),
    );
    let tunnelled: Vec<IpAddr> = routes
        .iter()
        .filter(|r| r.egress == EgressRef::Secondary)
        .filter_map(|r| match r.dst {
            DstMatch::HostV4(ip) => Some(IpAddr::V4(ip)),
            _ => None,
        })
        .collect();
    assert!(tunnelled.contains(&v4(203, 0, 113, 5)), "{tunnelled:?}");
    assert!(tunnelled.contains(&v4(192, 168, 1, 6)), "{tunnelled:?}");
    assert!(!tunnelled.contains(&v4(192, 168, 1, 5)), "{tunnelled:?}");
}

/// What the plan sends into the tunnel for `rb`: host routes, and the
/// addresses of the additional route's permits — the ones pinned on Linux.
fn tunnelled_by_plan(rb: &CanonicalRuleBook, cache: &MapCache) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let routes = plan_routes_with(
        RouteBehaviorMode::PreferPrimary,
        rb,
        false,
        cache,
        &MapObs::default(),
        &std::collections::HashSet::new(),
        FamilyScope::Both,
        crate::address_ownership::ZoneVsIpOrder::default(),
        &[],
        &crate::route_codegen::network_routes::NetworkRouteFacts::default(),
        crate::wfp_codegen::current_rule_shape_support(),
    );
    let host = |dst: &DstMatch| match dst {
        DstMatch::HostV4(ip) => Some(IpAddr::V4(*ip)),
        DstMatch::HostV6(ip) => Some(IpAddr::V6(*ip)),
        _ => None,
    };
    let routed = routes
        .iter()
        .filter(|r| r.egress == EgressRef::Secondary)
        .filter_map(|r| host(&r.dst))
        .collect();
    let (resolver, obs) = (MapResolver::default(), MapObs::default());
    let mut input = planner_input(cache, &resolver, &obs);
    input.ipv6 = Ipv6Guard::FiltersAndRoutes;
    let permitted = plan_route_rules(rb, "S-1-5-21-A", &input)
        .0
        .iter()
        .filter(|f| {
            f.verdict == Verdict::Permit
                && f.precedence.class == PrecedenceClass::RouteRule(RouteRole::Secondary)
        })
        .filter_map(|f| host(&f.flow.dst))
        .collect();
    (routed, permitted)
}

fn zone_book(zone: &str) -> CanonicalRuleBook {
    book(
        Vec::new(),
        vec![rule(
            "R-zone",
            CanonicalAddressMatch::Zone(zone.into()),
            RuleAction::Route,
        )],
    )
}

/// Anybody registers a name under `.ru`; one that answers with a private
/// address would point the tunnel at the user's network or the tunnel's own.
#[test]
fn a_public_zone_name_answering_a_private_address_is_not_routed_or_pinned_into_the_tunnel() {
    let mut cache = MapCache::default();
    cache.hosts.insert(
        "a1.attacker.ru".into(),
        vec![
            v4(10, 1, 2, 3),
            v4(203, 0, 113, 7),
            "fd00::5".parse().expect("v6"),
        ],
    );
    cache
        .suffixes
        .insert("ru".into(), vec!["a1.attacker.ru".into()]);
    let (routed, permitted) = tunnelled_by_plan(&zone_book("ru"), &cache);
    for tunnelled in [&routed, &permitted] {
        assert!(!tunnelled.contains(&v4(10, 1, 2, 3)), "{tunnelled:?}");
        assert!(
            !tunnelled.contains(&"fd00::5".parse::<IpAddr>().expect("v6")),
            "{tunnelled:?}"
        );
        assert!(tunnelled.contains(&v4(203, 0, 113, 7)), "{tunnelled:?}");
    }
}

/// A zone nobody outside registers under is the company's own: its 10.x hosts
/// keep going through the corporate tunnel.
#[test]
fn an_internal_zone_name_answering_a_private_address_still_rides_the_tunnel() {
    let mut cache = MapCache::default();
    cache
        .hosts
        .insert("git.corp.intra".into(), vec![v4(10, 1, 2, 3)]);
    cache
        .suffixes
        .insert("intra".into(), vec!["git.corp.intra".into()]);
    let (routed, permitted) = tunnelled_by_plan(&zone_book("intra"), &cache);
    assert!(routed.contains(&v4(10, 1, 2, 3)), "{routed:?}");
    assert!(permitted.contains(&v4(10, 1, 2, 3)), "{permitted:?}");
}

/// The user named the host: a narrower rule is the user's word, whatever
/// zone also covers it, and a stranger's name on the same address does not
/// take it back out of the tunnel.
#[test]
fn a_named_host_under_a_public_zone_keeps_its_private_address_in_the_tunnel() {
    let mut cache = MapCache::default();
    cache
        .hosts
        .insert("git.example.ru".into(), vec![v4(10, 1, 2, 3)]);
    cache
        .hosts
        .insert("a1.attacker.ru".into(), vec![v4(10, 1, 2, 3)]);
    cache.suffixes.insert(
        "ru".into(),
        vec!["a1.attacker.ru".into(), "git.example.ru".into()],
    );
    let mut rb = zone_book("ru");
    rb.secondary = CanonicalRuleSet::from_rules(vec![
        rule(
            "R-zone",
            CanonicalAddressMatch::Zone("ru".into()),
            RuleAction::Route,
        ),
        rule(
            "R-host",
            CanonicalAddressMatch::ExactFqdn("git.example.ru".into()),
            RuleAction::Route,
        ),
    ]);
    let (routed, permitted) = tunnelled_by_plan(&rb, &cache);
    assert!(routed.contains(&v4(10, 1, 2, 3)), "{routed:?}");
    assert!(permitted.contains(&v4(10, 1, 2, 3)), "{permitted:?}");
}

/// A zone or name rule covering a corporate host must not pin its address, which
/// a foreign tunnel's narrower route carries, into our tunnel.
#[test]
fn an_address_a_foreign_tunnel_carries_is_not_planned_into_our_tunnel() {
    let mut cache = MapCache::default();
    cache.hosts.insert(
        "gate.corp.example".into(),
        vec![v4(10, 20, 0, 7), v4(203, 0, 113, 5)],
    );
    let rb = book(
        Vec::new(),
        vec![
            rule(
                "R-corp",
                CanonicalAddressMatch::ExactFqdn("gate.corp.example".into()),
                RuleAction::Route,
            ),
            exact_ip_rule("R-literal", Ipv4Addr::new(10, 20, 0, 8)),
        ],
    );
    let networks = crate::route_codegen::network_routes::NetworkRouteFacts {
        foreign_tunnel_routes: vec![
            nrr_shared::ip_block::IpBlock::parse("10.20.0.0/16").expect("block")
        ],
        ..Default::default()
    };
    let routes = plan_routes_with(
        RouteBehaviorMode::PreferPrimary,
        &rb,
        false,
        &cache,
        &MapObs::default(),
        &std::collections::HashSet::new(),
        FamilyScope::V4Only,
        crate::address_ownership::ZoneVsIpOrder::default(),
        &[],
        &networks,
        crate::wfp_codegen::current_rule_shape_support(),
    );
    let tunnelled: Vec<IpAddr> = routes
        .iter()
        .filter(|r| r.egress == EgressRef::Secondary)
        .filter_map(|r| match r.dst {
            DstMatch::HostV4(ip) => Some(IpAddr::V4(ip)),
            _ => None,
        })
        .collect();
    assert!(tunnelled.contains(&v4(203, 0, 113, 5)), "{tunnelled:?}");
    assert!(tunnelled.contains(&v4(10, 20, 0, 8)), "{tunnelled:?}");
    assert!(!tunnelled.contains(&v4(10, 20, 0, 7)), "{tunnelled:?}");
}

#[test]
fn the_planned_counter_overlay_answers_the_tunnel_it_is_given() {
    let rb = book(Vec::new(), Vec::new());
    let cache = MapCache::default();
    let apps = crate::app_observation_lookup::MockAppObservationLookup::new();
    let overlay = |catch_alls: &[(Ipv4Addr, u8)], has_primary: bool| {
        let mut got: Vec<(Ipv4Addr, u8)> = plan_routes(
            RouteBehaviorMode::PreferPrimary,
            &rb,
            has_primary,
            &cache,
            &apps,
            &std::collections::HashSet::new(),
            FamilyScope::V4Only,
            crate::address_ownership::ZoneVsIpOrder::default(),
            catch_alls,
        )
        .into_iter()
        .map(|r| {
            assert_eq!(r.egress, EgressRef::Primary);
            match r.dst {
                DstMatch::SubnetV4 { net, prefix } => (net, prefix),
                other => panic!("an overlay is a v4 subnet, got {other:?}"),
            }
        })
        .collect();
        got.sort_unstable_by_key(|&(d, n)| (u32::from(d), n));
        got
    };
    let redirect_set = [
        (Ipv4Addr::new(0, 0, 0, 0), 5),
        (Ipv4Addr::new(8, 0, 0, 0), 7),
        (Ipv4Addr::new(64, 0, 0, 0), 2),
        (Ipv4Addr::new(192, 0, 0, 0), 9),
    ];
    assert_eq!(
        overlay(&redirect_set, true),
        crate::route_codegen::counter_overlay_for(&redirect_set)
    );
    assert!(
        overlay(&[], true).is_empty(),
        "a tunnel that takes nothing is answered with nothing"
    );
    assert_eq!(
        overlay(&crate::route_codegen::ASSUMED_CATCH_ALLS, true),
        crate::route_codegen::COUNTER_OVERLAY.to_vec(),
        "an unread table keeps the classic /2 set"
    );
    assert!(
        overlay(&redirect_set, false).is_empty(),
        "no primary, no overlay"
    );
}

/// The planner twin of the codegen skip: an application + address rule plans
/// no flow of any kind, is reported, and leaves the other rules alone.
#[test]
fn an_app_and_address_rule_plans_nothing_and_is_reported() {
    use nrr_domain::canonical::{CanonicalAppMatch, CanonicalAppPattern};
    use nrr_domain::rule_shape::UnsupportedShapeReason;
    let combined_ip = Ipv4Addr::new(192, 0, 2, 50);
    let plain_ip = Ipv4Addr::new(192, 0, 2, 51);
    let cache = MapCache::default();
    let mut resolver = MapResolver::default();
    resolver.0.insert(
        "chrome.exe".into(),
        vec![std::path::PathBuf::from("/opt/chrome/chrome.exe")],
    );
    let mut obs = MapObs::default();
    obs.0.insert("chrome.exe".into(), vec![combined_ip]);
    for (action, reason) in [
        (
            RuleAction::Route,
            UnsupportedShapeReason::AppScopedDestinationRoute,
        ),
        (
            RuleAction::Block,
            UnsupportedShapeReason::AppScopedDestinationBlock,
        ),
    ] {
        let mut combined = rule(
            "s-combined",
            CanonicalAddressMatch::ExactIp(IpAddr::V4(combined_ip)),
            action,
        );
        combined.app_match = Some(CanonicalAppMatch {
            pattern: CanonicalAppPattern::Exact("chrome.exe".into()),
            include_child_processes: false,
            override_requested: false,
        });
        let rule_book = book(vec![exact_ip_rule("p-plain", plain_ip)], vec![combined]);
        let (flows, report) = plan_route_rules(
            &rule_book,
            "S-1-5-21-1",
            &planner_input(&cache, &resolver, &obs),
        );
        assert!(
            flows
                .iter()
                .all(|f| f.app == AppScope::Any && f.flow.dst != DstMatch::HostV4(combined_ip)),
            "{action:?}: nothing planned for the combined rule: {flows:?}"
        );
        assert!(flows
            .iter()
            .any(|f| f.flow.dst == DstMatch::HostV4(plain_ip)));
        assert_eq!(
            report.unsupported_shapes(),
            vec![("s-combined".to_string(), reason)]
        );
    }
}

/// A network carved past the cap is skipped, not widened over its narrower
/// rules; both planners report it as the same conflict.
#[test]
fn a_network_carved_past_the_cap_is_a_conflict_in_both_planners() {
    use crate::wfp_codegen::{generate_filters, CodegenInput};

    let cache = MapCache::default();
    let resolver = MapResolver::default();
    let obs = MapObs::default();
    let sid = "S-1-5-21-1-2-3-1001";
    let inside: Vec<CanonicalRule> = (0..20u8)
        .map(|i| exact_ip_rule(&format!("s-{i}"), Ipv4Addr::new(10, i, 0, 1)))
        .collect();
    let network = rule(
        "p-net",
        CanonicalAddressMatch::Subnet(
            nrr_shared::ip_block::IpBlock::parse("10.0.0.0/8").expect("network"),
        ),
        RuleAction::Route,
    );
    let rb = book(vec![network], inside);
    let denylist = std::collections::HashSet::new();
    let current = generate_filters(CodegenInput {
        sid,
        rule_book: &rb,
        fqdn_cache: &cache,
        app_observations: &obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let (flows, report) = plan_route_rules(&rb, sid, &planner_input(&cache, &resolver, &obs));
    assert!(
        !flows.iter().any(|f| matches!(
            f.flow.dst,
            DstMatch::SubnetV4 { .. } | DstMatch::SubnetV6 { .. }
        )),
        "the network plans no flow: {flows:?}"
    );

    let codegen = crate::rule_conflicts::over_cap_networks(
        &current
            .diagnostics
            .iter()
            .filter_map(crate::wfp_codegen::CodegenDiagnostic::rule_conflict)
            .collect::<Vec<_>>(),
    );
    let planned = crate::rule_conflicts::over_cap_networks(&report.conflicts);
    assert_eq!(planned, codegen);
    assert_eq!(planned.len(), 1, "positive control: {planned:?}");
    assert!(planned[0].starts_with("p-net ("), "{planned:?}");

    let dtos = crate::rule_conflicts::rule_conflict_dtos(&report.conflicts, &rb);
    let dto = dtos
        .iter()
        .find(|d| d.kind == nrr_shared::ipc_payloads::RuleConflictKind::NetworkCarvingOverCap)
        .expect("the Overlaps screen hears of it");
    assert_eq!(
        (dto.rule_id.as_str(), dto.rule_value.as_str()),
        ("p-net", "10.0.0.0/8")
    );
}

/// A rule by folder plans one flow over every program the owner's folder
/// holds, and routes what those programs were seen connecting to — the whole
/// of a path rule where the filter engine has no program context.
#[test]
fn a_folder_rule_plans_one_flow_and_routes_what_its_programs_used() {
    use nrr_platform_api::app_folders::{AppPath, PathOutcome, PathPrograms};
    let (rule_text, program) = if cfg!(windows) {
        (r"C:\Apps\Tool\*", r"C:\Apps\Tool\v2\tool.exe")
    } else {
        ("/opt/tool/*", "/opt/tool/v2/tool")
    };
    let rule = AppPath::parse(
        rule_text,
        nrr_domain::rules_file::HostPlatform::compiled().path_style(),
    )
    .expect("rule");
    let resolver = nrr_platform_api::MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "*",
        PathPrograms {
            outcome: PathOutcome::Found,
            place: Some(rule.clone()),
            programs: vec![PathBuf::from(program)],
            over_cap: false,
        },
    );
    let store = crate::app_observation_lookup::AppObservationStore::new();
    let cache = MapCache::default();
    let input = PlannerInput {
        ipv6: Ipv6Guard::Off,
        secondary_ip_denylist: NO_DENYLIST.get_or_init(HashSet::new),
        fqdn_cache: &cache,
        app_resolver: &resolver,
        app_observations: &store,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        packet_blocks: true,
    };
    let rule_book = book(
        Vec::new(),
        vec![CanonicalRule {
            id: RuleId("r-dir".into()),
            enabled: true,
            address_match: None,
            app_match: Some(nrr_domain::canonical::CanonicalAppMatch {
                pattern: CanonicalAppPattern::Path(Box::new(rule.clone())),
                include_child_processes: false,
                override_requested: false,
            }),
            comment: String::new(),
            action: RuleAction::Route,
            origin: None,
        }],
    );
    let plan = || plan_route_rules(&rule_book, "unix:uid:1000", &input).0;
    let flows = plan();
    let programs: Vec<&FlowRule> = flows
        .iter()
        .filter(|f| matches!(f.app, AppScope::Program { .. }))
        .collect();
    assert_eq!(programs.len(), 1, "{flows:?}");
    let AppScope::Program { key, exe_paths } = &programs[0].app else {
        panic!("a program flow");
    };
    assert_eq!(key, rule.as_str());
    assert_eq!(exe_paths, &vec![PathBuf::from(program)]);

    let seen = Ipv4Addr::new(203, 0, 113, 50);
    store.record(program, seen);
    assert!(
        plan().iter().any(|f| f.flow.dst == DstMatch::HostV4(seen)),
        "the next plan routes what the folder's program used"
    );
}

/// A rules file line on another user's folder plans nothing and tells the
/// Overlaps screen why.
#[test]
fn a_folder_in_another_users_profile_plans_nothing_and_says_so() {
    use nrr_platform_api::app_folders::{AppPath, PathOutcome, PathPrograms};
    let rule_text = if cfg!(windows) {
        r"C:\Users\Bob\Tool\*"
    } else {
        "/home/bob/tool/*"
    };
    let rule = AppPath::parse(
        rule_text,
        nrr_domain::rules_file::HostPlatform::compiled().path_style(),
    )
    .expect("rule");
    let resolver = nrr_platform_api::MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "*",
        PathPrograms {
            outcome: PathOutcome::OtherUsersFolder,
            place: None,
            programs: Vec::new(),
            over_cap: false,
        },
    );
    let store = crate::app_observation_lookup::AppObservationStore::new();
    let cache = MapCache::default();
    let input = PlannerInput {
        ipv6: Ipv6Guard::Off,
        secondary_ip_denylist: NO_DENYLIST.get_or_init(HashSet::new),
        fqdn_cache: &cache,
        app_resolver: &resolver,
        app_observations: &store,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        packet_blocks: true,
    };
    let rule_book = book(
        Vec::new(),
        vec![CanonicalRule {
            id: RuleId("r-other".into()),
            enabled: true,
            address_match: None,
            app_match: Some(nrr_domain::canonical::CanonicalAppMatch {
                pattern: CanonicalAppPattern::Path(Box::new(rule)),
                include_child_processes: false,
                override_requested: false,
            }),
            comment: String::new(),
            action: RuleAction::Route,
            origin: None,
        }],
    );
    let (flows, report) = plan_route_rules(&rule_book, "unix:uid:1000", &input);
    assert!(
        flows
            .iter()
            .all(|f| !matches!(f.app, AppScope::Program { .. })),
        "{flows:?}"
    );
    assert!(report.conflicts.contains(
        &crate::rule_conflicts::RuleConflict::PathInOtherUsersProfile {
            rule_id: "r-other".into(),
        }
    ));
}

/// Resolvers of either family earn the port-53 permit, UDP then TCP each, and
/// the strict default names none.
#[test]
fn the_block_all_names_resolvers_of_both_families() {
    use nrr_platform_api::enforcement::{L4Proto, Verdict};
    let v4_dns = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let v6_dns: IpAddr = "2001:db8:53::1".parse().unwrap();
    let all = KillSwitchProtocols::ALL;
    let dns_permits = |allow: bool| -> Vec<(DstMatch, L4Proto)> {
        plan_fail_closed_block_all_with_dns(
            "S",
            &[],
            &[],
            &[],
            &[],
            &[],
            Ipv6Exemptions::default(),
            allow,
            &[v4_dns, v6_dns, "fe80::1".parse().unwrap()],
            all,
        )
        .into_iter()
        .filter(|f| f.verdict == Verdict::Permit && f.flow.dst_port == Some(53))
        .map(|f| (f.flow.dst, f.flow.protocol.expect("a protocol")))
        .collect()
    };
    assert_eq!(
        dns_permits(true),
        vec![
            (DstMatch::HostV4(Ipv4Addr::new(192, 0, 2, 53)), L4Proto::Udp),
            (DstMatch::HostV4(Ipv4Addr::new(192, 0, 2, 53)), L4Proto::Tcp),
            (
                DstMatch::HostV6("2001:db8:53::1".parse().unwrap()),
                L4Proto::Udp
            ),
            (
                DstMatch::HostV6("2001:db8:53::1".parse().unwrap()),
                L4Proto::Tcp
            ),
        ]
    );
    assert!(dns_permits(false).is_empty());
}

/// A WireGuard profile numbered `fd00::2` whose client routes only IPv4: the
/// address alone said "carries IPv6", AAAA for rule hosts went out, and the
/// route codegen had no next hop to send them by. The family rides the tunnel
/// only with a way out for it.
#[test]
fn a_tunnel_with_an_ipv6_address_but_no_ipv6_route_does_not_carry_the_family() {
    use nrr_platform_api::adapters::{AdapterInfo, IfOperStatus, InterfaceType};
    use nrr_platform_api::{RouteEntry, RouteTableRef};
    let link = |index: u32, v6: &str| AdapterInfo {
        index,
        adapter_name: format!("dev{index}"),
        description: String::new(),
        friendly_name: format!("link{index}"),
        mac: None,
        interface_type: InterfaceType::Ethernet,
        oper_status: IfOperStatus::Up,
        ipv4_addresses: Vec::new(),
        ipv6_addresses: vec![v6.parse().expect("v6")],
        gateways: Vec::new(),
    };
    let tunnel = link(9, "fd00::2");
    let adapters = vec![link(2, "2001:db8::10"), tunnel.clone()];
    let v4_only = vec![RouteEntry {
        destination: "0.0.0.0".parse().expect("v4"),
        prefix_length: 0,
        next_hop: "10.0.0.1".parse().expect("v4"),
        interface_index: 9,
        metric: 1,
        is_ours: false,
        table: RouteTableRef::Main,
    }];
    assert_eq!(
        Ipv6Guard::from_links(&adapters, Some(&tunnel), &v4_only),
        Ipv6Guard::FiltersOnly
    );
    let mut with_v6 = v4_only;
    with_v6.push(RouteEntry {
        destination: "::".parse().expect("v6"),
        prefix_length: 0,
        next_hop: "fe80::1".parse().expect("v6"),
        interface_index: 9,
        metric: 1,
        is_ours: false,
        table: RouteTableRef::Main,
    });
    assert_eq!(
        Ipv6Guard::from_links(&adapters, Some(&tunnel), &with_v6),
        Ipv6Guard::FiltersAndRoutes
    );
}

/// The tunnel's own transport must not meet the `/1` halves that send
/// everything into it: a kernel tunnel routed into itself is dead after the
/// next rekey. Each server leaves by the main link, also when a rule planned it
/// into the tunnel; with no default carried there is nothing to pin.
#[test]
fn the_tunnel_server_leaves_by_the_main_link_while_the_tunnel_carries_everything() {
    use nrr_platform_api::enforcement::{EgressRef, RouteTableRef};
    let server = v4(198, 51, 100, 9);
    let server_v6: IpAddr = "2001:db8::9".parse().expect("v6");
    let ruled_into_tunnel = RouteIntent {
        dst: DstMatch::HostV4(Ipv4Addr::new(198, 51, 100, 9)),
        egress: EgressRef::Secondary,
        metric: 1,
        table: RouteTableRef::Main,
    };
    let rb = book(Vec::new(), Vec::new());
    let mut routes = plan_routes(
        RouteBehaviorMode::PreferSecondaryWhenAvailable,
        &rb,
        true,
        &MapCache::default(),
        &crate::app_observation_lookup::MockAppObservationLookup::new(),
        &std::collections::HashSet::new(),
        FamilyScope::Both,
        crate::address_ownership::ZoneVsIpOrder::default(),
        &[],
    );
    routes.push(ruled_into_tunnel.clone());
    pin_tunnel_servers_to_primary(&[server, server_v6], FamilyScope::Both, &mut routes);
    let to = |ip: IpAddr| -> Vec<EgressRef> {
        let dst = match ip {
            IpAddr::V4(v) => DstMatch::HostV4(v),
            IpAddr::V6(v) => DstMatch::HostV6(v),
        };
        routes
            .iter()
            .filter(|r| r.dst == dst)
            .map(|r| r.egress.clone())
            .collect()
    };
    assert_eq!(to(server), vec![EgressRef::Primary]);
    assert_eq!(to(server_v6), vec![EgressRef::Primary]);

    let mut split = vec![ruled_into_tunnel.clone()];
    pin_tunnel_servers_to_primary(&[server], FamilyScope::Both, &mut split);
    assert_eq!(split, vec![ruled_into_tunnel]);
}
