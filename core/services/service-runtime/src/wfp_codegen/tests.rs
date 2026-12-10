use super::*;
use crate::app_observation_lookup::MockAppObservationLookup;
use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
use nrr_domain::canonical::{CanonicalAppMatch, CanonicalAppPattern, CanonicalRuleSet};
use nrr_domain::RuleId;
use nrr_platform_api::types::{WfpAction, WfpLayerKey};
use nrr_platform_api::{AppPathResolver, MockAppPathResolver, NoopAppPathResolver};
use std::path::PathBuf;

// ── Fixture helpers ─────────────────────────────────────────────────────

fn exact_ip_rule(id: &str, addr: Ipv4Addr) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(addr))),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn exact_fqdn_rule(id: &str, name: &str) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::ExactFqdn(name.into())),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn suffix_rule(id: &str, suffix: &str) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::SuffixDomain(suffix.into())),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn zone_rule(id: &str, zone: &str) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::Zone(zone.into())),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn app_rule(id: &str, process: &str, include_children: bool) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: None,
        app_match: Some(CanonicalAppMatch {
            pattern: CanonicalAppPattern::Exact(process.into()),
            include_child_processes: include_children,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn glob_app_rule(id: &str, glob: &str) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: None,
        app_match: Some(CanonicalAppMatch {
            pattern: CanonicalAppPattern::Glob(glob.into()),
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn disabled_rule(id: &str, addr: Ipv4Addr) -> CanonicalRule {
    let mut r = exact_ip_rule(id, addr);
    r.enabled = false;
    r
}

fn book(primary: Vec<CanonicalRule>, secondary: Vec<CanonicalRule>) -> CanonicalRuleBook {
    CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(primary),
        secondary: CanonicalRuleSet::from_rules(secondary),
    }
}

/// The filter side of the 26.08 case. It has to reach the same verdict as
/// the route side, or the address is routed one way and permitted the
/// other — which is how a destination ends up dead for every process.
#[test]
fn a_shared_address_gets_no_secondary_filter() {
    let shared = Ipv4Addr::new(203, 0, 113, 161);
    let only_theirs = Ipv4Addr::new(203, 0, 113, 150);
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("translate.search.example", vec![shared]);
    cache.set_ips("docs.search.example", vec![shared, only_theirs]);
    let rule_book = book(
        vec![suffix_rule("p1", "search.example")],
        vec![exact_fqdn_rule("s1", "docs.search.example")],
    );
    let out = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });

    // The main link's own suffix rule still covers the shared address.
    assert!(out
        .filters
        .iter()
        .any(|f| f.covers_v4(shared) && f.action == WfpAction::Permit));
    // The additional link's rule got its private address and not the shared one.
    assert!(
        !out.secondary_dest_ips.contains(&IpAddr::V4(shared)),
        "{:?}",
        out.secondary_dest_ips
    );
    assert!(out.secondary_dest_ips.contains(&IpAddr::V4(only_theirs)));
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            CodegenDiagnostic::AddressClaimedByPrimary { rule_id, ip, count }
                if rule_id == "s1" && *ip == shared && *count == 1
        )),
        "{:?}",
        out.diagnostics
    );
}

// ── ExactIp ─────────────────────────────────────────────────────────────

#[test]
fn exact_ip_rule_emits_single_filter_with_remote_ip() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![exact_ip_rule("r-1", Ipv4Addr::new(203, 0, 113, 5))],
        vec![],
    );
    let out = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(out.filters.len(), 1);
    let f = &out.filters[0];
    assert_eq!(f.action, WfpAction::Permit);
    assert_eq!(f.layer, WfpLayerKey::AleAuthConnectV4);
    assert!(f.covers_v4(Ipv4Addr::new(203, 0, 113, 5)));
    assert_eq!(f.user_sid.as_deref(), Some("S-1-5-21-A"));
    assert!(f.app_pattern.is_none());
    assert!(out.diagnostics.is_empty());
}

// ── ExactFqdn ───────────────────────────────────────────────────────────

#[test]
fn exact_fqdn_rule_fans_out_over_cached_ips() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips(
        "api.example.com",
        vec![
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(203, 0, 113, 2),
            Ipv4Addr::new(203, 0, 113, 3),
        ],
    );
    let rule_book = book(vec![exact_fqdn_rule("r-1", "api.example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // Packed by slot, so the ADDRESSES are the contract and their order is
    // not: `pack_v4` groups by a hash of the address, deliberately
    // independent of the order they arrived in.
    let mut ips: Vec<_> = out.filters.iter().flat_map(destination_ips).collect();
    ips.sort();
    assert_eq!(
        ips,
        vec![
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(203, 0, 113, 2),
            Ipv4Addr::new(203, 0, 113, 3),
        ]
    );
    assert!(out.diagnostics.is_empty());
}

// ── Behavioral-equivalence characterisation ──────────────────────────
// Ties the neutral behavioral-equivalence oracle
// (`nrr_platform_api::wfp_behavioral`) to the REAL codegen output: the
// current `generate_filters` is deterministic (re-apply = no churn, the
// idempotency the no-hash-gate design relies on) and the oracle accepts it as
// self-equivalent while still telling two different scenarios apart. It
// is checked against this oracle instead of literal weight/id assertions.
#[test]
fn codegen_output_is_deterministic_and_behaviorally_self_equivalent() {
    use nrr_platform_api::wfp_behavioral::{arbitration_order_preserved, behaviorally_equivalent};

    let cache = MockFqdnCacheLookup::new();
    cache.set_ips(
        "api.example.com",
        vec![Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(203, 0, 113, 2)],
    );
    // A mixed scenario: a primary ExactIp permit + a secondary ExactFqdn
    // fan-out — a multi-filter, multi-role output.
    let rule_book = book(
        vec![exact_ip_rule("p-1", Ipv4Addr::new(198, 51, 100, 7))],
        vec![exact_fqdn_rule("s-1", "api.example.com")],
    );
    // Hoisted so the closure below can borrow them (a returned `CodegenInput`
    // cannot reference temporaries created inside the closure).
    let app_obs = MockAppObservationLookup::new();
    let denylist = std::collections::HashSet::new();
    let input = || CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &app_obs,
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &denylist,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    };

    let first = generate_filters(input());
    let second = generate_filters(input());

    // Determinism = re-apply-no-churn: identical filters INCLUDING weight/id
    // (same build → same FNV-1a ids), so a re-apply is a WFP no-op.
    assert_eq!(
        first, second,
        "codegen must be deterministic (re-apply = no churn)"
    );
    // The oracle accepts the real output as self-equivalent (and preserves
    // its own arbitration order).
    assert!(behaviorally_equivalent(&first.filters, &second.filters));
    assert!(arbitration_order_preserved(&first.filters, &second.filters));

    // Teeth on real output: a DIFFERENT scenario is NOT equivalent.
    let other_book = book(
        vec![exact_ip_rule("p-1", Ipv4Addr::new(10, 0, 0, 9))],
        vec![],
    );
    let other = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &other_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(
        !behaviorally_equivalent(&first.filters, &other.filters),
        "the oracle must distinguish different enforcement"
    );
}

#[test]
fn exact_fqdn_rule_with_cold_cache_emits_diagnostic_no_filter() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(vec![exact_fqdn_rule("r-cold", "uncached.example")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(out.filters.is_empty());
    assert_eq!(
        out.diagnostics,
        vec![CodegenDiagnostic::HostnameUnresolved {
            rule_id: "r-cold".into(),
            hostname: "uncached.example".into()
        }]
    );
}

// ── SuffixDomain ────────────────────────────────────────────────────────

#[test]
fn suffix_domain_fans_out_over_cached_subdomains_and_their_ips() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("api.example.com", vec![Ipv4Addr::new(198, 51, 100, 1)]);
    cache.set_ips(
        "www.example.com",
        vec![
            Ipv4Addr::new(198, 51, 100, 2),
            Ipv4Addr::new(198, 51, 100, 22),
        ],
    );
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // 1 (api) + 2 (www) = 3 filters
    assert_eq!(out.filters.len(), 3);
    let ips: Vec<_> = out.filters.iter().flat_map(destination_ips).collect();
    assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
    assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))));
}

#[test]
fn suffix_domain_fan_out_includes_the_apex() {
    //  — `*.example.com` covers "example.com" itself, so the apex
    // must get a filter. Enforcement has to agree with the decision engine
    // here: a matched host with no filter is exactly the silent leak apex
    // coverage exists to close.
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("example.com", vec![Ipv4Addr::new(198, 51, 100, 9)]);
    cache.set_ips("www.example.com", vec![Ipv4Addr::new(198, 51, 100, 2)]);
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let ips: Vec<_> = out.filters.iter().flat_map(destination_ips).collect();
    assert!(
        ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        "apex IP: {ips:?}"
    );
    assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
}

#[test]
fn zone_fan_out_still_excludes_the_bare_zone_label() {
    // Zone semantics are untouched: a host literally named "test" is not a
    // member of the zone "test".
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("test", vec![Ipv4Addr::new(198, 51, 100, 9)]);
    cache.set_ips("a.test", vec![Ipv4Addr::new(198, 51, 100, 2)]);
    let rule_book = book(vec![zone_rule("r-zone", "test")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let ips: Vec<_> = out.filters.iter().flat_map(destination_ips).collect();
    assert_eq!(ips, vec![Ipv4Addr::new(198, 51, 100, 2)]);
}

#[test]
fn suffix_domain_with_only_a_cached_apex_still_emits_a_filter() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("example.com", vec![Ipv4Addr::new(198, 51, 100, 9)]);
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(out.filters.len(), 1);
    assert!(out.diagnostics.is_empty());
}

#[test]
fn suffix_domain_with_no_cached_subdomains_emits_diagnostic() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(out.filters.is_empty());
    assert_eq!(
        out.diagnostics,
        vec![CodegenDiagnostic::SuffixEmpty {
            rule_id: "r-suf".into(),
            suffix: "example.com".into()
        }]
    );
}

#[test]
fn suffix_domain_over_many_hosts_keeps_every_address_inside_one_band() {
    // 300 cached hosts — past the old 256-slot cap. Every host must get a
    // filter (nothing dropped), no truncation diagnostic, and every weight
    // must stay inside this rule's band so the next rule cannot collide.
    let cache = MockFqdnCacheLookup::new();
    let hosts = 300usize;
    for i in 0..hosts {
        cache.set_ips(
            &format!("h{i}.example.com"),
            vec![Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8)],
        );
    }
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // Packing is why this is now a coverage question rather than a count:
    // 300 hosts fold into a handful of chunk filters, and what must hold is
    // that not one address fell out along the way.
    let covered: std::collections::HashSet<IpAddr> =
        out.filters.iter().flat_map(destination_ips).collect();
    assert_eq!(covered.len(), hosts, "no host may lose its coverage");
    assert!(
        out.filters.len() < hosts,
        "the whole point of packing is fewer filters than addresses: {} vs {hosts}",
        out.filters.len()
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| matches!(d, CodegenDiagnostic::SuffixTruncated { .. })),
        "300 hosts are far below the backstop — no truncation, got {:?}",
        out.diagnostics
    );
    let band_top = BASE_PRIMARY + SLOTS_PER_RULE - 1;
    assert!(
        out.filters.iter().all(|f| f.weight <= band_top),
        "every weight must stay inside the first rule's band"
    );
    // Sharing the band's top slot used to be how 300 targets fitted into
    // 256 of them. Packed, a rule cannot run out: the chunk count is bounded
    // by the slot partition, far below the band, so no two filters are
    // forced onto one weight any more.
    let at_top = out.filters.iter().filter(|f| f.weight == band_top).count();
    assert_eq!(
        at_top, 0,
        "packing leaves room in the band — nothing should be clamped to its top"
    );
}

/// The reason the rule band was packed at all: four 0xEF bugchecks were
/// traced to the BFE host degrading over hours under thousands of standing
/// filters, and after the kill switch was packed the rule band was the
/// largest producer left — about 2000 filters of 2260 on the first measured
/// run. This pins the shape of the fix, not a particular number.
#[test]
fn a_wide_rule_costs_filters_by_slot_not_by_address() {
    let cache = MockFqdnCacheLookup::new();
    let hosts = 300usize;
    for i in 0..hosts {
        cache.set_ips(
            &format!("h{i}.example.com"),
            vec![Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 1)],
        );
    }
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });

    let covered: std::collections::HashSet<IpAddr> =
        out.filters.iter().flat_map(destination_ips).collect();
    assert_eq!(covered.len(), hosts, "every address stays covered");
    assert!(
        out.filters.len() <= nrr_platform_api::wfp_slotting::SLOT_COUNT as usize,
        "300 addresses must not cost 300 filters: got {}",
        out.filters.len()
    );

    // Recomputing the same rule book must produce the same filters, ids
    // included — a set that churns would reinstall the whole band on every
    // pass, which is the failure mode packing exists to avoid.
    let again = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let ids = |o: &CodegenOutput| -> Vec<u64> {
        let mut v: Vec<u64> = o.filters.iter().map(|f| f.id.raw).collect();
        v.sort_unstable();
        v
    };
    assert_eq!(ids(&out), ids(&again), "packing is content-addressed");
}

#[test]
fn suffix_domain_at_backstop_emits_truncated_diagnostic() {
    let cache = MockFqdnCacheLookup::new();
    for i in 0..SUFFIX_FANOUT_BACKSTOP {
        cache.set_ips(
            &format!("h{i}.example.com"),
            vec![Ipv4Addr::new(
                10,
                (i / 65536) as u8,
                (i / 256) as u8,
                (i % 256) as u8,
            )],
        );
    }
    let rule_book = book(vec![suffix_rule("r-suf", "example.com")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(
        out.diagnostics
            .contains(&CodegenDiagnostic::SuffixTruncated {
                rule_id: "r-suf".into(),
                suffix: "example.com".into(),
                cap: SUFFIX_FANOUT_BACKSTOP,
            }),
        "expected SuffixTruncated diagnostic when cached hosts >= backstop, got {:?}",
        out.diagnostics
    );
}

// ── Zone ────────────────────────────────────────────────────────────────

#[test]
fn zone_fans_out_over_cached_hosts_under_tld() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("ab.example", vec![Ipv4Addr::new(203, 0, 113, 136)]);
    cache.set_ips("cd.example", vec![Ipv4Addr::new(203, 0, 113, 137)]);
    let rule_book = book(vec![zone_rule("r-zone", "example")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(out.filters.len(), 2);
}

/// The pin set is what the leak guard holds to the tunnel: a stranger's name
/// under `.ru` answering with a private address must not put it there.
#[test]
fn a_public_zone_name_answering_a_private_address_is_not_pinned_to_the_tunnel() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips(
        "a1.attacker.ru",
        vec![Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(203, 0, 113, 7)],
    );
    cache.set_ips("git.corp.intra", vec![Ipv4Addr::new(10, 9, 9, 9)]);
    let rule_book = book(
        vec![],
        vec![zone_rule("r-ru", "ru"), zone_rule("r-intra", "intra")],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let pinned = &out.secondary_dest_ips;
    let has = |a: Ipv4Addr| pinned.contains(&IpAddr::V4(a));
    assert!(!has(Ipv4Addr::new(10, 1, 2, 3)), "{pinned:?}");
    assert!(has(Ipv4Addr::new(203, 0, 113, 7)), "{pinned:?}");
    assert!(has(Ipv4Addr::new(10, 9, 9, 9)), "{pinned:?}");
    // Said for what it is: nothing on the main link claims the address, so a
    // reader of the diagnostics must not be sent looking for a main rule.
    assert_eq!(
        out.diagnostics
            .iter()
            .filter(|d| matches!(d, CodegenDiagnostic::AddressClaimedByPrimary { .. }))
            .count(),
        0,
        "{:?}",
        out.diagnostics
    );
    assert!(
        out.diagnostics
            .contains(&CodegenDiagnostic::PrivateAddressKeptOutOfTunnel {
                rule_id: "r-ru".into(),
                ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                count: 1,
            }),
        "{:?}",
        out.diagnostics
    );
}

#[test]
fn zone_with_no_cached_hosts_emits_zone_empty_diagnostic() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(vec![zone_rule("r-zone", "ru")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(out.filters.is_empty());
    assert_eq!(
        out.diagnostics,
        vec![CodegenDiagnostic::ZoneEmpty {
            rule_id: "r-zone".into(),
            zone: "ru".into()
        }]
    );
}

// ── Application ─────────────────────────────────────────────────────────

#[test]
fn application_rule_emits_filter_with_app_pattern_and_no_remote_ip() {
    let cache = MockFqdnCacheLookup::new();
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);
    let rule_book = book(vec![app_rule("r-app", "chrome.exe", false)], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // The name resolves to one concrete path → one app-id filter carrying the
    // RESOLVED PATH (not the raw name) so `FwpmGetAppIdFromFileName0` can key
    // on it at apply time.
    assert_eq!(out.filters.len(), 1);
    let f = &out.filters[0];
    assert!(f.remote_ip.is_none() && f.remote_ip_set.is_empty());
    assert_eq!(f.app_pattern.as_deref(), Some(r"C:\Apps\chrome.exe"));
    assert_eq!(f.action, WfpAction::Permit);
}

#[test]
fn app_observed_ips_are_marked_only_for_a_resolved_secondary_route_rule() {
    // The mark tells the orchestrator "the per-app pair covers this IP, no
    // per-destination pin needed" — so it may only appear when the pair
    // can actually arm (secondary role, route rule, exe resolved).
    let cache = MockFqdnCacheLookup::new();
    let observed = Ipv4Addr::new(203, 0, 113, 7);
    let app_obs = MockAppObservationLookup::new();
    app_obs.set_ips("chrome.exe", vec![observed]);
    let denylist = std::collections::HashSet::new();
    let run = |rule_book: &CanonicalRuleBook, resolver: &dyn AppPathResolver| {
        generate_filters(CodegenInput {
            sid: "S",
            rule_book,
            fqdn_cache: &cache,
            app_observations: &app_obs,
            app_resolver: resolver,
            secondary_ip_denylist: &denylist,
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            families: crate::enforcement_planner::FamilyScope::V4Only,
            packet_blocks: true,
        })
    };
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);

    // Resolved secondary route rule → the observed IP is marked.
    let secondary = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    assert_eq!(
        run(&secondary, &resolver).app_observed_secondary_ips,
        vec![observed]
    );
    // An unresolved executable keeps destination evidence and has no app pair.
    assert!(run(&secondary, &NoopAppPathResolver)
        .app_observed_secondary_ips
        .is_empty());
    // Primary app rule → never marked (the per-dest kill-switch does not
    // protect primary destinations anyway).
    let primary = book(vec![app_rule("r-app", "chrome.exe", false)], vec![]);
    assert!(run(&primary, &resolver)
        .app_observed_secondary_ips
        .is_empty());
}

/// An application's observed destination must not become a user-wide permit.
/// The application-id permit is deliberately separate; a route-band filter
/// without `app_pattern` would let every process of the user use the address.
#[test]
fn observed_application_destination_does_not_create_user_wide_route_permit() {
    let cache = MockFqdnCacheLookup::new();
    let observed = Ipv4Addr::new(203, 0, 113, 42);
    let app_obs = MockAppObservationLookup::new();
    app_obs.set_ips("worker.exe", vec![observed]);
    let denylist = std::collections::HashSet::new();
    let resolver =
        MockAppPathResolver::new().with("worker.exe", vec![PathBuf::from(r"C:\Apps\worker.exe")]);

    let assert_no_wide_permit = |rule_book: CanonicalRuleBook| {
        let out = generate_filters(CodegenInput {
            sid: "S-1-5-21-A",
            rule_book: &rule_book,
            fqdn_cache: &cache,
            app_observations: &app_obs,
            app_resolver: &resolver,
            secondary_ip_denylist: &denylist,
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            families: crate::enforcement_planner::FamilyScope::V4Only,
            packet_blocks: true,
        });

        assert!(out.filters.iter().any(|filter| {
            filter.action == WfpAction::Permit
                && filter.app_pattern.as_deref() == Some(r"C:\Apps\worker.exe")
        }));
        assert!(!out
            .filters
            .iter()
            .any(|filter| filter.action == WfpAction::Permit
                && filter.app_pattern.is_none()
                && filter.covers_v4(observed)));
    };

    // Both route roles use the same app-observation path and must remain
    // process-scoped.
    assert_no_wide_permit(book(vec![], vec![app_rule("r-app", "worker.exe", false)]));
    assert_no_wide_permit(book(vec![app_rule("r-app", "worker.exe", false)], vec![]));
}

// ── Built-in VPN glob resolution ──────────────────────────────────────

#[test]
fn builtin_vpn_globs_resolve_to_concrete_paths_never_leaving_a_glob() {
    // A resolver that maps one built-in glob (`openvpn*`) to a real path and
    // knows nothing about the other built-ins.
    let cache = MockFqdnCacheLookup::new();
    let resolver = MockAppPathResolver::new()
        .with("openvpn.exe", vec![PathBuf::from(r"C:\Tools\openvpn.exe")]);
    // No app rules — we are exercising ONLY the built-in exempt resolution.
    let rule_book = book(vec![], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // `openvpn*` matched the seeded `openvpn.exe` → its concrete path surfaces.
    assert_eq!(
        out.vpn_default_exempt_paths,
        vec![r"C:\Tools\openvpn.exe".to_string()],
        "a resolvable built-in glob yields its on-disk path",
    );
    // No glob character ever survives into the exempt path set — that is the
    // whole point (a glob stamped into ALE_APP_ID is silently dropped at apply).
    assert!(
        out.vpn_default_exempt_paths
            .iter()
            .all(|p| !p.contains('*') && !p.contains('?')),
        "no glob may leave the resolver",
    );
}

#[test]
fn builtin_vpn_globs_unresolved_yield_empty_exempt_set() {
    // NoopAppPathResolver resolves every built-in glob to nothing.
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(vec![], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(
        out.vpn_default_exempt_paths.is_empty(),
        "unresolvable built-in globs contribute nothing (they never enforced anyway)",
    );
}

#[test]
fn builtin_vpn_exempt_paths_are_deduped_and_sorted() {
    // `openvpn.exe` is matched by BOTH `*vpn*` and `openvpn*`, so its path is
    // resolved twice across the built-in globs — the union must dedup it. A
    // second client resolves to an alphabetically-earlier path to prove sorting.
    let cache = MockFqdnCacheLookup::new();
    let resolver = MockAppPathResolver::from_seed([
        (
            "openvpn.exe".to_string(),
            vec![PathBuf::from(r"C:\Z\vpn.exe")],
        ),
        (
            "wireguard.exe".to_string(),
            vec![PathBuf::from(r"C:\A\wg.exe")],
        ),
    ]);
    let rule_book = book(vec![], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // Deduped (openvpn.exe seen via two globs) and sorted ascending.
    assert_eq!(
        out.vpn_default_exempt_paths,
        vec![r"C:\A\wg.exe".to_string(), r"C:\Z\vpn.exe".to_string()],
    );
}

#[test]
fn app_rule_with_unresolved_exe_emits_diagnostic_and_no_app_id_filter() {
    let cache = MockFqdnCacheLookup::new();
    // The resolver knows nothing → the name resolves to zero paths.
    let resolver = MockAppPathResolver::new();
    // …but the app HAS observed destinations, so the kill-switch evidence
    // still records them even though no address-wide WFP mirror is emitted.
    let app_obs = MockAppObservationLookup::new();
    app_obs.set_ips("chrome.exe", vec![Ipv4Addr::new(203, 0, 113, 7)]);
    let rule_book = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &app_obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // No ALE_APP_ID (app_pattern) filter — the WFP condition needs a real
    // path, which an unresolved name cannot supply.
    assert!(
        out.filters.iter().all(|f| f.app_pattern.is_none()),
        "an unresolved app emits no ALE_APP_ID filter"
    );
    // The observation remains destination evidence for the kill-switch, but
    // it must not become a user-wide WFP permit when the executable is
    // unresolved and no app-id guard can be installed.
    assert_eq!(
        out.secondary_dest_ips,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
    );
    assert_eq!(
        out.filters
            .iter()
            .filter(|f| f.remote_ip.is_some() || !f.remote_ip_set.is_empty())
            .count(),
        0
    );
    // And the diagnostic explains why the app-id filter is missing.
    assert!(out.diagnostics.contains(&CodegenDiagnostic::AppUnresolved {
        rule_id: "r-app".into(),
        app: "chrome.exe".into(),
    }));
}

#[test]
fn glob_app_rule_fans_out_one_app_id_filter_per_resolved_path() {
    let cache = MockFqdnCacheLookup::new();
    // A glob unions two distinct installs.
    let resolver = MockAppPathResolver::from_seed([
        (
            "disko.exe".to_string(),
            vec![PathBuf::from(r"C:\Y\disko.exe")],
        ),
        (
            "diskosync.exe".to_string(),
            vec![PathBuf::from(r"C:\Y\diskosync.exe")],
        ),
    ]);
    let rule_book = book(vec![], vec![glob_app_rule("r-g", "disko*.exe")]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // One ALE_APP_ID filter per resolved path.
    let app_id_filters: Vec<_> = out
        .filters
        .iter()
        .filter(|f| f.app_pattern.is_some())
        .collect();
    assert_eq!(app_id_filters.len(), 2);
    let patterns: Vec<String> = app_id_filters
        .iter()
        .filter_map(|f| f.app_pattern.clone())
        .collect();
    assert!(patterns.contains(&r"C:\Y\disko.exe".to_string()));
    assert!(patterns.contains(&r"C:\Y\diskosync.exe".to_string()));
    // Distinct weights (no collision) and distinct ids per path.
    assert_ne!(app_id_filters[0].weight, app_id_filters[1].weight);
    assert_ne!(app_id_filters[0].id.raw, app_id_filters[1].id.raw);
}

// ── Default route ───────────────────────────────────────────────────────

/// No rules, no filters: unmatched traffic follows the OS route table, and
/// leak protection is the kill-switch's business, not the rule codegen's.
#[test]
fn an_empty_book_emits_nothing_in_either_family() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(vec![], vec![]);
    for families in [
        crate::enforcement_planner::FamilyScope::V4Only,
        crate::enforcement_planner::FamilyScope::Both,
    ] {
        let out = generate_filters(CodegenInput {
            sid: "S",
            rule_book: &rule_book,
            fqdn_cache: &cache,
            app_observations: &MockAppObservationLookup::new(),
            app_resolver: &NoopAppPathResolver,
            secondary_ip_denylist: &std::collections::HashSet::new(),
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            families,
            packet_blocks: true,
        });
        assert!(out.filters.is_empty(), "{families:?}");
        assert!(out.diagnostics.is_empty(), "{families:?}");
    }
}

// ── Disabled rules ──────────────────────────────────────────────────────

#[test]
fn disabled_rule_is_skipped_with_diagnostic() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![disabled_rule("r-off", Ipv4Addr::new(198, 51, 100, 1))],
        vec![],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(out.filters.is_empty());
    assert_eq!(
        out.diagnostics,
        vec![CodegenDiagnostic::SkippedDisabled {
            rule_id: "r-off".into()
        }]
    );
}

// ── Determinism / weights ───────────────────────────────────────────────

#[test]
fn repeated_generation_produces_identical_filter_ids() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("a.test", vec![Ipv4Addr::new(198, 51, 100, 1)]);
    let rule_book = book(
        vec![
            exact_fqdn_rule("r-1", "a.test"),
            exact_ip_rule("r-2", Ipv4Addr::new(198, 51, 100, 2)),
        ],
        vec![app_rule("r-3", "chrome.exe", false)],
    );
    let ids = |out: &CodegenOutput| -> Vec<u64> { out.filters.iter().map(|f| f.id.raw).collect() };
    let a = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let b = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(ids(&a), ids(&b));
}

#[test]
fn a_rule_position_past_the_band_shares_the_last_slot_instead_of_leaving_the_band() {
    // Nothing upstream caps `pos`, and a band holds 4096 rules. Before the
    // clamp the 8192nd primary rule landed on the kill-switch permit band —
    // a user rule silently outranking the guard.
    let band_top = BASE_PRIMARY + BAND_WIDTH;
    assert!(rule_weight(BASE_PRIMARY, MAX_RULE_SLOT, SLOTS_PER_RULE - 1) < band_top);
    assert!(rule_weight(BASE_PRIMARY, u64::from(u32::MAX), 0) < band_top);
    assert_eq!(
        rule_weight(BASE_PRIMARY, MAX_RULE_SLOT + 5, 0),
        rule_weight(BASE_PRIMARY, MAX_RULE_SLOT, 0),
        "positions past the cap share the last slot deterministically"
    );
    // A fan-out index cannot climb into the next rule's slot either.
    assert_eq!(
        rule_weight(BASE_PRIMARY, 0, SLOTS_PER_RULE + 10),
        rule_weight(BASE_PRIMARY, 0, SLOTS_PER_RULE - 1)
    );
}

#[test]
fn primary_filters_outrank_secondary_filters_by_weight() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![exact_ip_rule("r-p", Ipv4Addr::new(198, 51, 100, 1))],
        vec![exact_ip_rule("r-s", Ipv4Addr::new(198, 51, 100, 2))],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let primary_weight = out
        .filters
        .iter()
        .find(|f| f.covers_v4(Ipv4Addr::new(198, 51, 100, 1)))
        .unwrap()
        .weight;
    let secondary_weight = out
        .filters
        .iter()
        .find(|f| f.covers_v4(Ipv4Addr::new(198, 51, 100, 2)))
        .unwrap()
        .weight;
    assert!(
        primary_weight > secondary_weight,
        "primary {primary_weight:#x} must outrank secondary {secondary_weight:#x}"
    );
}

#[test]
fn per_sid_user_sid_stamped_on_every_filter() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![exact_ip_rule("r-1", Ipv4Addr::new(198, 51, 100, 1))],
        vec![exact_ip_rule("r-2", Ipv4Addr::new(198, 51, 100, 2))],
    );
    let out = generate_filters(CodegenInput {
        sid: "S-1-5-21-XYZ",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    for f in &out.filters {
        assert_eq!(f.user_sid.as_deref(), Some("S-1-5-21-XYZ"));
    }
}

#[test]
fn different_sids_produce_different_filter_ids() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![exact_ip_rule("r-1", Ipv4Addr::new(198, 51, 100, 1))],
        vec![],
    );
    let a = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let b = generate_filters(CodegenInput {
        sid: "S-1-5-21-B",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_ne!(a.filters[0].id.raw, b.filters[0].id.raw);
}

#[test]
fn primary_and_secondary_rule_with_same_id_produce_different_filter_ids() {
    let cache = MockFqdnCacheLookup::new();
    // Same id "r-1" in both lists is legal — they're separate
    // namespaces per role. Filter ids must still differ.
    let rule_book = book(
        vec![exact_ip_rule("r-1", Ipv4Addr::new(198, 51, 100, 1))],
        vec![exact_ip_rule("r-1", Ipv4Addr::new(198, 51, 100, 2))],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let ids: Vec<u64> = out.filters.iter().map(|f| f.id.raw).collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
}

#[test]
fn fanout_idx_keeps_filter_ids_unique_for_multi_ip_hostname() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips(
        "x.test",
        vec![
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 12),
            Ipv4Addr::new(198, 51, 100, 13),
        ],
    );
    let rule_book = book(vec![exact_fqdn_rule("r-1", "x.test")], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let ids: std::collections::HashSet<u64> = out.filters.iter().map(|f| f.id.raw).collect();
    assert_eq!(ids.len(), 3, "fan-out per IP must yield distinct ids");
}

#[test]
fn no_rule_no_strict_mode_yields_empty_output() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(vec![], vec![]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(out.is_empty());
    assert!(out.diagnostics.is_empty());
}

// ── secondary_dest_ips (kill-switch) ────────────────────

#[test]
fn secondary_dest_ips_collects_only_secondary_rule_ips() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![exact_ip_rule("r-p", Ipv4Addr::new(10, 0, 0, 1))],
        vec![exact_ip_rule("r-s", Ipv4Addr::new(203, 0, 113, 9))],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(
        out.secondary_dest_ips,
        vec![Ipv4Addr::new(203, 0, 113, 9)],
        "only the secondary rule's IP is protected; the primary rule's is excluded"
    );
}

#[test]
fn secondary_dest_ips_dedupes_across_rules_and_fanout() {
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("a.test", vec![Ipv4Addr::new(198, 51, 100, 5)]);
    cache.set_ips("b.test", vec![Ipv4Addr::new(198, 51, 100, 5)]); // same IP
    let rule_book = book(
        vec![],
        vec![
            exact_fqdn_rule("r-1", "a.test"),
            exact_fqdn_rule("r-2", "b.test"),
            exact_ip_rule("r-3", Ipv4Addr::new(198, 51, 100, 5)), // same IP again
        ],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(
        out.secondary_dest_ips,
        vec![Ipv4Addr::new(198, 51, 100, 5)],
        "the same resolved IP across three secondary rules collapses to one"
    );
}

/// The failure this prevents, seen on a live machine: an application on the
/// additional link had once connected to the address of a site the user had
/// explicitly routed over the MAIN link. The address entered the
/// kill-switch set, and the site went dead in every browser on the machine.
/// Two of the user's own rules pointed one address in opposite directions,
/// and the outcome was neither — it was a block.
#[test]
fn an_app_rule_does_not_take_over_an_address_a_main_route_rule_names() {
    let shared = Ipv4Addr::new(203, 0, 113, 68);
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("blog.example", vec![shared]);
    let observations = MockAppObservationLookup::new();
    observations.set_ips("helper.exe", vec![shared]);
    let resolver =
        MockAppPathResolver::new().with("helper.exe", vec![PathBuf::from(r"C:\Apps\helper.exe")]);

    let rule_book = book(
        vec![exact_fqdn_rule("r-main", "blog.example")],
        vec![app_rule("r-app", "helper.exe", false)],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &observations,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });

    assert!(
            !out.secondary_dest_ips.contains(&IpAddr::V4(shared)),
            "the app rule took over an address the main-route rule names; the kill-switch would then block it for every process",
        );
    assert!(
        out.primary_dest_ips.contains(&IpAddr::V4(shared)),
        "the main-route rule keeps the address it named",
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            CodegenDiagnostic::AppDestinationClaimedByPrimary { ip, .. } if *ip == shared
        )),
        "the conflict must be reported, not silently resolved",
    );
    // The per-process filter is untouched: the app is still routed over the
    // additional link for everything else it talks to.
    assert!(
        out.filters.iter().any(|f| f.app_pattern.is_some()),
        "the app rule itself still enforces",
    );
}

/// "Never observed" sends the user off to run the application. When every
/// address it WAS seen using went to a main-link rule, that advice is wrong
/// and the refusals above already carry the real reason.
#[test]
fn an_app_whose_every_address_was_claimed_is_not_reported_as_unobserved() {
    let shared = Ipv4Addr::new(203, 0, 113, 68);
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("blog.example", vec![shared]);
    let observations = MockAppObservationLookup::new();
    observations.set_ips("helper.exe", vec![shared]);
    let resolver =
        MockAppPathResolver::new().with("helper.exe", vec![PathBuf::from(r"C:\Apps\helper.exe")]);
    let rule_book = book(
        vec![exact_fqdn_rule("r-main", "blog.example")],
        vec![app_rule("r-app", "helper.exe", false)],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &observations,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, CodegenDiagnostic::AppDestinationClaimedByPrimary { .. })),
        "the real reason is reported",
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| matches!(d, CodegenDiagnostic::AppUnobserved { .. })),
        "and the misleading one is not: the process WAS seen",
    );
}

fn claimed_app_codegen(resolver: &MockAppPathResolver) -> CodegenOutput {
    let shared = Ipv4Addr::new(203, 0, 113, 68);
    let cache = MockFqdnCacheLookup::new();
    cache.set_ips("blog.example", vec![shared]);
    let observations = MockAppObservationLookup::new();
    observations.set_ips("helper.exe", vec![shared]);
    let rule_book = book(
        vec![exact_fqdn_rule("r-main", "blog.example")],
        vec![app_rule("r-app", "helper.exe", false)],
    );
    generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &observations,
        app_resolver: resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    })
}

/// The program is installed and was seen, yet the rule moves none of its
/// traffic: the user must hear "found, not working, and why", never "not found".
#[test]
fn a_found_program_whose_every_address_went_to_address_rules_reads_as_not_carried() {
    let resolver =
        MockAppPathResolver::new().with("helper.exe", vec![PathBuf::from(r"C:\Apps\helper.exe")]);
    let out = claimed_app_codegen(&resolver);
    assert!(
        out.diagnostics
            .contains(&CodegenDiagnostic::AppTrafficTakenElsewhere {
                rule_id: "r-app".into(),
                app: "helper.exe".into(),
                reason: crate::address_ownership::AppTrafficElsewhere::NamedByAddressRules,
            }),
        "{:?}",
        out.diagnostics
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| matches!(d, CodegenDiagnostic::AppUnresolved { .. })),
        "the program was found",
    );
}

/// A program not on this machine stays "not found", whatever its old
/// observations say.
#[test]
fn a_missing_program_with_claimed_addresses_still_reads_as_not_found() {
    let out = claimed_app_codegen(&MockAppPathResolver::new());
    assert!(out
        .diagnostics
        .iter()
        .any(|d| matches!(d, CodegenDiagnostic::AppUnresolved { .. })));
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| matches!(d, CodegenDiagnostic::AppTrafficTakenElsewhere { .. })),
        "{:?}",
        out.diagnostics
    );
}

/// The mirror case: an address NO main-route rule names is taken over as
/// before. The guard must not turn into "app rules never route anything".
#[test]
fn an_app_rule_still_claims_addresses_nobody_else_named() {
    let only_app = Ipv4Addr::new(203, 0, 113, 9);
    let cache = MockFqdnCacheLookup::new();
    let observations = MockAppObservationLookup::new();
    observations.set_ips("helper.exe", vec![only_app]);
    let resolver =
        MockAppPathResolver::new().with("helper.exe", vec![PathBuf::from(r"C:\Apps\helper.exe")]);

    let rule_book = book(Vec::new(), vec![app_rule("r-app", "helper.exe", false)]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &observations,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });

    assert!(out.secondary_dest_ips.contains(&IpAddr::V4(only_app)));
}

#[test]
fn secondary_dest_ips_skips_app_match_rules() {
    let cache = MockFqdnCacheLookup::new();
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);
    let rule_book = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // The resolved app-id filter carries an `app_pattern` but no `remote_ip`,
    // so it contributes nothing to the kill-switch's protected dest set.
    assert!(
        out.filters.iter().any(|f| f.app_pattern.is_some()),
        "the resolved app-id filter is emitted"
    );
    assert!(
        out.secondary_dest_ips.is_empty(),
        "an UNOBSERVED app rule has no IP destination to protect yet"
    );
}

#[test]
fn app_rule_routes_observed_ips_as_secondary_dest() {
    let cache = MockFqdnCacheLookup::new();
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);
    let app_obs = MockAppObservationLookup::new();
    app_obs.set_ips(
        "chrome.exe",
        vec![Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)],
    );
    let rule_book = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &app_obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // The app's observed IPs remain secondary destinations the kill-switch
    // protects — same evidence as a domain rule's resolved IPs, without a
    // user-wide WFP permit.
    assert_eq!(
        out.secondary_dest_ips,
        vec![Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)]
    );
    // The destinations remain in the kill-switch evidence set, while no
    // address-wide permit is emitted for every process of the user.
    assert_eq!(
        out.filters
            .iter()
            .filter(|f| f.remote_ip.is_some() || !f.remote_ip_set.is_empty())
            .count(),
        0
    );
    assert!(!out.filters.iter().any(|f| {
        f.action == WfpAction::Permit
            && f.app_pattern.is_none()
            && (f.covers_v4(Ipv4Addr::new(203, 0, 113, 7))
                || f.covers_v4(Ipv4Addr::new(203, 0, 113, 8)))
    }));
}

/// A shared address the shared-address policy declined for the tunnel is
/// declined for the program's filters too: the route already leaves it on the
/// main link, and a `/32` permit beside it would answer the same question the
/// other way.
#[test]
fn a_declined_shared_address_gets_no_program_permit() {
    let cache = MockFqdnCacheLookup::new();
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);
    let app_obs = MockAppObservationLookup::new();
    let shared = Ipv4Addr::new(203, 0, 113, 7);
    let own = Ipv4Addr::new(203, 0, 113, 8);
    app_obs.set_ips("chrome.exe", vec![shared, own]);
    let rule_book = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    let declined: std::collections::HashSet<Ipv4Addr> = [shared].into_iter().collect();
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &app_obs,
        app_resolver: &resolver,
        secondary_ip_denylist: &declined,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert_eq!(out.secondary_dest_ips, vec![own]);
    assert!(
        !out.filters.iter().any(|f| f.covers_v4(shared)),
        "the declined address kept a permit"
    );
}

#[test]
fn secondary_app_patterns_collects_secondary_route_apps() {
    let cache = MockFqdnCacheLookup::new();
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);
    // An UNOBSERVED secondary app rule still emits the per-process app-id
    // Permit (for each resolved path), so its RESOLVED PATH is collected for
    // the per-app kill-switch regardless of whether any destination has been
    // observed yet.
    let rule_book = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // The resolved path — not the raw name — is what the per-app kill-switch
    // pins, so `secondary_app_patterns` now carries it.
    assert_eq!(
        out.secondary_app_patterns,
        vec![r"C:\Apps\chrome.exe".to_string()]
    );
}

#[test]
fn secondary_app_patterns_excludes_primary_and_block_apps() {
    let cache = MockFqdnCacheLookup::new();
    let resolver = MockAppPathResolver::from_seed([
        (
            "primary.exe".to_string(),
            vec![PathBuf::from(r"C:\Apps\primary.exe")],
        ),
        (
            "secondary.exe".to_string(),
            vec![PathBuf::from(r"C:\Apps\secondary.exe")],
        ),
        (
            "evil.exe".to_string(),
            vec![PathBuf::from(r"C:\Apps\evil.exe")],
        ),
    ]);
    let mut blocked_app = app_rule("r-block-app", "evil.exe", false);
    blocked_app.action = nrr_domain::RuleAction::Block;
    let rule_book = book(
        vec![app_rule("r-prim", "primary.exe", false)],
        vec![app_rule("r-sec", "secondary.exe", false), blocked_app],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // Only the secondary ROUTE app is protected: the primary app uses the
    // primary NIC (never killed), and the block app is being dropped, not
    // routed via the secondary adapter. The pattern carried is the RESOLVED PATH.
    assert_eq!(
        out.secondary_app_patterns,
        vec![r"C:\Apps\secondary.exe".to_string()]
    );
}

// ── Block action ─────────────────────────────────────────────────────────

fn block_exact_ip_rule(id: &str, addr: Ipv4Addr) -> CanonicalRule {
    let mut r = exact_ip_rule(id, addr);
    r.action = nrr_domain::RuleAction::Block;
    r
}

#[test]
fn block_rule_emits_ale_and_packet_block_at_block_band() {
    let cache = MockFqdnCacheLookup::new();
    let addr = Ipv4Addr::new(203, 0, 113, 5);
    // Block rule lives in the secondary set — membership is irrelevant.
    let rule_book = book(vec![], vec![block_exact_ip_rule("r-1", addr)]);
    let out = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // Exactly two filters: an ALE-layer block and a packet-layer mirror.
    assert_eq!(out.filters.len(), 2);
    assert!(out.filters.iter().all(|f| f.action == WfpAction::Block));
    assert!(out.filters.iter().all(|f| f.covers_v4(addr)));
    let ale = out
        .filters
        .iter()
        .find(|f| f.layer == WfpLayerKey::AleAuthConnectV4)
        .expect("ALE block");
    let pkt = out
        .filters
        .iter()
        .find(|f| f.layer == WfpLayerKey::OutboundIpPacketV4)
        .expect("packet-layer block (ICMP parity)");
    // Block band beats the kill-switch permit band (0x0040_0000).
    assert!(
        ale.weight >= BASE_BLOCK,
        "block must use the BASE_BLOCK band"
    );
    // ALE block is SID-scoped; packet layer has no ALE_USER_ID → system-wide.
    assert_eq!(ale.user_sid.as_deref(), Some("S-1-5-21-A"));
    assert!(pkt.user_sid.is_none());
    assert_ne!(
        ale.id, pkt.id,
        "block filter ids must be distinct per layer"
    );
}

#[test]
fn block_rule_ip_is_excluded_from_secondary_dest_ips() {
    let cache = MockFqdnCacheLookup::new();
    let routed = Ipv4Addr::new(203, 0, 113, 9);
    let blocked = Ipv4Addr::new(203, 0, 113, 5);
    let rule_book = book(
        vec![],
        vec![
            exact_ip_rule("r-route", routed),
            block_exact_ip_rule("r-block", blocked),
        ],
    );
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    // Only the routed (Permit) destination is protected by the kill-switch;
    // a dropped destination must never be handed to it.
    assert_eq!(out.secondary_dest_ips, vec![routed]);
    assert!(!out.secondary_dest_ips.contains(&IpAddr::V4(blocked)));
}

#[test]
fn block_filter_ids_are_deterministic_across_reapply() {
    let cache = MockFqdnCacheLookup::new();
    let rule_book = book(
        vec![],
        vec![block_exact_ip_rule("r-1", Ipv4Addr::new(203, 0, 113, 5))],
    );
    let mk = || {
        generate_filters(CodegenInput {
            sid: "S",
            rule_book: &rule_book,
            fqdn_cache: &cache,
            app_observations: &MockAppObservationLookup::new(),
            app_resolver: &NoopAppPathResolver,
            secondary_ip_denylist: &std::collections::HashSet::new(),
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            families: crate::enforcement_planner::FamilyScope::V4Only,
            packet_blocks: true,
        })
    };
    let a = mk();
    let b = mk();
    assert_eq!(a.filters, b.filters);
}

/// The setting reaches ENFORCEMENT, not just explain.
///
/// A zone on the main link and an exact-address rule on the additional one
/// name the same address. The rule model's default is that the exact
/// address wins; the filter codegen used to hand it to the main link no
/// matter what the user had chosen, because a literal address went into its
/// side of the arbiter unconditionally.
#[test]
fn the_zone_priority_setting_changes_which_link_the_filters_pin() {
    use crate::address_ownership::{AddressOwnership, Link, ZoneVsIpOrder};

    let ip = std::net::Ipv4Addr::new(203, 0, 113, 7);
    let cache = crate::fqdn_cache_lookup::MockFqdnCacheLookup::new();
    cache.set_ips("shop.example.com", vec![ip]);

    let book = book(vec![zone_rule("p1", "com")], vec![exact_ip_rule("s1", ip)]);

    let default_order = AddressOwnership::resolve_with_order(
        &book,
        &cache,
        ZoneVsIpOrder::from_zone_priority_over_ip(false),
    );
    assert_eq!(
        default_order.owner_of(IpAddr::V4(ip)),
        Some(Link::Additional)
    );

    let zone_first = AddressOwnership::resolve_with_order(
        &book,
        &cache,
        ZoneVsIpOrder::from_zone_priority_over_ip(true),
    );
    assert_eq!(zone_first.owner_of(IpAddr::V4(ip)), Some(Link::Main));
}

fn app_and_address_rule(id: &str, addr: Ipv4Addr, action: nrr_domain::RuleAction) -> CanonicalRule {
    let mut r = exact_ip_rule(id, addr);
    r.app_match = app_rule(id, "chrome.exe", false).app_match;
    r.action = action;
    r
}

/// Enforcing only the address half would apply the rule to every process, so
/// the rule emits nothing at all — and says why.
#[test]
fn an_app_and_address_rule_is_skipped_whole_for_either_action() {
    use nrr_domain::rule_shape::UnsupportedShapeReason;
    let combined_ip = Ipv4Addr::new(192, 0, 2, 50);
    let plain_ip = Ipv4Addr::new(192, 0, 2, 51);
    let cache = MockFqdnCacheLookup::new();
    let resolver =
        MockAppPathResolver::new().with("chrome.exe", vec![PathBuf::from(r"C:\Apps\chrome.exe")]);
    let app_obs = MockAppObservationLookup::new();
    app_obs.set_ips("chrome.exe", vec![combined_ip]);
    for (action, reason) in [
        (
            nrr_domain::RuleAction::Route,
            UnsupportedShapeReason::AppScopedDestinationRoute,
        ),
        (
            nrr_domain::RuleAction::Block,
            UnsupportedShapeReason::AppScopedDestinationBlock,
        ),
    ] {
        let rule_book = book(
            vec![exact_ip_rule("p-plain", plain_ip)],
            vec![app_and_address_rule("s-combined", combined_ip, action)],
        );
        let out = generate_filters(CodegenInput {
            sid: "S",
            rule_book: &rule_book,
            fqdn_cache: &cache,
            app_observations: &app_obs,
            app_resolver: &resolver,
            secondary_ip_denylist: &std::collections::HashSet::new(),
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            families: crate::enforcement_planner::FamilyScope::V4Only,
            packet_blocks: true,
        });
        assert!(
            out.filters.iter().all(|f| f.app_pattern.is_none()
                && destination_ips(f).all(|ip| ip != IpAddr::V4(combined_ip))),
            "{action:?}: no filter of any kind for the combined rule: {:?}",
            out.filters
        );
        assert!(
            out.filters
                .iter()
                .any(|f| destination_ips(f).any(|ip| ip == IpAddr::V4(plain_ip))),
            "{action:?}: the other rule is untouched"
        );
        assert!(out.secondary_dest_ips.is_empty() && out.secondary_app_patterns.is_empty());
        assert!(out
            .diagnostics
            .contains(&CodegenDiagnostic::UnsupportedRuleShape {
                rule_id: "s-combined".into(),
                reason,
            }));
    }
}

/// A capability alone never makes a shape the emitters do not implement pass.
#[test]
fn no_capability_set_unlocks_an_unimplemented_shape() {
    use nrr_platform_api::enforcement::AppMatchMechanism;
    // Networks are emitted on every platform; the application-scoped shapes
    // are not, whatever a platform could hold.
    let implemented = RuleShapeSupport {
        network_destination: true,
        ..RuleShapeSupport::NONE
    };
    let everything = EnforcementCapabilities {
        per_user_routing: true,
        per_app_routing_true: true,
        per_app_block_leakproof: true,
        per_user_all_protocol_scoping: true,
        app_match: AppMatchMechanism::WfpAppId,
        app_path_rules: true,
        app_path_scripts: true,
        standing_filter_alarm: None,
    };
    for caps in [
        everything,
        EnforcementCapabilities::windows(),
        EnforcementCapabilities::linux_mvp(),
        EnforcementCapabilities::macos_mvp(),
    ] {
        assert_eq!(rule_shape_support(&caps), implemented);
    }
    assert_eq!(current_rule_shape_support(), implemented);
}

// ── Rules by path ────────────────────────────────────────────────────────

/// A folder rule, a program inside it and one beside it, spelled for the
/// host: the protection judges a path in the host's own spelling.
fn host_paths() -> (&'static str, PathBuf, PathBuf, &'static str) {
    if cfg!(windows) {
        (
            r"C:\Apps\Tool\*",
            PathBuf::from(r"C:\Apps\Tool\tool.exe"),
            PathBuf::from(r"C:\Apps\Tool\v2\helper.exe"),
            r"C:\Windows\System32",
        )
    } else {
        (
            "/opt/tool/*",
            PathBuf::from("/opt/tool/tool"),
            PathBuf::from("/opt/tool/v2/helper"),
            "/usr/bin",
        )
    }
}

fn host_path(text: &str) -> nrr_platform_api::app_folders::AppPath {
    nrr_platform_api::app_folders::AppPath::parse(
        text,
        nrr_domain::rules_file::HostPlatform::compiled().path_style(),
    )
    .expect("a path")
}

fn path_rule(id: &str, text: &str, action: nrr_domain::RuleAction) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: None,
        app_match: Some(CanonicalAppMatch {
            pattern: CanonicalAppPattern::Path(Box::new(host_path(text))),
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action,
        origin: None,
    }
}

fn found_at(
    place: nrr_platform_api::app_folders::AppPath,
    programs: Vec<PathBuf>,
    over_cap: bool,
) -> nrr_platform_api::app_folders::PathPrograms {
    nrr_platform_api::app_folders::PathPrograms {
        outcome: nrr_platform_api::app_folders::PathOutcome::Found,
        place: Some(place),
        programs,
        over_cap,
    }
}

fn path_codegen(
    sid: &str,
    rule_book: &CanonicalRuleBook,
    resolver: &dyn AppPathResolver,
) -> CodegenOutput {
    let cache = MockFqdnCacheLookup::new();
    let app_obs = MockAppObservationLookup::new();
    generate_filters(CodegenInput {
        sid,
        rule_book,
        fqdn_cache: &cache,
        app_observations: &app_obs,
        app_resolver: resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: false,
    })
}

/// One filter per program the owner's folder holds, each scoped to the
/// owner, all at one weight; another user's pass over the same rule text
/// gets nothing from this owner's folder.
#[test]
fn a_folder_rule_emits_one_owner_scoped_filter_per_program() {
    let (rule_text, inside, deeper, _) = host_paths();
    let rule = host_path(rule_text);
    let resolver = MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "S-1-5-21-A",
        found_at(rule.clone(), vec![inside.clone(), deeper.clone()], false),
    );
    let rule_book = book(
        vec![],
        vec![path_rule("r-dir", rule_text, nrr_domain::RuleAction::Route)],
    );
    let out = path_codegen("S-1-5-21-A", &rule_book, &resolver);
    let app_filters: Vec<&WfpFilterSpec> = out
        .filters
        .iter()
        .filter(|f| f.app_pattern.is_some())
        .collect();
    assert_eq!(app_filters.len(), 2, "{:?}", out.filters);
    assert!(app_filters
        .iter()
        .all(|f| f.user_sid.as_deref() == Some("S-1-5-21-A")));
    assert!(app_filters.windows(2).all(|w| w[0].weight == w[1].weight));
    assert_eq!(
        out.secondary_app_patterns,
        vec![
            inside.to_string_lossy().into_owned(),
            deeper.to_string_lossy().into_owned()
        ]
    );

    let other = path_codegen("S-1-5-21-B", &rule_book, &resolver);
    assert!(other.filters.iter().all(|f| f.app_pattern.is_none()));
    assert!(other
        .diagnostics
        .contains(&CodegenDiagnostic::AppUnresolved {
            rule_id: "r-dir".into(),
            app: rule.as_str().into(),
        }));
}

/// A folder larger than one rule covers says so on the Overlaps screen
/// instead of reading as complete.
#[test]
fn a_folder_larger_than_the_cap_is_reported_as_a_conflict() {
    let (rule_text, inside, _, _) = host_paths();
    let rule = host_path(rule_text);
    let resolver = MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "*",
        found_at(rule.clone(), vec![inside], true),
    );
    let rule_book = book(
        vec![path_rule("r-big", rule_text, nrr_domain::RuleAction::Route)],
        vec![],
    );
    let out = path_codegen("S-1-5-21-A", &rule_book, &resolver);
    let over = out
        .diagnostics
        .iter()
        .find(|d| matches!(d, CodegenDiagnostic::AppFolderOverCap { .. }))
        .expect("over cap");
    assert_eq!(
        over.rule_conflict(),
        Some(crate::rule_conflicts::RuleConflict::FolderOverCap {
            rule_id: "r-big".into(),
            covered: 1,
        })
    );
    let dtos = crate::app_enforcement_status::rule_conflicts_from(&out.diagnostics, &rule_book);
    assert_eq!(
        dtos.iter().map(|d| d.kind).collect::<Vec<_>>(),
        [nrr_shared::ipc_payloads::RuleConflictKind::FolderOverCap]
    );
    assert_eq!(dtos[0].count, 1);
    assert_eq!(dtos[0].rule_value, rule.as_str());
}

/// A rules file line on another user's folder applies nothing, and the
/// Overlaps screen says why instead of the rule reading as applied.
#[test]
fn a_folder_in_another_users_profile_is_reported_as_not_applied() {
    let (rule_text, _, _, _) = host_paths();
    let rule = host_path(rule_text);
    let resolver = MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "*",
        nrr_platform_api::app_folders::PathPrograms {
            outcome: nrr_platform_api::app_folders::PathOutcome::OtherUsersFolder,
            place: None,
            programs: Vec::new(),
            over_cap: false,
        },
    );
    let rule_book = book(
        vec![path_rule(
            "r-other",
            rule_text,
            nrr_domain::RuleAction::Route,
        )],
        vec![],
    );
    let out = path_codegen("S-1-5-21-A", &rule_book, &resolver);
    assert!(out.filters.iter().all(|f| f.app_pattern.is_none()));
    assert!(out
        .diagnostics
        .contains(&CodegenDiagnostic::PathInOtherUsersProfile {
            rule_id: "r-other".into(),
        }));
    let dtos = crate::app_enforcement_status::rule_conflicts_from(&out.diagnostics, &rule_book);
    assert_eq!(
        dtos.iter().map(|d| d.kind).collect::<Vec<_>>(),
        [nrr_shared::ipc_payloads::RuleConflictKind::OtherUsersFolder]
    );
    assert_eq!(dtos[0].rule_value, rule.as_str());
}

/// The rules file names a harmless folder; the disk says it leads into a
/// system one. The deny applies nothing and the Overlaps screen says why.
#[test]
fn a_deny_of_a_folder_that_really_is_a_system_folder_emits_nothing() {
    let (rule_text, _, _, system) = host_paths();
    let rule = host_path(rule_text);
    let real = rule.on_disk(system, true).expect("real");
    let resolver = MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "*",
        found_at(real, vec![PathBuf::from(system).join("curl")], false),
    );
    let rule_book = book(
        vec![path_rule(
            "r-deny",
            rule_text,
            nrr_domain::RuleAction::Block,
        )],
        vec![],
    );
    let out = path_codegen("S-1-5-21-A", &rule_book, &resolver);
    assert!(out.filters.iter().all(|f| f.app_pattern.is_none()));
    assert!(out.diagnostics.iter().any(|d| matches!(
        d,
        CodegenDiagnostic::PathRuleProtected { rule_id, .. } if rule_id == "r-deny"
    )));
    let dtos = crate::app_enforcement_status::rule_conflicts_from(&out.diagnostics, &rule_book);
    assert_eq!(
        dtos[0].kind,
        nrr_shared::ipc_payloads::RuleConflictKind::ProtectedTarget
    );
    assert_eq!(dtos[0].reason, "system-folder");
}

/// A name rule keeps its own fan-out and weights: the path branch changes
/// nothing for it.
#[test]
fn a_name_rule_still_fans_out_one_weight_per_path() {
    let resolver = MockAppPathResolver::new().with(
        "tool.exe",
        vec![
            PathBuf::from(r"C:\A\tool.exe"),
            PathBuf::from(r"C:\B\tool.exe"),
        ],
    );
    let rule_book = book(vec![], vec![app_rule("r-name", "tool.exe", false)]);
    let out = path_codegen("S-1-5-21-A", &rule_book, &resolver);
    let weights: Vec<u64> = out
        .filters
        .iter()
        .filter(|f| f.app_pattern.is_some())
        .map(|f| f.weight)
        .collect();
    assert_eq!(weights.len(), 2);
    assert_ne!(weights[0], weights[1]);
}

/// A folder's own program is held by its per-program pair; a script the
/// folder holds runs in an interpreter outside that pair, so the address it
/// taught keeps its per-destination guard.
#[test]
fn an_address_a_folders_script_taught_is_not_left_to_the_program_pair() {
    use crate::app_observation_lookup::{AppObservationLookup, AppObservationStore};
    let (rule_text, inside, _, _) = host_paths();
    let rule = host_path(rule_text);
    let resolver = MockAppPathResolver::new().with_path_programs(
        rule.as_str(),
        "*",
        found_at(rule.clone(), vec![inside.clone()], false),
    );
    let store = AppObservationStore::new();
    let _ = store.ips_for_app(rule.as_str());
    let by_program = Ipv4Addr::new(203, 0, 113, 50);
    let by_script = Ipv4Addr::new(203, 0, 113, 51);
    assert!(store.record(&inside.to_string_lossy(), by_program));
    assert!(store.record_for_rule_paths(&[rule.as_str().to_string()], by_script));
    let rule_book = book(
        vec![],
        vec![path_rule("r-dir", rule_text, nrr_domain::RuleAction::Route)],
    );
    let cache = MockFqdnCacheLookup::new();
    let out = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &store,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: false,
    });
    assert_eq!(out.app_observed_secondary_ips, vec![by_program]);
    assert!(out.secondary_dest_ips.contains(&IpAddr::V4(by_script)));
}

#[test]
fn a_program_deny_closes_both_families_and_leaves_loopback_open() {
    let resolver = MockAppPathResolver::from_seed([(
        "evil.exe".to_string(),
        vec![PathBuf::from(r"C:\Apps\evil.exe")],
    )]);
    let mut denied = app_rule("r-deny", "evil.exe", false);
    denied.action = nrr_domain::RuleAction::Block;
    let rule_book = book(vec![], vec![denied]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &MockFqdnCacheLookup::new(),
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    let app: Vec<_> = out
        .filters
        .iter()
        .filter(|f| f.app_pattern.as_deref() == Some(r"C:\Apps\evil.exe"))
        .collect();
    let block = |layer| {
        app.iter()
            .find(|f| f.action == WfpAction::Block && f.layer == layer)
            .map(|f| f.weight)
    };
    let permit = |layer| {
        app.iter()
            .find(|f| f.action == WfpAction::Permit && f.layer == layer)
            .copied()
    };
    let v4_block = block(WfpLayerKey::AleAuthConnectV4).expect("v4 block");
    assert_eq!(block(WfpLayerKey::AleAuthConnectV6), Some(v4_block));
    let lo4 = permit(WfpLayerKey::AleAuthConnectV4).expect("v4 loopback permit");
    let lo6 = permit(WfpLayerKey::AleAuthConnectV6).expect("v6 loopback permit");
    assert_eq!(lo4.remote_subnet, Some((Ipv4Addr::new(127, 0, 0, 0), 8)));
    assert_eq!(
        lo6.remote_subnet_v6,
        Some((std::net::Ipv6Addr::LOCALHOST, 128))
    );
    assert!(lo4.weight > v4_block && lo6.weight > v4_block);
    assert!(
        lo4.weight < BASE_BLOCK + SLOTS_PER_RULE,
        "stays inside the rule's own slots"
    );
    let ids: std::collections::HashSet<_> = app.iter().map(|f| f.id.raw).collect();
    assert_eq!(ids.len(), app.len(), "ids are distinct");
    assert!(
        out.secondary_dest_networks.is_empty() && out.primary_dest_networks.is_empty(),
        "a loopback permit is not a routed network"
    );
}

/// A program deny stays a program deny when programs take all their
/// addresses: the CDN front the denied program was seen using is shared with
/// the user's browser, and a block on it without the program would cut the
/// browser too. Both emitters.
#[test]
fn a_program_deny_under_the_takeover_blocks_no_address_for_other_programs() {
    let cdn = Ipv4Addr::new(203, 0, 113, 16);
    let resolver = MockAppPathResolver::from_seed([(
        "evil.exe".to_string(),
        vec![PathBuf::from(r"C:\Apps\evil.exe")],
    )]);
    let observations = MockAppObservationLookup::new();
    observations.set_ips("evil.exe", vec![cdn]);
    let mut denied = app_rule("r-deny", "evil.exe", false);
    denied.action = nrr_domain::RuleAction::Block;
    let rule_book = book(vec![], vec![denied]);
    let cache = MockFqdnCacheLookup::new();
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &observations,
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: true,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(
        out.filters.iter().any(|f| f.action == WfpAction::Block
            && f.app_pattern.as_deref() == Some(r"C:\Apps\evil.exe")),
        "the deny carries the program"
    );
    assert!(
        !out.filters.iter().any(|f| f.covers_v4(cdn)),
        "an address the denied program used is nobody else's to lose"
    );
    assert!(out.filters.iter().all(|f| f.app_pattern.is_some()));

    let flows = crate::enforcement_planner::plan_route_rules(
        &rule_book,
        "S",
        &crate::enforcement_planner::PlannerInput {
            ipv6: crate::enforcement_planner::Ipv6Guard::Off,
            fqdn_cache: &cache,
            app_resolver: &resolver,
            app_observations: &observations,
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: true,
            secondary_ip_denylist: &std::collections::HashSet::new(),
            packet_blocks: true,
        },
    )
    .0;
    assert!(
        flows.iter().all(|f| matches!(
            f.app,
            nrr_platform_api::enforcement::AppScope::Program { .. }
        )),
        "the plan holds nothing wider than the program: {flows:?}"
    );
}

#[test]
fn a_program_route_rule_gets_no_loopback_companions() {
    let resolver = MockAppPathResolver::from_seed([(
        "chrome.exe".to_string(),
        vec![PathBuf::from(r"C:\Apps\chrome.exe")],
    )]);
    let rule_book = book(vec![], vec![app_rule("r-app", "chrome.exe", false)]);
    let out = generate_filters(CodegenInput {
        sid: "S",
        rule_book: &rule_book,
        fqdn_cache: &MockFqdnCacheLookup::new(),
        app_observations: &MockAppObservationLookup::new(),
        app_resolver: &resolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: true,
    });
    assert!(out.filters.iter().all(|f| f.remote_subnet.is_none()
        && f.remote_subnet_v6.is_none()
        && f.layer == WfpLayerKey::AleAuthConnectV4));
}

/// A book naming many hosts over a warm cache keeps every address's permit and
/// stays at a few dozen filters in its route band. Packed rule by rule the band
/// stood at ~2000 filters per user, and the BFE host crashed (0xEF) under ~3700
/// standing filters on the machine.
#[test]
fn a_large_book_packs_its_route_permits_per_band_not_per_rule() {
    let cache = MockFqdnCacheLookup::new();
    let mut secondary = Vec::new();
    for i in 0..300u32 {
        let name = format!("host{i}.example");
        let ips = (0..6u32)
            .map(|k| Ipv4Addr::new(198, 18, (i % 250) as u8, (k * 40 + i / 250) as u8))
            .collect();
        cache.set_ips(&name, ips);
        secondary.push(exact_fqdn_rule(&format!("r-{i}"), &name));
    }
    let rule_book = book(vec![], secondary);
    let app_obs = MockAppObservationLookup::new();
    let out = generate_filters(CodegenInput {
        sid: "S-1-5-21-A",
        rule_book: &rule_book,
        fqdn_cache: &cache,
        app_observations: &app_obs,
        app_resolver: &NoopAppPathResolver,
        secondary_ip_denylist: &std::collections::HashSet::new(),
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        families: crate::enforcement_planner::FamilyScope::V4Only,
        packet_blocks: false,
    });
    let band: Vec<&WfpFilterSpec> = out
        .filters
        .iter()
        .filter(|f| (BASE_SECONDARY..BASE_SECONDARY + BAND_WIDTH).contains(&f.weight))
        .collect();
    assert!(band.iter().all(|f| f.action == WfpAction::Permit));
    let mut permitted: Vec<Ipv4Addr> = band.iter().flat_map(|f| f.remote_ip_set.clone()).collect();
    permitted.sort_unstable();
    permitted.dedup();
    assert_eq!(permitted.len(), 1800, "every address keeps its permit");
    assert!(
        band.len() <= 48,
        "{} filters for 1800 addresses: the band is packed rule by rule again",
        band.len()
    );
}
