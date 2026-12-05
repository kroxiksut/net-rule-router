//! Cleanup must preserve the route selected by the rule engine.

use std::collections::HashSet;

use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet, VerifyKey,
    VerifyMove,
};
use nrr_domain::decision_engine_input::match_sample;
use nrr_domain::decision_matching::{RequestedRouteDecision, ZonePriorityPolicy};
use nrr_domain::rules_file::HostPlatform;
use nrr_domain::rules_json_codec::{decode, encode};
use nrr_domain::rules_revision::RulesRevisionContent;
use nrr_domain::{RouteBehaviorMode, RouteRole, RuleAction, RuleId};
use nrr_shared::rules_overlap::find_overlaps_with_subdomains;

fn rule(id: &str, address: CanonicalAddressMatch) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(address),
        app_match: None,
        comment: String::new(),
        action: RuleAction::Route,
        origin: None,
    }
}

#[test]
fn cleanup_keeps_exact_rule_when_a_one_label_wildcard_decodes_to_a_zone() {
    let host = "api.example.com";
    let ip = std::net::IpAddr::from([203, 0, 113, 1]);
    let draft = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![
            rule(
                "wildcard",
                CanonicalAddressMatch::SuffixDomain("com".into()),
            ),
            rule("exact", CanonicalAddressMatch::ExactFqdn(host.into())),
        ]),
        secondary: CanonicalRuleSet::from_rules(vec![rule(
            "ip",
            CanonicalAddressMatch::ExactIp(ip),
        )]),
    };
    let dto = encode(&RulesRevisionContent::new(draft));
    let mut cleaned = dto.clone();
    cleaned.primary.retain(|rule| rule.id != "exact");
    let route = |dto| {
        let content = decode(dto, HostPlatform::Windows).expect("a one-label wildcard is a zone");
        match match_sample(
            &content.rule_book,
            Some(host),
            Some(ip),
            None,
            ZonePriorityPolicy::default(),
            RouteBehaviorMode::PreferPrimary,
        ) {
            RequestedRouteDecision::MatchedRoute { candidate } => candidate.route_role,
            other => panic!("expected a route rule: {other:?}"),
        }
    };
    assert_eq!(route(dto.clone()), RouteRole::Primary);
    assert_eq!(route(cleaned), RouteRole::Secondary);
    assert!(find_overlaps_with_subdomains(&dto, true)
        .iter()
        .all(|pair| !pair.redundant));
}

#[test]
fn cleanup_keeps_exact_rule_over_a_wider_rule_with_a_verification_verdict() {
    let host = "api.corp.example.com";
    let address = CanonicalAddressMatch::SuffixDomain("example.com".into());
    let verify = CanonicalRule {
        action: RuleAction::Verify,
        ..rule("verify", address.clone())
    };
    let wildcard = rule(
        "wildcard",
        CanonicalAddressMatch::SuffixDomain("corp.example.com".into()),
    );
    let exact = rule("a-exact", CanonicalAddressMatch::ExactFqdn(host.into()));
    let before = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![verify.clone(), wildcard.clone(), exact]),
        secondary: CanonicalRuleSet::from_rules(vec![]),
    };
    let after = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![verify, wildcard]),
        secondary: CanonicalRuleSet::from_rules(vec![]),
    };
    let verdict = HashSet::from([VerifyMove {
        key: VerifyKey {
            written: RouteRole::Primary,
            address,
        },
        host: host.into(),
    }]);
    assert_eq!(
        route_of(&before.with_verify_effective(&verdict), host, false),
        Some(RouteRole::Primary)
    );
    assert_eq!(
        route_of(&after.with_verify_effective(&verdict), host, false),
        Some(RouteRole::Secondary)
    );
    let dto = encode(&RulesRevisionContent::new(before));
    let pairs = find_overlaps_with_subdomains(&dto, false);
    assert_eq!(pairs.len(), 2);
    assert!(pairs.iter().all(|pair| !pair.redundant));
}

#[test]
fn cleanup_keeps_an_exact_rule_with_its_own_verification_verdict() {
    let host = "api.example.com";
    let address = CanonicalAddressMatch::ExactFqdn(host.into());
    let wildcard = CanonicalRule {
        action: RuleAction::Verify,
        ..rule(
            "wildcard",
            CanonicalAddressMatch::SuffixDomain("example.com".into()),
        )
    };
    let exact = CanonicalRule {
        action: RuleAction::Verify,
        ..rule("exact", address.clone())
    };
    let before = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![wildcard.clone(), exact]),
        secondary: CanonicalRuleSet::from_rules(vec![]),
    };
    let after = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![wildcard]),
        secondary: CanonicalRuleSet::from_rules(vec![]),
    };
    let verdict = HashSet::from([VerifyMove {
        key: VerifyKey {
            written: RouteRole::Primary,
            address,
        },
        host: host.into(),
    }]);
    assert_eq!(
        route_of(&before.with_verify_effective(&verdict), host, false),
        Some(RouteRole::Secondary)
    );
    assert_eq!(
        route_of(&after.with_verify_effective(&verdict), host, false),
        Some(RouteRole::Primary)
    );
    let dto = encode(&RulesRevisionContent::new(before));
    let pairs = find_overlaps_with_subdomains(&dto, false);
    assert_eq!(pairs.len(), 1);
    assert!(
        !pairs[0].redundant,
        "the wildcard has a different verification key"
    );
}

fn route_of(book: &CanonicalRuleBook, host: &str, include_subdomains: bool) -> Option<RouteRole> {
    let widened;
    let effective = if include_subdomains {
        widened = book.with_subdomain_coverage();
        &widened
    } else {
        book
    };
    match match_sample(
        effective,
        Some(host),
        None,
        None,
        ZonePriorityPolicy::default(),
        RouteBehaviorMode::PreferPrimary,
    ) {
        RequestedRouteDecision::MatchedRoute { candidate } => Some(candidate.route_role),
        RequestedRouteDecision::DefaultRoute { .. } => None,
    }
}

#[test]
fn cleanup_keeps_exact_rules_whose_removal_would_change_routes() {
    const ZONE: &str = "corp.example.com";
    const CHILD: &str = "api.corp.example.com";
    for (covered_route, other_route) in [
        (RouteRole::Primary, RouteRole::Secondary),
        (RouteRole::Secondary, RouteRole::Primary),
    ] {
        for include_subdomains in [false, true] {
            for (host, other_address, stays) in [
                (
                    ZONE,
                    CanonicalAddressMatch::Zone(ZONE.into()),
                    !include_subdomains,
                ),
                (CHILD, CanonicalAddressMatch::Zone(ZONE.into()), false),
                (
                    CHILD,
                    CanonicalAddressMatch::ExactFqdn(ZONE.into()),
                    !include_subdomains,
                ),
            ] {
                let wildcard = rule(
                    "wildcard",
                    CanonicalAddressMatch::SuffixDomain("example.com".into()),
                );
                let exact = rule("exact", CanonicalAddressMatch::ExactFqdn(host.into()));
                let rival =
                    CanonicalRuleSet::from_rules(vec![rule("rival", other_address.clone())]);
                let make_book = |covered| match covered_route {
                    RouteRole::Primary => CanonicalRuleBook {
                        primary: CanonicalRuleSet::from_rules(covered),
                        secondary: rival.clone(),
                    },
                    RouteRole::Secondary => CanonicalRuleBook {
                        primary: rival.clone(),
                        secondary: CanonicalRuleSet::from_rules(covered),
                    },
                };
                let before = make_book(vec![wildcard.clone(), exact]);
                let after = make_book(vec![wildcard]);
                assert_eq!(
                    route_of(&before, host, include_subdomains),
                    Some(covered_route)
                );
                let expected_after = if stays { covered_route } else { other_route };
                assert_eq!(
                    route_of(&after, host, include_subdomains),
                    Some(expected_after)
                );
                let dto = encode(&RulesRevisionContent::new(before));
                let pairs = find_overlaps_with_subdomains(&dto, include_subdomains);
                assert_eq!(pairs.len(), 1);
                assert_eq!(
                    pairs[0].redundant, stays,
                    "{host} on {covered_route:?} with {other_address:?}, subdomains={include_subdomains}"
                );
            }
        }
    }
}
