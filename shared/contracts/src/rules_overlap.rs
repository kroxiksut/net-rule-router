//! Overlapping-rule detection over the canonical rules-json DTO.
//!
//! A `SuffixDomain` rule covers the apex itself and every subdomain of it
//! (see `nrr_domain::decision_rules_matching`), so an `ExactFqdn` rule under
//! the same apex on the same route can agree with the wildcard on hostname
//! matching. Different actions and app filters can express exceptions.
//!
//! [`find_overlaps`] reports both, split by [`OverlapPair::redundant`]: the
//! classification is shared by every surface. Automatic cleanup also needs
//! independent proof that removing a rule preserves the address plan.
//! Pairs across the two routes are [`find_route_overlaps`]'s: the Overlaps
//! screen owns them.
//!
//! The risk-scoring counterpart in `nrr_domain::review` answers a different
//! question — "does THIS change create an overlap" — and is scoped to a diff.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::rules_json::{
    folded_rule_name, AddressMatchDto, CanonicalRulesJsonV1, RuleAction, RuleDto,
};

mod across_routes;

pub use across_routes::{
    find_route_overlaps, NameOverlapCoverage, NameOverlapScope, OverlapRule, RouteOverlap,
    RouteOverlapKind,
};

/// Automatic removal requires proof at the enforcement-plan boundary.
/// A hostname match alone cannot establish equal DNS seeds or shared-IP decisions.
pub const AUTOMATIC_CLEANUP_AVAILABLE: bool = false;

/// One exact rule covered by a suffix rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OverlapPair {
    /// Apex of the covering suffix rule (`example.com` for `*.example.com`).
    pub apex: String,
    /// Route the suffix rule lives in: `"primary"` / `"secondary"`.
    pub apex_route: String,
    /// Id of the covering suffix rule.
    pub apex_rule_id: String,
    /// Hostname of the covered exact rule.
    pub covered_host: String,
    /// Route the covered exact rule lives in.
    pub covered_route: String,
    /// Id of the covered exact rule — what a cleanup deletes.
    pub covered_rule_id: String,
    /// The exact rule agrees with the surviving wildcard for hostname matching.
    /// This does not establish address-plan equivalence.
    pub redundant: bool,
    /// A separate cleanup decision, never inferred from hostname matching.
    /// No current rule pair has an enforcement-equivalence proof.
    #[serde(default)]
    pub cleanup_eligible: bool,
}

/// Every exact rule covered by a suffix rule of the same route, in a
/// deterministic order (by apex, then by covered host).
pub fn find_overlaps(dto: &CanonicalRulesJsonV1) -> Vec<OverlapPair> {
    find_overlaps_with_subdomains(dto, true)
}

/// Find the same-route pairs using the active subdomain coverage setting.
pub fn find_overlaps_with_subdomains(
    dto: &CanonicalRulesJsonV1,
    include_subdomains: bool,
) -> Vec<OverlapPair> {
    let suffixes = collect(dto, |m| match m {
        AddressMatchDto::SuffixDomain { suffix } => Some(suffix.as_str()),
        _ => None,
    });
    let exacts = collect(dto, |m| match m {
        AddressMatchDto::ExactFqdn { value } => Some(value.as_str()),
        _ => None,
    });
    let any_zones = collect(dto, |m| match m {
        AddressMatchDto::AnyZoneDomain { base } => Some(base.as_str()),
        _ => None,
    });
    let zones = collect(dto, |m| match m {
        AddressMatchDto::Zone { name } => Some(name.as_str()),
        _ => None,
    });
    let suffixes_by_name = index_by_name(&suffixes, |s| s.name.as_str());
    let exacts_by_name = index_by_name(&exacts, |s| s.name.as_str());
    let zones_by_name = index_by_name(&zones, |s| s.name.as_str());

    let mut out: Vec<OverlapPair> = Vec::new();
    for covered in &exacts {
        for apex in ancestors_in(&covered.name, &suffixes_by_name) {
            if apex.route != covered.route {
                continue;
            }
            // An app filter narrows a rule to one process, so the two never
            // describe the same traffic and neither one is spare.
            let same_app = apex.rule.app_match == covered.rule.app_match;
            // Written values, not folded names: the pair key a user kept is
            // stored in these spellings.
            out.push(OverlapPair {
                apex: apex.written.to_string(),
                apex_route: apex.route.to_string(),
                apex_rule_id: apex.rule.id.clone(),
                covered_host: covered.written.to_string(),
                covered_route: covered.route.to_string(),
                covered_rule_id: covered.rule.id.clone(),
                cleanup_eligible: false,
                redundant: same_app
                    // A one-label wildcard decodes to a zone, below literal IP rules.
                    && apex.name.contains('.')
                    && matches!(covered.rule.action, RuleAction::Route | RuleAction::Block)
                    && apex.rule.action == covered.rule.action
                    && apex.rule.enabled
                    && covered.rule.enabled
                    && host_falls_to(
                        apex,
                        covered,
                        &exacts_by_name,
                        &suffixes_by_name,
                        &zones_by_name,
                        &any_zones,
                        include_subdomains,
                    ),
            });
        }
    }
    out.sort_by(|a, b| {
        a.apex
            .cmp(&b.apex)
            .then_with(|| a.covered_host.cmp(&b.covered_host))
            .then_with(|| a.covered_rule_id.cmp(&b.covered_rule_id))
    });
    out
}

/// Whether, without `covered`, its host still takes `apex`'s route and action:
/// no other rule as narrow as `apex` or narrower, on another route or with
/// another action, claims the host. A `site.*` rule naming the host's labels
/// counts as such a rule, which may keep a spare rule but never offers one
/// whose removal moves the host.
fn host_falls_to(
    apex: &Named<'_>,
    covered: &Named<'_>,
    exacts_by_name: &HashMap<&str, Vec<&Named<'_>>>,
    suffixes_by_name: &HashMap<&str, Vec<&Named<'_>>>,
    zones_by_name: &HashMap<&str, Vec<&Named<'_>>>,
    any_zones: &[Named<'_>],
    include_subdomains: bool,
) -> bool {
    let rival = |other: &Named<'_>| {
        !std::ptr::eq(other.rule, covered.rule)
            && !std::ptr::eq(other.rule, apex.rule)
            && other.rule.enabled
            && (other.rule.app_match.is_none() || other.rule.app_match == covered.rule.app_match)
            && (other.route != apex.route || other.rule.action != apex.rule.action)
    };
    let host = covered.name.as_str();
    let exact_rival = exacts_by_name
        .get(host)
        .is_some_and(|exacts| exacts.iter().any(|o| rival(o)));
    let suffix_rival = ancestors_in(host, suffixes_by_name).into_iter().any(|o| {
        // A verification verdict can install an exact rule for this host,
        // even when the wildcard carrying the verdict is less specific.
        (o.rule.enabled && o.rule.action == RuleAction::VerifyPrimary)
            || (o.name.len() >= apex.name.len() && rival(o))
    });
    let site_rival = any_zones
        .iter()
        .any(|o| names_site(host, &o.name) && rival(o));
    if exact_rival || suffix_rival || site_rival {
        return false;
    }

    // A multi-label zone ranks as a suffix and excludes its own apex.
    // Subdomain coverage gives it a suffix twin that includes the apex.
    let zone_rival = ancestors_in(host, zones_by_name).into_iter().any(|o| {
        o.name.contains('.')
            && o.name.len() >= apex.name.len()
            && (include_subdomains || o.name != host)
            && rival(o)
    });
    // Subdomain coverage also gives a parent exact a suffix twin unless
    // an explicit wildcard of that name and app scope already exists.
    let exact_parent_rival = include_subdomains
        && ancestors_in(host, exacts_by_name).into_iter().any(|o| {
            o.name != host
                && o.name.len() >= apex.name.len()
                && rival(o)
                && !suffixes_by_name
                    .get(o.name.as_str())
                    .is_some_and(|suffixes| {
                        suffixes
                            .iter()
                            .any(|s| s.rule.app_match == o.rule.app_match)
                    })
        });
    !(zone_rival || exact_parent_rival)
}

/// `base`'s labels run inside `host`'s, followed by at least one more label.
fn names_site(host: &str, base: &str) -> bool {
    let host: Vec<&str> = host.split('.').collect();
    let base: Vec<&str> = base.split('.').collect();
    host.len() > base.len()
        && host[..host.len() - 1]
            .windows(base.len())
            .any(|window| window == base.as_slice())
}

/// Rules grouped by their folded name, so an ancestor walk finds the rules
/// covering a host in one lookup per label.
fn index_by_name<'r, T>(
    items: &'r [T],
    name: impl Fn(&'r T) -> &'r str,
) -> HashMap<&'r str, Vec<&'r T>> {
    let mut by_name: HashMap<&str, Vec<&T>> = HashMap::new();
    for item in items {
        by_name.entry(name(item)).or_default().push(item);
    }
    by_name
}

/// Entries named `name` itself or one of its parent domains.
fn ancestors_in<'r, T>(name: &str, by_name: &HashMap<&'r str, Vec<&'r T>>) -> Vec<&'r T> {
    let mut found = Vec::new();
    let mut current = Some(name);
    while let Some(candidate) = current {
        if let Some(items) = by_name.get(candidate) {
            found.extend(items.iter().copied());
        }
        current = candidate.split_once('.').map(|(_, parent)| parent);
    }
    found
}

/// One name rule as the same-route pass sees it.
struct Named<'a> {
    rule: &'a RuleDto,
    route: &'static str,
    written: &'a str,
    name: String,
}

/// Rules of one address kind across both routes, with an empty name dropped.
fn collect<'a, F>(dto: &'a CanonicalRulesJsonV1, pick: F) -> Vec<Named<'a>>
where
    F: Fn(&'a AddressMatchDto) -> Option<&'a str>,
{
    let mut out = Vec::new();
    for (route, rules) in [("primary", &dto.primary), ("secondary", &dto.secondary)] {
        for rule in rules {
            let Some(address) = rule.address_match.as_ref() else {
                continue;
            };
            let Some(written) = pick(address) else {
                continue;
            };
            // Rules on screen may not be canonical yet.
            let name = folded_rule_name(address).unwrap_or_default();
            if !name.is_empty() {
                out.push(Named {
                    rule,
                    route,
                    written,
                    name,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_json::RULES_JSON_SCHEMA_VERSION;

    fn rule(id: &str, address: AddressMatchDto) -> RuleDto {
        RuleDto {
            id: id.to_string(),
            enabled: true,
            address_match: Some(address),
            app_match: None,
            comment: String::new(),
            action: RuleAction::Route,
            origin: None,
        }
    }

    fn exact(id: &str, host: &str) -> RuleDto {
        rule(
            id,
            AddressMatchDto::ExactFqdn {
                value: host.to_string(),
            },
        )
    }

    fn suffix(id: &str, apex: &str) -> RuleDto {
        rule(
            id,
            AddressMatchDto::SuffixDomain {
                suffix: apex.to_string(),
            },
        )
    }

    fn book(primary: Vec<RuleDto>, secondary: Vec<RuleDto>) -> CanonicalRulesJsonV1 {
        CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary,
            secondary,
        }
    }

    #[test]
    fn apex_covered_by_its_own_wildcard_in_the_same_route_is_redundant() {
        let dto = book(
            vec![],
            vec![suffix("r-1", "blog.example"), exact("r-2", "blog.example")],
        );
        let found = find_overlaps(&dto);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].covered_rule_id, "r-2");
        assert_eq!(found[0].apex, "blog.example");
        assert!(found[0].redundant);
    }

    #[test]
    fn subdomain_covered_by_the_wildcard_is_reported_too() {
        let dto = book(
            vec![],
            vec![
                suffix("r-1", "example.com"),
                exact("r-2", "api.example.com"),
            ],
        );
        let found = find_overlaps(&dto);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].covered_host, "api.example.com");
        assert!(found[0].redundant);
    }

    #[test]
    fn hostname_coverage_never_implies_cleanup_eligibility() {
        for include_subdomains in [false, true] {
            let dto = book(
                vec![],
                vec![
                    suffix("suffix", "example.com"),
                    exact("cold", "api.example.com"),
                    exact("fanout", "zzzz.example.com"),
                ],
            );
            let pairs = find_overlaps_with_subdomains(&dto, include_subdomains);
            assert_eq!(pairs.len(), 2);
            assert!(pairs
                .iter()
                .all(|pair| pair.redundant && !pair.cleanup_eligible));
        }
    }

    #[test]
    fn a_pair_across_the_routes_belongs_to_the_overlaps_screen() {
        let dto = book(
            vec![exact("r-2", "api.example.com")],
            vec![suffix("r-1", "example.com")],
        );
        assert!(find_overlaps(&dto).is_empty());
        assert_eq!(find_route_overlaps(&dto, false).len(), 1);
    }

    #[test]
    fn a_different_action_is_a_deliberate_carve_out() {
        let mut blocked = exact("r-2", "ads.example.com");
        blocked.action = RuleAction::Block;
        let dto = book(vec![], vec![suffix("r-1", "example.com"), blocked]);
        let found = find_overlaps(&dto);
        assert_eq!(found.len(), 1);
        assert!(!found[0].redundant);
    }

    /// Without the exact rule the host would take the longest suffix of
    /// either route, so a narrower one on the other route keeps it.
    #[test]
    fn a_narrower_rule_on_the_other_route_keeps_the_exact_rule() {
        let site = rule(
            "s-site",
            AddressMatchDto::AnyZoneDomain {
                base: "www.example.*".into(),
            },
        );
        for rival in [suffix("s-1", "www.example.com"), site] {
            let dto = book(
                vec![
                    suffix("p-1", "example.com"),
                    exact("p-2", "www.example.com"),
                ],
                vec![rival],
            );
            let found = find_overlaps(&dto);
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(!found[0].redundant, "{found:?}");
        }

        // A rival that does not claim the host, or one on the same route with
        // the same action, leaves the exact rule spare.
        let dto = book(
            vec![
                suffix("p-1", "example.com"),
                suffix("p-3", "www.example.com"),
                exact("p-2", "www.example.com"),
            ],
            vec![suffix("s-1", "api.example.com")],
        );
        let found = find_overlaps(&dto);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().all(|pair| pair.redundant), "{found:?}");
    }

    #[test]
    fn a_disabled_wildcard_does_not_make_the_exact_rule_spare() {
        let mut off = suffix("r-1", "example.com");
        off.enabled = false;
        let dto = book(vec![], vec![off, exact("r-2", "api.example.com")]);
        let found = find_overlaps(&dto);
        assert_eq!(found.len(), 1);
        assert!(!found[0].redundant);
    }

    #[test]
    fn a_narrower_zone_on_the_other_route_keeps_exact_subdomain_but_not_zone_apex() {
        let dto = book(
            vec![
                suffix("p-1", "example.com"),
                exact("p-2", "api.corp.example.com"),
                exact("p-3", "corp.example.com"),
            ],
            vec![rule(
                "s-1",
                AddressMatchDto::Zone {
                    name: "corp.example.com".into(),
                },
            )],
        );
        let found = find_overlaps_with_subdomains(&dto, false);
        assert_eq!(found.len(), 2);
        assert!(
            !found[0].redundant,
            "the zone would take the exact subdomain"
        );
        assert!(found[1].redundant, "the zone does not cover its own apex");
        let found = find_overlaps_with_subdomains(&dto, true);
        assert!(found.iter().all(|pair| !pair.redundant));
    }

    #[test]
    fn an_app_filter_on_one_side_keeps_both_rules() {
        use crate::rules_json::{AppMatchDto, AppPatternDto};
        let mut scoped = exact("r-2", "api.example.com");
        scoped.app_match = Some(AppMatchDto {
            pattern: AppPatternDto::Exact {
                value: "chrome.exe".to_string(),
            },
            include_child_processes: false,
            override_requested: false,
        });
        let dto = book(vec![], vec![suffix("r-1", "example.com"), scoped]);
        let found = find_overlaps(&dto);
        assert_eq!(found.len(), 1);
        assert!(!found[0].redundant);
    }

    #[test]
    fn unrelated_apexes_do_not_pair() {
        let dto = book(
            vec![],
            vec![suffix("r-1", "bar.com"), exact("r-2", "api.foo.com")],
        );
        assert!(find_overlaps(&dto).is_empty());
    }

    #[test]
    fn a_longer_label_ending_in_the_apex_text_is_not_a_subdomain() {
        let dto = book(
            vec![],
            vec![suffix("r-1", "example.com"), exact("r-2", "notexample.com")],
        );
        assert!(find_overlaps(&dto).is_empty());
    }

    /// The spellings a rule on screen may still carry before the service
    /// canonicalises it; the Overlaps pass has always folded them.
    #[test]
    fn case_wildcard_and_dots_are_folded_as_the_route_pass_folds_them() {
        for (apex, host) in [
            ("Example.COM", "api.example.com"),
            ("*.example.com", "api.example.com"),
            (".example.com", "API.Example.com."),
            ("example.com.", "example.com"),
        ] {
            let dto = book(vec![], vec![suffix("r-1", apex), exact("r-2", host)]);
            let found = find_overlaps(&dto);
            assert_eq!(found.len(), 1, "{apex} / {host}");
            assert!(found[0].redundant);
            assert_eq!(found[0].apex, apex, "the written spelling keys a kept pair");
            assert_eq!(found[0].covered_host, host);

            let across = book(vec![exact("r-2", host)], vec![suffix("r-1", apex)]);
            assert!(find_overlaps(&across).is_empty());
            assert_eq!(
                find_route_overlaps(&across, false).len(),
                1,
                "{apex} / {host}"
            );
        }
    }

    /// The drift hash and both overlap passes read one folding: two spellings
    /// name the same host to all three, or to none. Pairs that only a looser
    /// folding would join are here too — the matcher keeps them apart.
    #[test]
    fn every_comparison_folds_a_name_the_same_way() {
        type Make = fn(&str, &str) -> RuleDto;
        let cases: [(Make, &str, &str, bool); 9] = [
            (suffix, "Example.COM.", "example.com", true),
            (suffix, " *.example.com ", "example.com", true),
            (suffix, ".example.com", "example.com", true),
            (suffix, "*.*.example.com", "example.com", false),
            (suffix, "..example.com", "example.com", false),
            (
                suffix,
                "\u{041F}\u{0420}.example",
                "\u{043F}\u{0440}.example",
                true,
            ),
            (exact, "API.Example.com.", "api.example.com", true),
            (exact, ".api.example.com", "api.example.com", false),
            (exact, "*.api.example.com", "api.example.com", false),
        ];
        for (make, a, b, same) in cases {
            let folded = |value: &str| {
                let mut dto = book(vec![], vec![make("r", value)]);
                crate::rules_json::fold_for_comparison(&mut dto);
                dto
            };
            assert_eq!(folded(a) == folded(b), same, "drift hash: {a} / {b}");

            let across = book(vec![make("r-1", a)], vec![make("r-2", b)]);
            let duplicate = find_route_overlaps(&across, false)
                .iter()
                .any(|o| o.kind == RouteOverlapKind::Duplicate);
            assert_eq!(duplicate, same, "route pass: {a} / {b}");

            let within = book(vec![], vec![suffix("r-1", a), exact("r-2", b)]);
            let names_b = folded_rule_name(&AddressMatchDto::ExactFqdn {
                value: b.to_string(),
            });
            let names_a = folded_rule_name(&AddressMatchDto::SuffixDomain {
                suffix: a.to_string(),
            });
            assert_eq!(
                !find_overlaps(&within).is_empty(),
                names_a == names_b,
                "same-route pass: {a} / {b}"
            );
        }
    }

    #[test]
    fn an_empty_name_pairs_with_nothing() {
        let dto = book(
            vec![],
            vec![suffix("r-1", "*."), exact("r-2", "example.com")],
        );
        assert!(find_overlaps(&dto).is_empty());
    }

    #[test]
    fn output_order_is_deterministic() {
        let dto = book(
            vec![],
            vec![
                suffix("r-1", "b.com"),
                exact("r-2", "x.b.com"),
                suffix("r-3", "a.com"),
                exact("r-4", "y.a.com"),
                exact("r-5", "a.a.com"),
            ],
        );
        let apexes: Vec<String> = find_overlaps(&dto)
            .iter()
            .map(|p| format!("{}/{}", p.apex, p.covered_host))
            .collect();
        assert_eq!(
            apexes,
            vec!["a.com/a.a.com", "a.com/y.a.com", "b.com/x.b.com"]
        );
    }
}
