//! Rules of the two routes that claim the same hosts, and which one wins.
//!
//! The narrower rule wins without asking anyone — name over suffix over zone,
//! a longer suffix or zone over a shorter one; a zone of several labels ranks
//! as a suffix. On a tie a Block beats a route,
//! then the main route beats the additional one. This only names the pairs so
//! the user can see them and confirm or change the route. `nrr-domain` pins
//! every reported winner against its matcher.
//!
//! Names are compared with names and addresses with addresses: whether an
//! address sits under a name rule is a question of resolution, not of the rule
//! book. The address pass is [`addresses`].

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::{ancestors_in, index_by_name};
use crate::rules_json::{
    folded_rule_name, AddressMatchDto, CanonicalRulesJsonV1, RuleAction, RuleDto,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteOverlapKind {
    /// Both claim the hosts equally strongly — the same rule on both routes.
    Duplicate,
    /// One rule sits inside the other.
    Nested,
    /// Two address rules share some addresses, neither holds the other.
    Intersecting,
}

/// One side of a pair, as the rules screen names a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OverlapRule {
    pub rule_id: String,
    /// `"primary"` / `"secondary"`.
    pub route: String,
    /// `"exact-fqdn"` / `"suffix-domain"` / `"zone"` / `"exact-ip"` /
    /// `"subnet"` / `"ip-range"`.
    pub rule_type: String,
    pub value: String,
}

/// Which names both rules cover under their common domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NameOverlapCoverage {
    ApexOnly,
    DescendantsOnly,
    ApexAndDescendants,
}

impl NameOverlapCoverage {
    /// Compact tags for confirmation keys, separate from the wire labels.
    fn key_part(self) -> &'static str {
        match self {
            Self::ApexOnly => "a",
            Self::DescendantsOnly => "d",
            Self::ApexAndDescendants => "b",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameOverlapScope {
    pub name: String,
    pub coverage: NameOverlapCoverage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RouteOverlap {
    /// What a confirmation is remembered by: both matches, routes, actions,
    /// and the shared scope for name pairs.
    pub key: String,
    pub kind: RouteOverlapKind,
    /// The rule whose route the shared hosts take.
    pub winner: OverlapRule,
    pub loser: OverlapRule,
    /// Absent on address pairs and on name pairs sent by earlier builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_scope: Option<NameOverlapScope>,
    /// A Block won a tie against a route: the route names the hosts just as
    /// narrowly and never applies, which the screen warns about.
    #[serde(default)]
    pub block_wins_tie: bool,
    /// Addresses the main route names sit inside the additional route's
    /// network: they stay on the main link when the additional one is down,
    /// and the leak guard does not block them. The screen says so.
    #[serde(default)]
    pub main_stays_when_additional_down: bool,
}

/// Every pair of enabled name rules on different routes whose hosts
/// intersect. `include_subdomains` is the reader's setting under which an
/// exact rule is enforced as a suffix rule.
///
/// Rules with an application filter are left out: they claim the traffic of
/// one program, not hosts.
pub fn find_route_overlaps(
    dto: &CanonicalRulesJsonV1,
    include_subdomains: bool,
) -> Vec<RouteOverlap> {
    let mut found = addresses::find(&dto.primary, &dto.secondary);
    let suffixed = suffix_names(dto);
    let primary = name_rules(&dto.primary, PRIMARY, include_subdomains, &suffixed);
    let secondary = name_rules(&dto.secondary, SECONDARY, include_subdomains, &suffixed);
    let primary_by_name = index_by_name(&primary, |r| r.name.as_str());
    let secondary_by_name = index_by_name(&secondary, |r| r.name.as_str());

    // A pair is found from the rule with the longer name, walking up its
    // labels; equal names are taken from the primary side only.
    for narrow in &primary {
        for wide in ancestors_in(&narrow.name, &secondary_by_name) {
            push_if_overlapping(narrow, wide, &mut found);
        }
    }
    for narrow in &secondary {
        for wide in ancestors_in(&narrow.name, &primary_by_name) {
            if wide.name != narrow.name {
                push_if_overlapping(narrow, wide, &mut found);
            }
        }
    }
    found.sort_by(|a, b| {
        a.winner
            .value
            .cmp(&b.winner.value)
            .then_with(|| a.loser.value.cmp(&b.loser.value))
            .then_with(|| a.key.cmp(&b.key))
    });
    found
}

const PRIMARY: &str = "primary";
const SECONDARY: &str = "secondary";

fn confirmation_key_part(route: &str, action: &RuleAction, rule_type: &str, value: &str) -> String {
    let action = match action {
        RuleAction::Route => Cow::Borrowed("route"),
        RuleAction::Block => Cow::Borrowed("block"),
        RuleAction::VerifyPrimary => Cow::Borrowed("verify-primary"),
        RuleAction::Unrecognized(value) => {
            // Confirmations are stored in a pipe-delimited preference. Keep
            // future action names distinct without adding any delimiters.
            let mut encoded = String::from("unknown-");
            for byte in value.bytes() {
                let _ = write!(encoded, "{byte:02x}");
            }
            Cow::Owned(encoded)
        }
    };
    format!("{route}:{action}:{rule_type}:{value}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NameKind {
    Exact,
    Suffix,
    Zone,
}

/// How strongly a rule claims a host it covers; `Ord` answers who wins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Strength {
    Zone(usize),
    /// The name's length, then whether the rule leaves out the apex: a zone of
    /// several labels is narrower than `*.` of the same name.
    Suffix(usize, bool),
    Exact,
}

struct NameRule<'a> {
    rule: &'a RuleDto,
    route: &'static str,
    /// Lowercase, no trailing dot — rules on screen may not be canonical yet.
    name: String,
    /// How the rule is enforced; differs from how it is written only for an
    /// exact rule under subdomain coverage.
    kind: NameKind,
    written_type: &'static str,
    written_value: &'a str,
    /// A zone of several labels with no `*.` of its name on its own route.
    without_apex: bool,
}

impl NameRule<'_> {
    fn covers(&self, host: &str) -> bool {
        match self.kind {
            NameKind::Exact => host == self.name,
            NameKind::Suffix => host == self.name || is_below(host, &self.name),
            NameKind::Zone => is_below(host, &self.name),
        }
    }

    fn strength(&self) -> Strength {
        match self.kind {
            NameKind::Exact => Strength::Exact,
            NameKind::Suffix => Strength::Suffix(self.name.len(), false),
            // A zone of several labels is a suffix rule without its apex, as
            // the engine ranks it (`zone_ranks_as_suffix` in `nrr-domain`).
            NameKind::Zone if self.name.contains('.') => {
                Strength::Suffix(self.name.len(), self.without_apex)
            }
            NameKind::Zone => Strength::Zone(self.name.len()),
        }
    }

    fn side(&self) -> OverlapRule {
        OverlapRule {
            rule_id: self.rule.id.clone(),
            route: self.route.to_string(),
            rule_type: self.written_type.to_string(),
            value: self.written_value.to_string(),
        }
    }

    fn key_part(&self) -> String {
        confirmation_key_part(self.route, &self.rule.action, self.written_type, &self.name)
    }
}

fn is_below(host: &str, parent: &str) -> bool {
    host.len() > parent.len() + 1
        && host.ends_with(parent)
        && host.as_bytes()[host.len() - parent.len() - 1] == b'.'
}

/// Names an app-less suffix rule of either route claims. Under coverage the
/// engine gives an exact rule no subdomain twin when one exists: the twin would
/// tie with it and hand the subdomains to the main route.
fn suffix_names(dto: &CanonicalRulesJsonV1) -> std::collections::HashSet<String> {
    dto.primary
        .iter()
        .chain(&dto.secondary)
        .filter(|rule| rule.app_match.is_none())
        .filter_map(|rule| {
            let address = rule.address_match.as_ref()?;
            if matches!(address, AddressMatchDto::SuffixDomain { .. }) {
                folded_rule_name(address)
            } else {
                None
            }
        })
        .filter(|name| name.contains('.'))
        .collect()
}

fn name_rules<'a>(
    rules: &'a [RuleDto],
    route: &'static str,
    include_subdomains: bool,
    suffixed: &std::collections::HashSet<String>,
) -> Vec<NameRule<'a>> {
    let own_suffixes: std::collections::HashSet<String> = rules
        .iter()
        .filter(|rule| rule.enabled && rule.app_match.is_none())
        .filter_map(|rule| match rule.address_match.as_ref()? {
            address @ AddressMatchDto::SuffixDomain { .. } => folded_rule_name(address),
            _ => None,
        })
        .collect();
    rules
        .iter()
        .filter(|rule| rule.enabled && rule.app_match.is_none())
        .filter_map(|rule| {
            let address = rule.address_match.as_ref()?;
            let (written_type, value, kind) = match address {
                // Under coverage `x` is enforced as `*.x` too, unless a suffix
                // rule already names `x`: then it stays the exact name.
                AddressMatchDto::ExactFqdn { value } => (
                    "exact-fqdn",
                    value.as_str(),
                    if include_subdomains && !suffixed.contains(&folded_rule_name(address)?) {
                        NameKind::Suffix
                    } else {
                        NameKind::Exact
                    },
                ),
                // A whole top-level domain is a zone however it was written,
                // as the service decodes it.
                AddressMatchDto::SuffixDomain { suffix } => (
                    "suffix-domain",
                    suffix.as_str(),
                    if suffix.trim_matches('.').contains('.') {
                        NameKind::Suffix
                    } else {
                        NameKind::Zone
                    },
                ),
                AddressMatchDto::Zone { name } => ("zone", name.as_str(), NameKind::Zone),
                _ => return None,
            };
            let name = folded_rule_name(address)?;
            // Under coverage a zone of several labels is `*.` of its name too.
            let site_zone = kind == NameKind::Zone && name.contains('.');
            // The engine adds no sibling when this route already has the suffix.
            let without_apex = site_zone && !own_suffixes.contains(&name);
            let kind = if without_apex && include_subdomains {
                NameKind::Suffix
            } else {
                kind
            };
            (!name.is_empty()).then_some(NameRule {
                rule,
                route,
                name,
                kind,
                written_type,
                written_value: value,
                without_apex,
            })
        })
        .collect()
}

fn push_if_overlapping(narrow: &NameRule<'_>, wide: &NameRule<'_>, found: &mut Vec<RouteOverlap>) {
    // A host both rules cover: the narrow name itself, or one label below it
    // when the narrow rule is a zone and never covers its own name.
    let child = format!("x.{}", narrow.name);
    let coverage = match (
        narrow.covers(&narrow.name) && wide.covers(&narrow.name),
        narrow.covers(&child) && wide.covers(&child),
    ) {
        (true, false) => NameOverlapCoverage::ApexOnly,
        (false, true) => NameOverlapCoverage::DescendantsOnly,
        (true, true) => NameOverlapCoverage::ApexAndDescendants,
        (false, false) => return,
    };
    // Only a Block against a route: two Blocks drop the hosts either way.
    let narrow_blocks = narrow.rule.action == RuleAction::Block;
    let one_blocks = narrow_blocks != (wide.rule.action == RuleAction::Block);
    let (winner, loser, kind) = match narrow.strength().cmp(&wide.strength()) {
        Ordering::Greater => (narrow, wide, RouteOverlapKind::Nested),
        Ordering::Less => (wide, narrow, RouteOverlapKind::Nested),
        Ordering::Equal if one_blocks && narrow_blocks => {
            (narrow, wide, RouteOverlapKind::Duplicate)
        }
        Ordering::Equal if one_blocks => (wide, narrow, RouteOverlapKind::Duplicate),
        Ordering::Equal if narrow.route == PRIMARY => (narrow, wide, RouteOverlapKind::Duplicate),
        Ordering::Equal => (wide, narrow, RouteOverlapKind::Duplicate),
    };
    found.push(RouteOverlap {
        key: format!(
            "{}:{}>{}",
            coverage.key_part(),
            winner.key_part(),
            loser.key_part()
        ),
        kind,
        winner: winner.side(),
        loser: loser.side(),
        name_scope: Some(NameOverlapScope {
            name: narrow.name.clone(),
            coverage,
        }),
        block_wins_tie: one_blocks && kind == RouteOverlapKind::Duplicate,
        main_stays_when_additional_down: false,
    });
}

mod addresses;

#[cfg(test)]
mod tests;
