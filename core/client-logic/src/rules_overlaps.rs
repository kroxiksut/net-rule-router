//! Overlaps the user made on purpose (`overlapsConfirmedByOwnEdit` in
//! `pure.js`).

use std::collections::BTreeMap;

use nrr_shared::rules_overlap::{OverlapPair, RouteOverlap, RouteOverlapKind};

/// A read-only group points back to the original rules; it owns no rule data.
#[derive(Debug)]
pub struct ReviewGroup {
    pub apex: String,
    pub route: String,
    pub members: Vec<ReviewMember>,
}

/// Route-qualified identity of one original rule in the group.
#[derive(Debug)]
pub struct ReviewMember {
    pub route: String,
    pub rule_id: String,
}

pub fn review_groups(pairs: &[OverlapPair]) -> Vec<ReviewGroup> {
    let mut parents = BTreeMap::<_, &OverlapPair>::new();
    let rank = |pair: &OverlapPair| pair.apex.split('.').count();
    for pair in pairs.iter().filter(|pair| pair.redundant) {
        let parent = parents
            .entry((&pair.covered_route, &pair.covered_rule_id))
            .or_insert(pair);
        if rank(pair) > rank(parent)
            || (rank(pair) == rank(parent) && pair.apex_rule_id < parent.apex_rule_id)
        {
            *parent = pair;
        }
    }
    let mut grouped = BTreeMap::<_, Vec<ReviewMember>>::new();
    for pair in parents.into_values() {
        grouped
            .entry((&pair.apex, &pair.apex_route))
            .or_default()
            .push(ReviewMember {
                route: pair.covered_route.clone(),
                rule_id: pair.covered_rule_id.clone(),
            });
    }
    grouped
        .into_iter()
        .map(|((apex, route), members)| ReviewGroup {
            apex: apex.clone(),
            route: route.clone(),
            members,
        })
        .collect()
}

/// Keys of the pairs that a rule saved from the rule form settles by itself:
/// the saved rule sits inside a wider rule of the other route and wins. That
/// is how an exception is written, so asking "is this right?" again is noise.
///
/// Everything else still asks: a tie, a partial intersection, a block winning
/// a tie, and a new wide rule that swallows an older narrow one the user may
/// have forgotten.
pub fn confirmed_by_own_edit(overlaps: &[RouteOverlap], edited_rule_ids: &[&str]) -> Vec<String> {
    overlaps
        .iter()
        .filter(|o| {
            o.kind == RouteOverlapKind::Nested
                && !o.block_wins_tie
                && edited_rule_ids.contains(&o.winner.rule_id.as_str())
        })
        .map(|o| o.key.clone())
        .collect()
}

/// The pairs one rule takes part in, on either side.
pub fn overlaps_of_rule<'a>(
    overlaps: &'a [RouteOverlap],
    rule_id: &'a str,
) -> impl Iterator<Item = &'a RouteOverlap> + 'a {
    overlaps
        .iter()
        .filter(move |o| o.winner.rule_id == rule_id || o.loser.rule_id == rule_id)
}
