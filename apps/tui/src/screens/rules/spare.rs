//! `C`: automatic cleanup of exact rules covered by a wildcard.
//! The same availability gate and overlap classifier also drive the GUI.

use std::collections::{HashMap, HashSet};

use nrr_client_logic::rules_overlaps::{review_groups, ReviewGroup};
use nrr_client_logic::rules_table::RuleRow;
use nrr_client_logic::Route;
use nrr_shared::display_text::display_text;
use nrr_shared::rules_overlap::{
    find_overlaps_with_subdomains, OverlapPair, AUTOMATIC_CLEANUP_AVAILABLE,
};

use super::{
    ace, apply, ask, include_subdomains, locked, refuse_when_admin_locked, text, ChoicePurpose,
    Note,
};
use crate::i18n::{Key, Texts};
use crate::state::AppState;

/// Covered rules listed in the question before the rest are counted.
const LISTED: usize = 8;

fn cleanup_available(_app: &AppState) -> bool {
    #[cfg(test)]
    if _app.rules.allow_cleanup_in_test {
        return true;
    }
    AUTOMATIC_CLEANUP_AVAILABLE
}

fn cleanup_eligible(_app: &AppState, pair: &OverlapPair) -> bool {
    #[cfg(test)]
    if _app.rules.cleanup_eligibility_in_test {
        return pair.redundant;
    }
    pair.redundant && pair.cleanup_eligible
}

fn report_unavailable(app: &mut AppState) -> bool {
    if cleanup_available(app) {
        return false;
    }
    app.rules.note = Some(Note::new(text::SPARE_UNAVAILABLE));
    true
}

#[derive(Debug)]
pub struct Inspection {
    pairs: Vec<OverlapPair>,
    groups: Vec<ReviewGroup>,
    page: usize,
    show_details: bool,
}

impl Inspection {
    fn new(pairs: Vec<OverlapPair>) -> Self {
        Self {
            groups: review_groups(&pairs),
            pairs,
            page: 0,
            show_details: true,
        }
    }

    fn visible_pairs(&self) -> impl Iterator<Item = &OverlapPair> {
        self.pairs
            .iter()
            .filter(|pair| self.show_details || !pair.redundant)
    }

    fn visible_groups(&self) -> &[ReviewGroup] {
        if self.show_details {
            &[]
        } else {
            &self.groups
        }
    }

    fn last_page(&self) -> usize {
        (self.visible_pairs().count() + self.visible_groups().len()).saturating_sub(1) / LISTED
    }

    pub fn choices(&self) -> Vec<Key> {
        let mut choices = vec![text::SPARE_CLOSE];
        if self.last_page() > 0 {
            choices.extend([text::SPARE_BACK, text::SPARE_NEXT]);
        }
        if !self.groups.is_empty() {
            choices.push(if self.show_details {
                text::SPARE_HIDE_DETAILS
            } else {
                text::SPARE_SHOW_DETAILS
            });
        }
        choices
    }

    pub fn choose(mut self, app: &mut AppState, choice: usize) {
        match self.choices().get(choice) {
            Some(&text::SPARE_BACK) => self.page = self.page.saturating_sub(1),
            Some(&text::SPARE_NEXT) => self.page = (self.page + 1).min(self.last_page()),
            Some(&text::SPARE_SHOW_DETAILS | &text::SPARE_HIDE_DETAILS) => {
                self.show_details = !self.show_details;
                self.page = 0;
            }
            _ => return,
        }
        ask(app, ChoicePurpose::InspectOverlaps(self));
    }

    pub fn details(&self, app: &AppState, texts: &Texts) -> Vec<String> {
        let route_label = |route: &str| match Route::from_slug(route) {
            Some(Route::Primary) => app.rules.route_names[0].as_str(),
            Some(Route::Secondary) => app.rules.route_names[1].as_str(),
            None => "",
        };
        let pairs = self.visible_pairs();
        let pair_count = self.visible_pairs().count();
        let start = self.page * LISTED;
        let mut lines = vec![texts.get(text::SPARE_UNAVAILABLE)];
        lines.extend(pairs.skip(start).take(LISTED).map(|pair| {
            texts.fill(
                text::SPARE_OVERLAP,
                &[
                    (
                        "host",
                        display_text(&ace::decode(&pair.covered_host)).into_owned(),
                    ),
                    ("apex", display_text(&ace::decode(&pair.apex)).into_owned()),
                    ("coveredRoute", route_label(&pair.covered_route).to_owned()),
                    ("apexRoute", route_label(&pair.apex_route).to_owned()),
                ],
            )
        }));
        let remaining = LISTED + 1 - lines.len();
        lines.extend(
            self.visible_groups()
                .iter()
                .skip(start.saturating_sub(pair_count))
                .take(remaining)
                .map(|group| {
                    texts.fill(
                        text::SPARE_GROUP,
                        &[
                            ("apex", display_text(&ace::decode(&group.apex)).into_owned()),
                            ("route", route_label(&group.route).to_owned()),
                            ("n", group.members.len().to_string()),
                        ],
                    )
                }),
        );
        lines
    }
}

/// One spare rule and the wildcard that covers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spare {
    bucket: Route,
    covered: RuleRow,
    covering: RuleRow,
    include_subdomains: bool,
    host: String,
    apex: String,
}

/// The spare rules on screen, one entry per rule; none when the list is one
/// the wire refuses, so there is nothing to compare.
pub fn spare_rules(app: &AppState) -> Vec<Spare> {
    if !cleanup_available(app) {
        return Vec::new();
    }
    let Ok(book) = apply::book_of(app.rules.table.rules()) else {
        return Vec::new();
    };
    let rows_by_id: HashMap<_, _> = app
        .rules
        .table
        .rules()
        .map(|row| (row.id.as_str(), row))
        .collect();
    let include_subdomains = include_subdomains(app);
    let mut out = Vec::new();
    let mut listed = HashSet::new();
    for pair in find_overlaps_with_subdomains(&book, include_subdomains)
        .into_iter()
        .filter(|pair| cleanup_eligible(app, pair))
    {
        let Some(bucket) = Route::from_slug(&pair.covered_route) else {
            continue;
        };
        let (Some(&covered), Some(&covering)) = (
            rows_by_id.get(pair.covered_rule_id.as_str()),
            rows_by_id.get(pair.apex_rule_id.as_str()),
        ) else {
            continue;
        };
        // A host under two wildcards is one rule to remove, not two.
        if !listed.insert(covered.id.as_str()) {
            continue;
        }
        out.push(Spare {
            bucket,
            covered: covered.clone(),
            covering: covering.clone(),
            include_subdomains,
            host: pair.covered_host,
            apex: pair.apex,
        });
    }
    out
}

/// `C`: ask before removing; nothing to remove is said, not silently ignored.
pub fn start(app: &mut AppState) -> bool {
    if locked(app) {
        return true;
    }
    if !cleanup_available(app) {
        let pairs = apply::book_of(app.rules.table.rules())
            .map(|book| find_overlaps_with_subdomains(&book, include_subdomains(app)))
            .unwrap_or_default();
        if pairs.is_empty() {
            report_unavailable(app);
        } else {
            ask(app, ChoicePurpose::InspectOverlaps(Inspection::new(pairs)));
        }
        return true;
    }
    if refuse_when_admin_locked(app) {
        return true;
    }
    let spare = spare_rules(app);
    if spare.is_empty() {
        let pairs = apply::book_of(app.rules.table.rules())
            .map(|book| find_overlaps_with_subdomains(&book, include_subdomains(app)))
            .unwrap_or_default();
        if pairs.is_empty() {
            app.rules.note = Some(Note::new(text::SPARE_NONE));
        } else {
            ask(app, ChoicePurpose::InspectOverlaps(Inspection::new(pairs)));
        }
    } else {
        ask(app, ChoicePurpose::RemoveSpare(spare));
    }
    true
}

/// The answer "remove": recheck permission, classification and both records.
pub fn remove(app: &mut AppState, spare: &[Spare]) {
    if locked(app) || refuse_when_admin_locked(app) || report_unavailable(app) {
        return;
    }
    let current = spare_rules(app);
    let still_spare: HashMap<_, _> = current
        .iter()
        .map(|s| ((s.bucket, s.covered.id.as_str()), s))
        .collect();
    let table = &mut app.rules.table;
    let mut at: Vec<usize> = spare
        .iter()
        .filter(|&s| still_spare.get(&(s.bucket, s.covered.id.as_str())).copied() == Some(s))
        .filter_map(|s| table.find(s.bucket, &s.covered.id))
        .collect();
    at.sort_unstable();
    at.dedup();
    for i in at.iter().rev() {
        table.rows.remove(*i);
    }
    table.clamp_cursor();
    if !at.is_empty() {
        app.rules.note = Some(Note::counted(text::SPARE_REMOVED, at.len()));
    }
}

/// The question's details: why removing is safe, then the rules it removes.
pub fn details(spare: &[Spare], texts: &Texts) -> Vec<String> {
    let mut lines = vec![texts.get(text::SPARE_BODY)];
    for s in spare.iter().take(LISTED) {
        lines.push(texts.fill(
            text::SPARE_ITEM,
            &[
                ("host", display_text(&ace::decode(&s.host)).into_owned()),
                ("apex", display_text(&ace::decode(&s.apex)).into_owned()),
            ],
        ));
    }
    let more = spare.len().saturating_sub(LISTED);
    if more > 0 {
        lines.push(texts.fill(text::OVERLAPS_MORE, &[("count", more.to_string())]));
    }
    lines
}

/// The line on the rules screen while there is something to remove.
pub fn offer(spare: usize, texts: &Texts) -> String {
    format!(
        "C: {}",
        texts.fill(text::SPARE_ACTION, &[("n", spare.to_string())])
    )
}
