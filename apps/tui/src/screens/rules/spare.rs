//! `C`: automatic cleanup of exact rules covered by a wildcard.
//! The same availability gate and overlap classifier also drive the GUI.

use std::collections::{HashMap, HashSet};

use nrr_client_logic::rules_overlaps::{review_groups, ReviewGroup};
use nrr_client_logic::rules_table::RuleRow;
use nrr_client_logic::Route;
use nrr_shared::display_text::display_text;
use nrr_shared::rules_json::{CanonicalRulesJsonV1, RuleDto};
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
    book: CanonicalRulesJsonV1,
    base_revision: Option<String>,
    include_subdomains: bool,
    pairs: Vec<OverlapPair>,
    groups: Vec<ReviewGroup>,
    page: usize,
    show_details: bool,
    picking_source: bool,
    navigation_message: Option<Key>,
}

impl Inspection {
    fn new(app: &AppState) -> Option<Self> {
        let book = apply::book_of(app.rules.table.rules()).ok()?;
        let include_subdomains = include_subdomains(app);
        let pairs = find_overlaps_with_subdomains(&book, include_subdomains);
        if pairs.is_empty() {
            return None;
        }
        Some(Self {
            book,
            base_revision: app
                .rules
                .base_revision
                .clone()
                .filter(|_| !app.rules.table.is_dirty()),
            include_subdomains,
            groups: review_groups(&pairs),
            pairs,
            page: 0,
            show_details: true,
            picking_source: false,
            navigation_message: None,
        })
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

    fn page_pairs(&self) -> impl Iterator<Item = &OverlapPair> {
        self.visible_pairs().skip(self.page * LISTED).take(LISTED)
    }

    fn choices(&self) -> Vec<Key> {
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
        if self.show_details && self.page_pairs().next().is_some() {
            choices.push(text::SPARE_GO_TO_RULE);
        }
        choices
    }

    pub fn choice_count(&self) -> usize {
        if self.picking_source {
            self.page_pairs().count() + 1
        } else {
            self.choices().len()
        }
    }

    pub fn labels(&self, app: &AppState, texts: &Texts) -> Vec<String> {
        if self.picking_source {
            self.page_pairs()
                .map(|pair| overlap_line(app, texts, pair))
                .chain(std::iter::once(texts.get(text::SPARE_BACK)))
                .collect()
        } else {
            self.choices()
                .into_iter()
                .map(|key| texts.get(key))
                .collect()
        }
    }

    pub fn choose(mut self, app: &mut AppState, choice: usize) {
        self.navigation_message = None;
        if self.picking_source {
            self.picking_source = false;
            let result = self
                .page_pairs()
                .nth(choice)
                .map(|pair| self.source_position(app, pair));
            if let Some(result) = result {
                match result {
                    Ok(position) => {
                        app.rules.table.set_cursor(position);
                        return;
                    }
                    Err(reason) => self.navigation_message = Some(reason),
                }
            }
            ask(app, ChoicePurpose::InspectOverlaps(self));
            return;
        }
        match self.choices().get(choice) {
            Some(&text::SPARE_BACK) => self.page = self.page.saturating_sub(1),
            Some(&text::SPARE_NEXT) => self.page = (self.page + 1).min(self.last_page()),
            Some(&text::SPARE_SHOW_DETAILS | &text::SPARE_HIDE_DETAILS) => {
                self.show_details = !self.show_details;
                self.page = 0;
            }
            Some(&text::SPARE_GO_TO_RULE) => self.picking_source = true,
            _ => return,
        }
        ask(app, ChoicePurpose::InspectOverlaps(self));
    }

    fn source_position(&self, app: &AppState, pair: &OverlapPair) -> Result<usize, Key> {
        let table = &app.rules.table;
        if self.base_revision.is_none() || table.is_dirty() {
            return Err(text::SPARE_SOURCE_DRAFT);
        }
        if !app.link.is_connected()
            || app.rules.busy.is_some()
            || app.rules.reread_due
            || app.rules.load_error.is_some()
            || self.base_revision != app.rules.base_revision
            || self.include_subdomains != include_subdomains(app)
            || apply::book_of(table.rules()).as_ref().ok() != Some(&self.book)
        {
            return Err(text::SPARE_SOURCE_STALE);
        }
        let shown = table.visible();
        let visible_match = |route: &str, id: &str| {
            let bucket = Route::from_slug(route)?;
            if id.is_empty() {
                return None;
            }
            let mut rows = table
                .rules()
                .enumerate()
                .filter(|(_, rule)| rule.id == id && rule.target_route.bucket() == Some(bucket));
            let (master, rule) = rows.next()?;
            if rows.next().is_some() {
                return None;
            }
            let position = shown.iter().position(|&i| i == master)?;
            Some((position, rule.merge_key()))
        };
        visible_match(&pair.apex_route, &pair.apex_rule_id).ok_or(text::SPARE_SOURCE_HIDDEN)?;
        let (position, anchor) = visible_match(&pair.covered_route, &pair.covered_rule_id)
            .ok_or(text::SPARE_SOURCE_HIDDEN)?;
        if table
            .rules()
            .filter(|row| row.merge_key() == anchor)
            .count()
            != 1
        {
            return Err(text::SPARE_SOURCE_HIDDEN);
        }
        Ok(position)
    }

    pub fn details(&self, app: &AppState, texts: &Texts) -> Vec<String> {
        if self.picking_source {
            return Vec::new();
        }
        let pair_count = self.visible_pairs().count();
        let start = self.page * LISTED;
        let mut lines = vec![texts.get(text::SPARE_UNAVAILABLE)];
        if let Some(message) = self.navigation_message {
            lines.push(texts.get(message));
        }
        for pair in self.page_pairs() {
            lines.push(overlap_line(app, texts, pair));
            if self.show_details {
                if let Some(row) = self.covered_source(pair) {
                    if !row.comment.is_empty() {
                        lines.push(format!(
                            "  {}: {}",
                            texts.get(text::FIELD_COMMENT),
                            display_text(&row.comment)
                        ));
                    }
                    if let Some(origin) = &row.origin {
                        let reason = origin.reason().as_slug();
                        let site = if origin.anchor().is_empty() {
                            texts.get(text::SPARE_ORIGIN_SITE_FALLBACK)
                        } else {
                            display_text(&ace::decode(origin.anchor())).into_owned()
                        };
                        lines.push(format!(
                            "  {}",
                            texts
                                .dynamic(&format!("rules.auto-origin.{reason}"), reason)
                                .replace("{site}", &site)
                        ));
                    }
                }
            }
        }
        let remaining = LISTED - self.page_pairs().count();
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
                            ("route", route_label(app, &group.route).to_owned()),
                            ("n", group.members.len().to_string()),
                        ],
                    )
                }),
        );
        lines
    }

    fn covered_source(&self, pair: &OverlapPair) -> Option<&RuleDto> {
        let rows = match Route::from_slug(&pair.covered_route)? {
            Route::Primary => &self.book.primary,
            Route::Secondary => &self.book.secondary,
        };
        let mut matching = rows
            .iter()
            .filter(|row| !row.id.is_empty() && row.id == pair.covered_rule_id);
        let row = matching.next()?;
        matching.next().is_none().then_some(row)
    }
}

fn route_label<'a>(app: &'a AppState, route: &str) -> &'a str {
    match Route::from_slug(route) {
        Some(Route::Primary) => &app.rules.route_names[0],
        Some(Route::Secondary) => &app.rules.route_names[1],
        None => "",
    }
}

fn overlap_line(app: &AppState, texts: &Texts, pair: &OverlapPair) -> String {
    texts.fill(
        text::SPARE_OVERLAP,
        &[
            (
                "host",
                display_text(&ace::decode(&pair.covered_host)).into_owned(),
            ),
            ("apex", display_text(&ace::decode(&pair.apex)).into_owned()),
            (
                "coveredRoute",
                route_label(app, &pair.covered_route).to_owned(),
            ),
            ("apexRoute", route_label(app, &pair.apex_route).to_owned()),
        ],
    )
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
        match Inspection::new(app) {
            Some(inspection) => ask(app, ChoicePurpose::InspectOverlaps(inspection)),
            None => {
                report_unavailable(app);
            }
        }
        return true;
    }
    if refuse_when_admin_locked(app) {
        return true;
    }
    let spare = spare_rules(app);
    if spare.is_empty() {
        match Inspection::new(app) {
            Some(inspection) => ask(app, ChoicePurpose::InspectOverlaps(inspection)),
            None => app.rules.note = Some(Note::new(text::SPARE_NONE)),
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
