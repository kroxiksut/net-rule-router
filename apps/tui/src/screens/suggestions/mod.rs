//! Screen 6, suggested addresses: what the sites you route turned out to
//! need, grouped by domain, with the main route's verdict where it is known.
//! The answers are the GUI's: add, don't suggest again, allow again, add and
//! switch to automatic mode, and the main-route check. Grouping, filters and
//! order come from `nrr-client-logic`, the port of the GUI's own helpers.
//!
//! The list is re-read on every visit and on every `auto-rule-candidates-changed`
//! push, never patched locally: the service re-derives its pending set.

mod episodes;
mod keys;
mod managed_requests;
#[cfg(test)]
pub(crate) mod tests;

use crossterm::event::{KeyCode, KeyEvent};
use nrr_client_logic::auto_rules::{
    count_dismissed_hosts, count_served_by_main_link, filter_by_status, filter_served_by_main_link,
    group_rows, notice_due, notice_kind, rows_shown_by_default, sort_groups, HostStatus,
    NoticeKind, SortMode, SuggestionGroup, SuggestionHost,
};
use nrr_client_logic::route_policy::build_full_update_request;
use nrr_ipc_client::{ipc_error_to_wire, ipc_operation_timeout, IpcClient};
use nrr_shared::display_text::display_text;
use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_payloads::{
    AutoRuleCandidateDto, AutoRuleCandidatesActionRequest, AutoRuleCandidatesActionResponse,
    AutoRuleCandidatesListResponse, AutoRuleCandidatesProbeRequest,
    AutoRuleCandidatesProbeResponse, AutoRuleDismissedEntryDto, AutoRuleDismissedListResponse,
    AutoRuleDismissedRestoreRequest, AutoRuleDismissedRestoreResponse, DiscoveryEpisodeDto,
    DiscoveryFeedbackRequest, DiscoveryFeedbackResponse,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};

use super::{Screen, ScreenId};
use crate::backend::{Job, Reply};
use crate::i18n::{Key, Texts};
use crate::keys as common;
use crate::state::{AppState, Focus};
use crate::view::{Panel, ScreenView, Segment, ViewLine};

/// Sites named in a group's "needed by" line before the rest are counted.
const CONSUMERS_SHOWN: usize = 3;
/// Observed names spelled out in the reach line before the rest are counted.
const MEMBERS_SHOWN: usize = 4;
const AUTO_MODE: &str = "auto";

/// A failed call, as the client words it: the slug picks the localized text,
/// the message stands in when this build has none for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallError {
    pub code: String,
    pub message: String,
}

impl CallError {
    pub fn text(&self, texts: &Texts) -> String {
        let fallback = if self.message.is_empty() {
            self.code.as_str()
        } else {
            self.message.as_str()
        };
        crate::screens::binding::with_alert_hint(
            &self.code,
            texts.dynamic(&format!("errors.{}", self.code), fallback),
            texts,
        )
    }
}

/// One call with a typed request and answer, on the jobs thread.
pub fn call<T: DeserializeOwned>(
    client: &dyn IpcClient,
    op: IpcOperationName,
    request: &impl Serialize,
) -> Result<T, CallError> {
    let payload = serde_json::to_value(request).map_err(|e| CallError {
        code: "serialization-failed".into(),
        message: e.to_string(),
    })?;
    let answer = client
        .call(op, payload, ipc_operation_timeout(op))
        .map_err(|e| {
            let (code, message) = ipc_error_to_wire(&e);
            CallError {
                code: code.to_owned(),
                message,
            }
        })?;
    serde_json::from_value(answer).map_err(|e| CallError {
        code: "bad-response".into(),
        message: e.to_string(),
    })
}

/// What the last answer did, worded when drawn.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Note {
    Added(u32),
    Declined(u32),
    Restored(u32),
    Forgotten(u32),
    AutoOn,
    CheckStarted(u32),
    CheckNothing,
    Failed(CallError),
    NoItem(usize),
    /// Line mode: the item printed under that number is no longer offered.
    Gone(usize),
    NothingToDo(usize),
    Cancelled,
    Offline,
    /// The baseline is on the Rules screen; additions go to the caller's own.
    OwnRulesOnly,
    ManagedLocked,
    ManagedRecoveryRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Add,
    /// Add as the site in every zone, where the offer names one.
    AddAnyZone,
    Never,
    Restore,
    /// Forget the item and its answer, so it can be offered again.
    Forget,
    /// Add, and from now on add without asking — after a yes.
    Always,
}

#[derive(Debug, Default)]
pub struct Suggestions {
    managed_requests: managed_requests::ManagedRequests,
    candidates: Vec<AutoRuleCandidateDto>,
    dismissed: Vec<AutoRuleDismissedEntryDto>,
    inert_dropped: u64,
    inert_sample: Vec<String>,
    discovery_episodes: Vec<DiscoveryEpisodeDto>,
    discovery_omitted: u64,
    discovery_limitations: Vec<String>,
    episodes_open: bool,
    /// Offers shown by default, as the service last counted them.
    pending_count: u64,
    loaded: bool,
    loading: bool,
    /// A re-read asked for while one was in flight.
    reload_owed: bool,
    /// An announcement about a site the list did not hold yet, told once the
    /// list is read: `(top anchor, pending count)`.
    announce_owed: Option<(String, u64)>,
    /// A paced ready batch gets one local retry, without another server push.
    notice_retry: Option<(i64, String, u64)>,
    notice_retry_in_flight: bool,
    /// Names in the current feed batch; a new name takes room before old ones.
    notice_batch: Vec<String>,
    /// Index into the shown groups, as last put; read through
    /// [`Suggestions::chosen`].
    selected: usize,
    /// The chosen group ([`group_key`]): the list is re-read on every change,
    /// so a position alone would soon name another site.
    selected_key: Option<String>,
    /// Line mode: the groups as last printed, so a typed number names the
    /// site the user read under it.
    printed: Vec<String>,
    show_dismissed: bool,
    show_served: bool,
    sort: SortMode,
    /// The domain whose "add automatically from now on" waits for a yes.
    confirm: Option<String>,
    /// "Forget them all" waits for a yes.
    clearing: bool,
    /// What the list is narrowed to, and a search being typed.
    query: String,
    typing: Option<String>,
    typing_host: bool,
    /// Only what this site relies on, by its exact name; empty shows all.
    consumer: String,
    /// Groups marked for one answer to all, by [`group_key`].
    marked: std::collections::BTreeSet<String>,
    probing: bool,
    note: Option<Note>,
    reload_hint: bool,
}

impl Suggestions {
    /// The groups as listed, in the GUI's filter order.
    fn shown(&self) -> Vec<SuggestionGroup> {
        let merged = group_rows(&self.candidates, &self.dismissed);
        let by_status = filter_by_status(&merged, self.show_dismissed);
        let served = filter_served_by_main_link(&by_status, self.show_served);
        let by_consumer = nrr_client_logic::auto_rules::filter_by_consumer(&served, &self.consumer);
        let found = if self.query.is_empty() {
            by_consumer
        } else {
            nrr_client_logic::auto_rules::search(&by_consumer, &self.query)
        };
        sort_groups(&found, self.sort)
    }

    /// Where the chosen group stands in `shown`; a group that has left the
    /// list leaves the position as it was.
    fn chosen(&self, shown: &[SuggestionGroup]) -> usize {
        if let Some(key) = &self.selected_key {
            if let Some(at) = shown.iter().position(|g| group_key(g) == *key) {
                return at;
            }
        }
        self.selected.min(shown.len().saturating_sub(1))
    }

    fn select(&mut self, index: usize, shown: &[SuggestionGroup]) {
        self.selected = index.min(shown.len().saturating_sub(1));
        self.selected_key = shown.get(self.selected).map(group_key);
    }
}

/// A group's identity across re-reads: its site, or its program.
fn group_key(group: &SuggestionGroup) -> String {
    format!("{}|{}", u8::from(group.is_app), group.domain)
}

pub struct SuggestionsScreen;

pub(crate) fn managed_policy_status_changed(
    app: &mut AppState,
    status: Option<&nrr_shared::ipc_payloads::ManagedPolicyStatusResponse>,
) {
    managed_requests::invalidate_for_status(app, status);
}

/// The service's count, the one the tray menu and the window's sidebar show.
fn list_title(app: &AppState, texts: &Texts) -> String {
    match app.suggestions.pending_count {
        0 => texts.get(keys::LIST_TITLE),
        count => texts.fill(keys::LIST_TITLE_COUNTED, &[("count", count.to_string())]),
    }
}

impl Screen for SuggestionsScreen {
    fn view(&self, app: &AppState, texts: &Texts) -> ScreenView {
        if app.suggestions.managed_requests.open {
            return ScreenView {
                title: texts.get(ScreenId::Suggestions.title()),
                panels: vec![Panel {
                    title: texts.get(managed_requests::TITLE),
                    lines: managed_requests::lines(app, texts),
                    feed: true,
                }],
            };
        }
        ScreenView {
            title: texts.get(ScreenId::Suggestions.title()),
            panels: vec![
                Panel {
                    title: texts.get(keys::TITLE),
                    lines: head_lines(app, texts),
                    feed: false,
                },
                Panel {
                    title: if app.suggestions.episodes_open {
                        texts.get(episodes::TITLE)
                    } else {
                        list_title(app, texts)
                    },
                    lines: if app.suggestions.episodes_open {
                        episodes::lines(
                            &app.suggestions.discovery_episodes,
                            app.suggestions.discovery_omitted,
                            &app.suggestions.discovery_limitations,
                            texts,
                        )
                    } else {
                        list_lines(app, texts)
                    },
                    feed: true,
                },
            ],
        }
    }

    fn help(&self) -> &'static [Key] {
        keys::HELP_KEYS
    }

    fn plain_help(&self) -> &'static [Key] {
        keys::PLAIN_KEYS
    }

    fn on_show(&self, app: &mut AppState) {
        if app.link.is_connected() {
            app.outbox.push(crate::screens::managed_policy::status_job(
                app.dns_connection_generation,
            ));
            load(app);
        }
    }

    fn takes_focus(&self) -> bool {
        true
    }

    fn captures_keys(&self, app: &AppState) -> bool {
        let s = &app.suggestions;
        s.confirm.is_some()
            || s.clearing
            || s.typing.is_some()
            || s.managed_requests.input.is_some()
    }

    fn text_target(&self, app: &AppState) -> crate::paste::TextTarget {
        if app.suggestions.typing.is_some() || app.suggestions.managed_requests.input.is_some() {
            crate::paste::TextTarget::Line
        } else {
            crate::paste::TextTarget::None
        }
    }

    fn on_key(&self, app: &mut AppState, key: KeyEvent) -> bool {
        if app.suggestions.managed_requests.open {
            return managed_requests::on_key(app, key);
        }
        let typing_host = app.suggestions.typing_host;
        if let Some(buffer) = app.suggestions.typing.as_mut() {
            if typing_host && buffer.len() >= 253 && matches!(key.code, KeyCode::Char(_)) {
                return true;
            }
            match crate::screens::inspect::edit(buffer, key) {
                crate::screens::inspect::Edit::Typing => {}
                crate::screens::inspect::Edit::Done(text) => {
                    app.suggestions.typing = None;
                    app.suggestions.typing_host = false;
                    if typing_host {
                        check_entered_site(app, &text);
                    } else {
                        set_query(app, &text);
                    }
                }
                crate::screens::inspect::Edit::Cancelled => {
                    app.suggestions.typing = None;
                    app.suggestions.typing_host = false;
                }
            }
            return true;
        }
        if key.code == KeyCode::Char('u')
            && !app.suggestions.clearing
            && app.suggestions.confirm.is_none()
        {
            managed_requests::toggle(app);
            return true;
        }
        if app.suggestions.episodes_open
            && !app.suggestions.clearing
            && app.suggestions.confirm.is_none()
        {
            return match key.code {
                KeyCode::Char(letter @ ('e' | 'h')) => command(app, letter, 0),
                KeyCode::Up => {
                    app.scroll = app.scroll.saturating_sub(1);
                    true
                }
                KeyCode::Down => {
                    app.scroll = app.scroll.saturating_add(1);
                    true
                }
                KeyCode::Home => {
                    app.scroll = 0;
                    true
                }
                _ => false,
            };
        }
        if app.suggestions.clearing {
            return match key.code {
                KeyCode::Char('y') => {
                    forget_all(app);
                    true
                }
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('n') => {
                    app.suggestions.clearing = false;
                    app.suggestions.note = Some(Note::Cancelled);
                    true
                }
                _ => false,
            };
        }
        if app.suggestions.confirm.is_some() {
            return match key.code {
                KeyCode::Char('y') => {
                    confirm_always(app);
                    true
                }
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('n') => {
                    cancel_always(app);
                    true
                }
                _ => false,
            };
        }
        let shown = app.suggestions.shown();
        let count = shown.len();
        let selected = app.suggestions.chosen(&shown);
        match key.code {
            KeyCode::Up => move_to(app, selected.saturating_sub(1), &shown),
            KeyCode::Down => move_to(app, selected + 1, &shown),
            KeyCode::Home => move_to(app, 0, &shown),
            KeyCode::End => move_to(app, count.saturating_sub(1), &shown),
            KeyCode::Char(c) => return command(app, c, selected),
            _ => return false,
        }
        true
    }

    fn on_line(&self, app: &mut AppState, line: &str) -> bool {
        if app.suggestions.managed_requests.open {
            return managed_requests::on_line(app, line);
        }
        if !app.suggestions.clearing && app.suggestions.confirm.is_none() {
            if line.trim() == "u" {
                managed_requests::toggle(app);
                return true;
            }
            if line.trim() == "e" {
                return command(app, 'e', 0);
            }
            if let Some(host) = line.trim().strip_prefix("h ") {
                check_entered_site(app, host);
                return true;
            }
            if app.suggestions.episodes_open {
                return false;
            }
        }
        if app.suggestions.clearing {
            match line.trim() {
                "y" => forget_all(app),
                "n" => {
                    app.suggestions.clearing = false;
                    app.suggestions.note = Some(Note::Cancelled);
                }
                _ => return false,
            }
            return true;
        }
        if let Some(query) = line.trim().strip_prefix('/') {
            set_query(app, query);
            return true;
        }
        if let Some(rest) = line.trim().strip_prefix('p') {
            if rest.is_empty() || rest.starts_with(' ') {
                set_consumer(app, rest.trim());
                return true;
            }
        }
        if app.suggestions.confirm.is_some() {
            match line.trim() {
                "y" => confirm_always(app),
                "n" => cancel_always(app),
                _ => return false,
            }
            return true;
        }
        let mut chars = line.trim().chars();
        let Some(letter) = chars.next() else {
            return false;
        };
        let rest = chars.as_str().trim();
        if rest.is_empty() {
            return matches!(letter, 'c' | 's' | 'v' | 'o' | 'x') && command(app, letter, 0);
        }
        if !matches!(letter, 'a' | 'z' | 'n' | 'r' | 'm' | 'k' | 'f' | '*') {
            return false;
        }
        let Ok(number) = rest.parse::<usize>() else {
            return false;
        };
        let shown = app.suggestions.shown();
        let now: Vec<String> = shown.iter().map(group_key).collect();
        match super::numbered_now(&app.suggestions.printed, &now, number) {
            super::Numbered::At(at) => {
                app.suggestions.select(at, &shown);
                command(app, letter, at)
            }
            super::Numbered::Gone => {
                app.suggestions.note = Some(Note::Gone(number));
                true
            }
            super::Numbered::NoSuch => {
                app.suggestions.note = Some(Note::NoItem(number));
                true
            }
        }
    }

    fn plain_prompt(&self, app: &AppState) -> Option<Key> {
        if app.suggestions.managed_requests.open {
            return managed_requests::prompt(app);
        }
        if app.suggestions.clearing {
            return Some(keys::CLEAR_PROMPT);
        }
        app.suggestions
            .confirm
            .as_ref()
            .map(|_| keys::CONFIRM_PROMPT)
    }

    fn on_printed(&self, app: &mut AppState) {
        app.suggestions.printed =
            if app.suggestions.episodes_open || app.suggestions.managed_requests.open {
                Vec::new()
            } else {
                app.suggestions.shown().iter().map(group_key).collect()
            };
    }
}

fn move_to(app: &mut AppState, index: usize, shown: &[SuggestionGroup]) {
    app.suggestions.select(index, shown);
    app.scroll = scroll_for(&app.suggestions);
}

/// The list's first row of the chosen item, so moving keeps it in view.
fn scroll_for(state: &Suggestions) -> u16 {
    let shown = state.shown();
    let rows: usize = shown
        .iter()
        .take(state.chosen(&shown))
        .map(group_line_count)
        .sum();
    u16::try_from(rows).unwrap_or(u16::MAX)
}

/// A screen letter; `index` is the item it acts on. `false` for a letter the
/// screen does not use.
fn command(app: &mut AppState, letter: char, index: usize) -> bool {
    let action = match letter {
        'e' => {
            app.suggestions.episodes_open = !app.suggestions.episodes_open;
            app.scroll = 0;
            return true;
        }
        'h' => {
            app.suggestions.typing_host = true;
            app.suggestions.typing = Some(String::new());
            return true;
        }
        'a' => Action::Add,
        'z' => Action::AddAnyZone,
        'n' => Action::Never,
        'r' => Action::Restore,
        'f' => Action::Forget,
        'm' => Action::Always,
        'x' => {
            start_clearing(app);
            return true;
        }
        ' ' | '*' => {
            toggle_mark(app, index);
            return true;
        }
        'p' => {
            let shown = app.suggestions.shown();
            let first = shown
                .get(index)
                .and_then(|g| g.consumers.first())
                .map(|c| c.hostname.clone());
            match (app.suggestions.consumer.is_empty(), first) {
                (false, _) => set_consumer(app, ""),
                (true, Some(site)) => set_consumer(app, &site),
                (true, None) => app.suggestions.note = Some(Note::NothingToDo(index + 1)),
            }
            return true;
        }
        '/' => {
            app.suggestions.typing_host = false;
            app.suggestions.typing = Some(app.suggestions.query.clone());
            return true;
        }
        'c' => {
            probe(app);
            return true;
        }
        'k' => return check_site(app, index),
        's' => {
            app.suggestions.show_dismissed = !app.suggestions.show_dismissed;
            reselect(app);
            return true;
        }
        'v' => {
            app.suggestions.show_served = !app.suggestions.show_served;
            reselect(app);
            return true;
        }
        'o' => {
            app.suggestions.sort = app.suggestions.sort.next();
            reselect(app);
            return true;
        }
        _ => return false,
    };
    act(app, action, index);
    true
}

/// "Is it us or the site?" for a site the user opened that kept failing on
/// the main route; checked in Diagnostics. `false` for any other item.
fn check_site(app: &mut AppState, index: usize) -> bool {
    let shown = app.suggestions.shown();
    let Some(site) = shown.get(index).and_then(|group| {
        group
            .hosts
            .iter()
            .find(|h| nrr_client_logic::site_notice::site_offer_reach(&h.signal, None).is_some())
            .map(|h| h.match_value.clone())
    }) else {
        return false;
    };
    app.open(crate::screens::ScreenId::Diagnostics);
    crate::screens::inspect::diagnostics::check_site(app, &site);
    true
}

fn check_entered_site(app: &mut AppState, host: &str) {
    if host.trim().is_empty() {
        return;
    }
    app.open(crate::screens::ScreenId::Diagnostics);
    crate::screens::inspect::diagnostics::check_site(app, host.trim());
}

/// After the list changed shape: the first item, at the top.
fn reselect(app: &mut AppState) {
    let shown = app.suggestions.shown();
    app.suggestions.select(0, &shown);
    app.scroll = 0;
}

fn act(app: &mut AppState, action: Action, index: usize) {
    if refuse_managed_mutation(app) {
        return;
    }
    if !app.link.is_connected() {
        app.suggestions.note = Some(Note::Offline);
        return;
    }
    let Some(group) = app.suggestions.shown().into_iter().nth(index) else {
        app.suggestions.note = Some(Note::NoItem(index + 1));
        return;
    };
    let marked = &app.suggestions.marked;
    let batch: Vec<SuggestionGroup> = if marked.is_empty() || action == Action::Always {
        vec![group.clone()]
    } else {
        app.suggestions
            .shown()
            .into_iter()
            .filter(|g| marked.contains(&group_key(g)))
            .collect()
    };
    let ids: Vec<String> = batch
        .iter()
        .flat_map(|group| ids_for(action, group))
        .collect();
    let any_site_missing = matches!(action, Action::AddAnyZone)
        && batch
            .iter()
            .any(|g| nrr_client_logic::auto_rules::any_zone_site(g).is_empty());
    if ids.is_empty() || any_site_missing {
        app.suggestions.note = Some(Note::NothingToDo(index + 1));
        return;
    }
    // Additions land in the caller's own rules; with the baseline on the Rules
    // screen the set written would not be the set shown.
    if app.rules.baseline && !matches!(action, Action::Never | Action::Restore | Action::Forget) {
        app.suggestions.note = Some(Note::OwnRulesOnly);
        return;
    }
    match action {
        // Unattended writes are worth a real yes; nothing changes before it.
        Action::Always => {
            app.suggestions.confirm = Some(group.domain);
            app.suggestions.note = None;
        }
        Action::Add => app.outbox.push(accept_job(ids, false)),
        Action::AddAnyZone => app.outbox.push(accept_job(ids, true)),
        Action::Never => app.outbox.push(dismiss_job(ids)),
        Action::Restore => app.outbox.push(restore_job(ids)),
        Action::Forget => app.outbox.push(forget_job(ids)),
    }
    app.suggestions.marked.clear();
}

fn managed_locked(app: &AppState) -> bool {
    nrr_client_logic::managed_policy::managed_policy_view(app.rules.managed_policy_status.as_ref())
        .rules_locked
}

fn refuse_managed_mutation(app: &mut AppState) -> bool {
    if managed_locked(app) {
        app.suggestions.note = Some(if app.rules.managed_recovery_required() {
            Note::ManagedRecoveryRequired
        } else {
            Note::ManagedLocked
        });
        return true;
    }
    false
}

/// The ids one answer sends for a group.
fn ids_for(action: Action, group: &SuggestionGroup) -> Vec<String> {
    match action {
        Action::Restore => group.dismissed_ids.clone(),
        Action::Forget => group
            .pending_ids
            .iter()
            .chain(&group.dismissed_ids)
            .cloned()
            .collect(),
        _ => group.pending_ids.clone(),
    }
}

/// Space, or `*` and a number: the item joins or leaves the marked set.
fn toggle_mark(app: &mut AppState, index: usize) {
    let shown = app.suggestions.shown();
    let Some(group) = shown.get(index) else {
        app.suggestions.note = Some(Note::NoItem(index + 1));
        return;
    };
    let key = group_key(group);
    if !app.suggestions.marked.remove(&key) {
        app.suggestions.marked.insert(key);
    }
    app.suggestions.note = None;
}

/// Only what `site` relies on; an empty name shows everything again.
fn set_consumer(app: &mut AppState, site: &str) {
    app.suggestions.consumer = site.to_owned();
    reselect(app);
}

/// A new search; the list starts again from its first item.
fn set_query(app: &mut AppState, query: &str) {
    app.suggestions.query = query.trim().to_owned();
    reselect(app);
}

/// "Forget them all" asks first: every suggestion the service holds goes,
/// not only what a search or a filter shows.
fn start_clearing(app: &mut AppState) {
    if refuse_managed_mutation(app) {
        return;
    }
    if !app.link.is_connected() {
        app.suggestions.note = Some(Note::Offline);
        return;
    }
    if all_ids(&app.suggestions).is_empty() {
        app.suggestions.note = Some(Note::NothingToDo(0));
        return;
    }
    app.suggestions.clearing = true;
    app.suggestions.note = None;
}

fn all_ids(state: &Suggestions) -> Vec<String> {
    group_rows(&state.candidates, &state.dismissed)
        .into_iter()
        .flat_map(|g| g.pending_ids.into_iter().chain(g.dismissed_ids))
        .collect()
}

fn forget_all(app: &mut AppState) {
    app.suggestions.clearing = false;
    if refuse_managed_mutation(app) {
        return;
    }
    let ids = all_ids(&app.suggestions);
    if ids.is_empty() || !app.link.is_connected() {
        app.suggestions.note = Some(Note::Offline);
        return;
    }
    app.outbox.push(forget_job(ids));
}

fn confirm_always(app: &mut AppState) {
    let Some(domain) = app.suggestions.confirm.take() else {
        return;
    };
    if refuse_managed_mutation(app) {
        return;
    }
    let ids = app
        .suggestions
        .shown()
        .into_iter()
        .find(|g| g.domain == domain)
        .map(|g| g.pending_ids)
        .unwrap_or_default();
    if !app.link.is_connected() {
        app.suggestions.note = Some(Note::Offline);
        return;
    }
    app.outbox.push(always_job(ids));
}

fn cancel_always(app: &mut AppState) {
    app.suggestions.confirm = None;
    app.suggestions.note = Some(Note::Cancelled);
}

// ── Service calls ────────────────────────────────────────────────────────────

/// Re-read both lists; a request while one is in flight is owed, not dropped.
pub fn load(app: &mut AppState) {
    if app.suggestions.managed_requests.open {
        managed_requests::load(app);
    }
    let state = &mut app.suggestions;
    if state.loading {
        state.reload_owed = true;
        return;
    }
    state.loading = true;
    app.outbox.push(Box::new(|client: &dyn IpcClient| {
        let empty = Map::new();
        let pending: Result<AutoRuleCandidatesListResponse, _> =
            call(client, IpcOperationName::AutoRuleCandidatesList, &empty);
        let answered: Result<AutoRuleDismissedListResponse, _> =
            call(client, IpcOperationName::AutoRuleDismissedList, &empty);
        Reply::new(move |app| loaded(app, pending, answered))
    }));
}

fn loaded(
    app: &mut AppState,
    pending: Result<AutoRuleCandidatesListResponse, CallError>,
    answered: Result<AutoRuleDismissedListResponse, CallError>,
) {
    let state = &mut app.suggestions;
    state.loading = false;
    match (pending, answered) {
        (Ok(pending), Ok(answered)) => {
            state.candidates = pending.candidates;
            state.pending_count = pending.pending_count;
            state.inert_dropped = pending.inert_dropped;
            state.inert_sample = pending.inert_sample;
            state.discovery_episodes = pending.discovery_episodes;
            state.discovery_omitted = pending.discovery_omitted;
            state.discovery_limitations = pending.discovery_limitations;
            if state.candidates.is_empty()
                && !state.discovery_episodes.is_empty()
                && !state.clearing
                && state.confirm.is_none()
            {
                state.episodes_open = true;
            }
            state.dismissed = answered.dismissed;
            state.loaded = true;
            let shown = state.shown();
            let at = state.chosen(&shown);
            state.select(at, &shown);
        }
        (Err(error), _) | (_, Err(error)) => {
            state.note = Some(Note::Failed(error));
            if std::mem::take(&mut state.notice_retry_in_flight) {
                state.announce_owed = None;
            }
        }
    }
    if std::mem::take(&mut state.reload_owed) {
        load(app);
    }
}

/// The answer's own outcome, then a fresh list.
fn finish(app: &mut AppState, note: Result<Note, CallError>) {
    app.suggestions.note = Some(note.unwrap_or_else(Note::Failed));
    load(app);
}

#[cfg(test)]
pub(crate) fn accept_job_for_tests(ids: Vec<String>) -> Job {
    accept_job(ids, false)
}

#[cfg(test)]
pub(crate) fn dismiss_job_for_tests(ids: Vec<String>) -> Job {
    dismiss_job(ids)
}

fn accept_job(ids: Vec<String>, as_any_zone: bool) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        let accepted = ids.clone();
        let answer = accept(client, ids, as_any_zone);
        Reply::new(move |app| {
            if let Ok(answer) = &answer {
                // A rule now carries them: the notices about them were
                // answered, as the tray records it.
                if answer.applied > 0 {
                    let sites = sites_not_opening(&app.suggestions.candidates, &accepted);
                    crate::site_notices::answered(app, &sites);
                }
                took(app, answer);
            }
            finish(app, answer.map(|a| Note::Added(a.applied)));
        })
    })
}

/// An accepted batch: the counts on screen, and the bound files follow the
/// rules the service now holds.
fn took(app: &mut AppState, answer: &AutoRuleCandidatesActionResponse) {
    app.suggestions.pending_count = answer.pending;
    app.suggestions.reload_hint = answer.anchor_skipped;
    if answer.applied > 0 {
        crate::screens::rules::rules_written_for_an_answer(app);
    }
}

fn accept(
    client: &dyn IpcClient,
    ids: Vec<String>,
    as_any_zone: bool,
) -> Result<AutoRuleCandidatesActionResponse, CallError> {
    call(
        client,
        IpcOperationName::AutoRuleCandidatesAccept,
        &AutoRuleCandidatesActionRequest { ids, as_any_zone },
    )
}

fn forget_job(ids: Vec<String>) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        let answer: Result<AutoRuleCandidatesActionResponse, _> = call(
            client,
            IpcOperationName::AutoRuleCandidatesForget,
            &AutoRuleCandidatesActionRequest {
                ids,
                as_any_zone: false,
            },
        );
        Reply::new(move |app| {
            if let Ok(answer) = &answer {
                app.suggestions.pending_count = answer.pending;
            }
            finish(app, answer.map(|a| Note::Forgotten(a.applied)));
        })
    })
}

fn dismiss_job(ids: Vec<String>) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        let refused = ids.clone();
        let answer: Result<AutoRuleCandidatesActionResponse, _> = call(
            client,
            IpcOperationName::AutoRuleCandidatesDismiss,
            &AutoRuleCandidatesActionRequest {
                ids,
                as_any_zone: false,
            },
        );
        Reply::new(move |app| {
            if let Ok(answer) = &answer {
                app.suggestions.pending_count = answer.pending;
                // A refusal answers the notice, as the tray counts it.
                if answer.applied > 0 {
                    let sites = sites_not_opening(&app.suggestions.candidates, &refused);
                    crate::site_notices::answered(app, &sites);
                }
            }
            finish(app, answer.map(|a| Note::Declined(a.applied)));
        })
    })
}

fn restore_job(ids: Vec<String>) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        let answer: Result<AutoRuleDismissedRestoreResponse, _> = call(
            client,
            IpcOperationName::AutoRuleDismissedRestore,
            &AutoRuleDismissedRestoreRequest { ids },
        );
        Reply::new(move |app| finish(app, answer.map(|a| Note::Restored(a.restored))))
    })
}

/// The tray's "add automatically from now on": the policy write is a full
/// replacement, so it starts from the live snapshot, then the items on screen
/// are accepted so the one answer covers both the future and the present.
fn always_job(ids: Vec<String>) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        let switched = switch_to_auto(client);
        let did_switch = switched.is_ok();
        let outcome = switched.and_then(|()| accept(client, ids, false));
        Reply::new(move |app| {
            if did_switch {
                let named =
                    json!({ "auto-rules-mode": AUTO_MODE, "apply-only": ["auto-rules-mode"] });
                if let Value::Object(named) = named {
                    crate::restore::record_route_policy(app, &named);
                }
            }
            if let Ok(answer) = &outcome {
                took(app, answer);
                if let Some(policy) = app.snapshot.as_mut().and_then(|s| s.route_policy.as_mut()) {
                    policy.auto_rules_mode = AUTO_MODE.to_owned();
                }
            }
            finish(app, outcome.map(|_| Note::AutoOn));
        })
    })
}

fn switch_to_auto(client: &dyn IpcClient) -> Result<(), CallError> {
    let snapshot: Value = call(client, IpcOperationName::SnapshotInitialGet, &Map::new())?;
    let current = snapshot
        .get("route-policy")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut request = build_full_update_request(&current, "");
    request.insert("auto-rules-mode".into(), Value::from(AUTO_MODE));
    // The window may be writing other fields meanwhile; name ours.
    request.insert("apply-only".into(), json!(["auto-rules-mode"]));
    call::<Value>(client, IpcOperationName::RoutePolicyUpdate, &request).map(|_| ())
}

/// The verdicts arrive later with a change push; the answer only says how
/// many addresses the pass took.
fn probe(app: &mut AppState) {
    if !app.link.is_connected() {
        app.suggestions.note = Some(Note::Offline);
        return;
    }
    if app.suggestions.probing {
        return;
    }
    app.suggestions.probing = true;
    app.outbox.push(Box::new(|client: &dyn IpcClient| {
        let answer: Result<AutoRuleCandidatesProbeResponse, _> = call(
            client,
            IpcOperationName::AutoRuleCandidatesProbe,
            &AutoRuleCandidatesProbeRequest::default(),
        );
        Reply::new(move |app| {
            app.suggestions.probing = false;
            app.suggestions.note = Some(match answer {
                Ok(a) if a.accepted > 0 => Note::CheckStarted(a.accepted),
                Ok(_) => Note::CheckNothing,
                Err(error) => Note::Failed(error),
            });
        })
    }));
}

/// Re-read the lists when they are on screen or were read before.
pub fn reload_if_in_use(app: &mut AppState) {
    if app.link.is_connected() && (app.suggestions.loaded || app.screen == ScreenId::Suggestions) {
        load(app);
    }
}

/// The service's `auto-rule-candidates-changed`: the count, a re-read of the
/// list when it is in use, and a notice when the push announces new offers.
/// The notice is a pointer, never a question asked over the user's work.
pub fn changed(
    app: &mut AppState,
    pending_count: u64,
    announces: bool,
    top_anchor: &str,
    texts: &Texts,
) -> Option<(String, String)> {
    app.suggestions.pending_count = pending_count;
    reload_if_in_use(app);
    if !notice_due(announces, pending_count) {
        return None;
    }
    if app.suggestions.loading
        && is_site_notice_kind(notice_kind_of(&app.suggestions.candidates, top_anchor))
    {
        app.suggestions.announce_owed = Some((top_anchor.to_owned(), pending_count));
        return None;
    }
    // Read before told: until the list holds the offer, what it is about is
    // unknown, and a site that did not open would read as a site's companions.
    let unread = !top_anchor.is_empty()
        && !app
            .suggestions
            .candidates
            .iter()
            .any(|row| row.anchor == top_anchor);
    if unread && app.link.is_connected() {
        app.suggestions.announce_owed = Some((top_anchor.to_owned(), pending_count));
        if !app.suggestions.loading {
            load(app);
        }
        return None;
    }
    if !paced(app, top_anchor) {
        return None;
    }
    Some(notice_text(app, top_anchor, texts))
}

/// A notice about a site that does not open waits under the rule the tray and
/// the service keep; any other is told as it comes.
fn paced(app: &mut AppState, top_anchor: &str) -> bool {
    if !is_site_notice_kind(notice_kind_of(&app.suggestions.candidates, top_anchor)) {
        return true;
    }
    let hosts = site_notice_hosts(app);
    let continuing = app.notices.iter().any(|notice| {
        notice.about
            == crate::feed::About::Kind(nrr_client_logic::notice_mutes::SITE_NOT_OPENING_KIND)
    });
    let mut fresh = crate::site_notices::tell_batch(app, &hosts, continuing);
    if !fresh.is_empty() {
        app.suggestions.notice_retry = None;
        if continuing {
            for host in &app.suggestions.notice_batch {
                if fresh.len() >= 50 {
                    break;
                }
                if hosts.contains(host) && !fresh.contains(host) {
                    fresh.push(host.clone());
                }
            }
        }
        app.suggestions.notice_batch = fresh;
        return true;
    }
    let muted =
        crate::notice_mutes::muted(app, nrr_client_logic::notice_mutes::SITE_NOT_OPENING_KIND);
    if muted {
        app.suggestions.notice_retry = None;
    } else if !hosts.is_empty() && app.suggestions.notice_retry.is_none() {
        let due = app
            .settings
            .clock
            .now()
            .saturating_add(nrr_client_logic::site_notice::SITE_NOTICE_GAP_MS);
        app.suggestions.notice_retry =
            Some((due, top_anchor.to_owned(), app.suggestions.pending_count));
    }
    let ids = app
        .suggestions
        .candidates
        .iter()
        .filter(|row| row.anchor == top_anchor)
        .map(|row| row.id.clone())
        .take(50)
        .collect::<Vec<_>>();
    if !ids.is_empty() {
        app.outbox.push(Box::new(move |client: &dyn IpcClient| {
            let recorded: Result<DiscoveryFeedbackResponse, _> = call(
                client,
                IpcOperationName::AutoRuleDiscoveryFeedback,
                &DiscoveryFeedbackRequest {
                    ids,
                    state: if muted { "hidden" } else { "deferred" }.into(),
                    reason: if muted {
                        "notifications-muted"
                    } else {
                        "notification-pacing"
                    }
                    .into(),
                },
            );
            Reply::new(move |app| {
                if recorded.is_ok() && app.screen == ScreenId::Suggestions {
                    load(app);
                }
            })
        }));
    }
    false
}

/// Re-read before retrying: a withdrawn, accepted or muted offer cannot be
/// resurrected from the old batch. Called by both terminal rendering loops.
pub fn retry_paced_notice(app: &mut AppState) -> bool {
    if app.suggestions.loading || !app.link.is_connected() {
        return false;
    }
    let Some((due, _, _)) = app.suggestions.notice_retry.as_ref() else {
        return false;
    };
    let left = due.saturating_sub(app.settings.clock.now());
    if left > 0 && left <= nrr_client_logic::site_notice::SITE_NOTICE_GAP_MS {
        return false;
    }
    let Some((_, anchor, count)) = app.suggestions.notice_retry.take() else {
        return false;
    };
    app.suggestions.announce_owed = Some((anchor, count));
    app.suggestions.notice_retry_in_flight = true;
    load(app);
    true
}

/// The sites among `ids` whose offer was that they do not open.
fn sites_not_opening(candidates: &[AutoRuleCandidateDto], ids: &[String]) -> Vec<String> {
    candidates
        .iter()
        .filter(|c| ids.contains(&c.id))
        .filter(|c| c.signal == nrr_shared::ipc_payloads::AUTO_RULE_SIGNAL_MAIN_LINK_BLOCKED)
        .map(|c| c.proposed_match.clone())
        .collect()
}

/// Tell the announcement that waited for the list, once the list is read.
pub fn announce(app: &mut AppState, texts: &Texts) -> Vec<crate::state::Effect> {
    if app.suggestions.loading || !app.suggestions.loaded {
        return Vec::new();
    }
    let Some((top_anchor, _)) = app.suggestions.announce_owed.take() else {
        return Vec::new();
    };
    if std::mem::take(&mut app.suggestions.notice_retry_in_flight)
        && site_notice_hosts(app).is_empty()
    {
        return Vec::new();
    }
    if !paced(app, &top_anchor) {
        return Vec::new();
    }
    let (title, body) = notice_text(app, &top_anchor, texts);
    post_notice(app, &top_anchor, title, body)
}

fn site_notice_hosts(app: &AppState) -> Vec<String> {
    let mut hosts: Vec<String> = rows_shown_by_default(&app.suggestions.candidates)
        .into_iter()
        .filter(|row| row.match_kind != nrr_shared::ipc_payloads::AUTO_RULE_MATCH_KIND_APPLICATION)
        .filter(|row| {
            nrr_client_logic::site_notice::site_offer_reach(&row.signal, row.secondary_reach)
                .is_some()
        })
        .map(|row| row.proposed_match.clone())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

pub(crate) fn post_notice(
    app: &mut AppState,
    top_anchor: &str,
    title: String,
    body: String,
) -> Vec<crate::state::Effect> {
    let kind = notice_kind_of(&app.suggestions.candidates, top_anchor);
    if is_site_notice_kind(kind) {
        let about = crate::feed::About::Kind(nrr_client_logic::notice_mutes::SITE_NOT_OPENING_KIND);
        if let Some(notice) = app
            .notices
            .iter_mut()
            .rev()
            .find(|notice| notice.about == about)
        {
            notice.title = title;
            notice.body = body;
            return Vec::new();
        }
        return app.post(
            crate::state::Notice::new(crate::state::NoticeLevel::Info, title, body).about(about),
            None,
        );
    }
    app.note_in_feed(crate::state::NoticeLevel::Info, title, body)
}

fn notice_text(app: &AppState, top_anchor: &str, texts: &Texts) -> (String, String) {
    let site = if top_anchor.is_empty() {
        texts.get(keys::NOTICE_SITE_FALLBACK)
    } else {
        display_text(top_anchor).into_owned()
    };
    let (title, body) = notice_keys(notice_kind_of(&app.suggestions.candidates, top_anchor));
    let screen = ScreenId::Suggestions;
    let body = format!(
        "{} {}",
        texts.fill(body, &[("name", site.as_str())]),
        texts.fill(
            keys::NOTICE_OPEN,
            &[
                ("key", screen.hotkey().map(String::from).unwrap_or_default()),
                ("screen", texts.get(screen.title())),
            ],
        )
    );
    let body = if is_site_notice_kind(notice_kind_of(&app.suggestions.candidates, top_anchor)) {
        let names = app
            .suggestions
            .notice_batch
            .iter()
            .map(|host| display_text(host).into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        format!("{names}\n{body}")
    } else {
        body
    };
    (texts.get(title), body)
}

/// What the offers named after `top_anchor` are about, by the list last read.
/// An offer the list has not caught up with reads as a site's companions, the
/// notice it always was.
fn notice_kind_of(candidates: &[AutoRuleCandidateDto], top_anchor: &str) -> NoticeKind {
    let named: Vec<AutoRuleCandidateDto> = rows_shown_by_default(candidates)
        .into_iter()
        .filter(|row| !top_anchor.is_empty() && row.anchor == top_anchor)
        .cloned()
        .collect();
    notice_kind(&named)
}

fn is_site_notice_kind(kind: NoticeKind) -> bool {
    matches!(
        kind,
        NoticeKind::SitesBlocked | NoticeKind::SharedAddress | NoticeKind::HttpPath
    )
}

fn notice_keys(kind: NoticeKind) -> (Key, Key) {
    match kind {
        NoticeKind::Companions => (keys::NOTICE_TITLE, keys::NOTICE_BODY),
        NoticeKind::HttpPath => (keys::NOTICE_TITLE_HTTP_PATH, keys::NOTICE_BODY_HTTP_PATH),
        NoticeKind::SharedAddress => (
            keys::NOTICE_TITLE_SHARED_ADDRESS,
            keys::NOTICE_BODY_SHARED_ADDRESS,
        ),
        NoticeKind::SitesBlocked => (
            keys::NOTICE_TITLE_SITES_BLOCKED,
            keys::NOTICE_BODY_SITES_BLOCKED,
        ),
        NoticeKind::ProgramsBlocked => (
            keys::NOTICE_TITLE_APP_BLOCKED,
            keys::NOTICE_BODY_APP_BLOCKED,
        ),
        NoticeKind::ProgramsOwnResolver => (
            keys::NOTICE_TITLE_APP_OWN_RESOLVER,
            keys::NOTICE_BODY_APP_OWN_RESOLVER,
        ),
        NoticeKind::MixedBlocked => (
            keys::NOTICE_TITLE_MIXED_BLOCKED,
            keys::NOTICE_BODY_MIXED_BLOCKED,
        ),
        NoticeKind::Assorted => (keys::NOTICE_TITLE_ASSORTED, keys::NOTICE_BODY_ASSORTED),
    }
}

// ── Picture ──────────────────────────────────────────────────────────────────

fn head_lines(app: &AppState, texts: &Texts) -> Vec<ViewLine> {
    let state = &app.suggestions;
    let mut lines = vec![ViewLine::text(texts.get(keys::INTRO))];
    lines.push(ViewLine::text(texts.get(keys::EPISODES_TOGGLE)));
    if let Some(mode) = app
        .snapshot
        .as_ref()
        .and_then(|s| s.route_policy.as_ref())
        .map(|p| p.auto_rules_mode.as_str())
    {
        let word = match mode {
            "off" => keys::MODE_OFF,
            AUTO_MODE => keys::MODE_AUTO,
            _ => keys::MODE_SUGGEST,
        };
        lines.push(labelled(texts.get(keys::MODE), texts.get(word)));
    }
    lines.push(labelled(
        texts.get(keys::SORT),
        texts.get(sort_label(state.sort)),
    ));
    let merged = group_rows(&state.candidates, &state.dismissed);
    let by_status = filter_by_status(&merged, state.show_dismissed);
    let yes_no = |on: bool| texts.get(if on { keys::YES } else { keys::NO });
    lines.push(labelled(
        texts.fill(
            keys::SHOW_DISMISSED,
            &[("n", count_dismissed_hosts(&merged).to_string())],
        ),
        yes_no(state.show_dismissed),
    ));
    lines.push(labelled(
        texts.fill(
            keys::SHOW_SERVED,
            &[("n", count_served_by_main_link(&by_status).to_string())],
        ),
        yes_no(state.show_served),
    ));
    if !app.link.is_connected() {
        lines.push(ViewLine::text(texts.get(if state.loaded {
            common::STALE
        } else {
            common::NO_DATA
        })));
    } else if state.loading && !state.loaded {
        lines.push(ViewLine::text(texts.get(keys::LOADING)));
    }
    if state.probing {
        lines.push(ViewLine::text(texts.get(keys::CHECK_BUSY)));
    }
    if let Some(note) = &state.note {
        lines.push(ViewLine::new(vec![Segment::strong(note_text(note, texts))]));
    }
    if managed_locked(app) {
        let label = if app.rules.managed_recovery_required() {
            crate::screens::managed_policy::RECOVERY_REQUIRED
        } else {
            crate::screens::managed_policy::MEMBER_HELP
        };
        lines.push(ViewLine::text(texts.get(label)));
    }
    if state.reload_hint {
        lines.push(ViewLine::text(texts.get(keys::RELOAD_PAGE)));
    }
    if let Some(buffer) = &state.typing {
        lines.extend(crate::screens::inspect::typing_lines(
            texts,
            &texts.get(if state.typing_host {
                keys::ENTER_HOST
            } else {
                keys::SEARCH
            }),
            buffer,
        ));
    } else if !state.query.is_empty() {
        lines.push(labelled(texts.get(keys::SEARCH), state.query.clone()));
    }
    if !state.consumer.is_empty() {
        lines.push(ViewLine::new(vec![Segment::strong(texts.fill(
            keys::FILTER_ACTIVE,
            &[("name", display_text(&state.consumer).into_owned())],
        ))]));
    }
    if !state.marked.is_empty() {
        lines.push(ViewLine::text(
            texts.fill(keys::MARKED, &[("count", state.marked.len().to_string())]),
        ));
    }
    if state.clearing {
        lines.push(ViewLine::new(vec![Segment::strong(texts.fill(
            keys::CLEAR_CONFIRM,
            &[("count", all_ids(state).len().to_string())],
        ))]));
    }
    if let Some(domain) = &state.confirm {
        let number = state
            .shown()
            .iter()
            .position(|g| &g.domain == domain)
            .map_or(0, |i| i + 1);
        lines.push(ViewLine::new(vec![Segment::strong(
            texts.get(keys::AUTO_TITLE),
        )]));
        lines.push(ViewLine::text(texts.get(keys::AUTO_BODY)));
        lines.push(ViewLine::new(vec![Segment::strong(
            texts.fill(keys::CONFIRM, &[("n", number.to_string())]),
        )]));
    }
    lines
}

fn labelled(label: String, value: String) -> ViewLine {
    ViewLine::new(vec![
        Segment::plain(format!("{label}: ")),
        Segment::strong(value),
    ])
}

fn sort_label(mode: SortMode) -> Key {
    match mode {
        SortMode::MainRoute => keys::SORT_MAIN_ROUTE,
        SortMode::Newest => keys::SORT_NEWEST,
        SortMode::Consumers => keys::SORT_CONSUMERS,
        SortMode::Name => keys::SORT_NAME,
    }
}

fn note_text(note: &Note, texts: &Texts) -> String {
    let count = |key: Key, n: u32| texts.fill(key, &[("count", n.to_string())]);
    let item = |key: Key, n: usize| texts.fill(key, &[("n", n.to_string())]);
    match note {
        Note::Added(n) => count(keys::ADDED, *n),
        Note::Declined(n) => count(keys::DECLINED, *n),
        Note::Restored(n) => count(keys::RESTORED, *n),
        Note::Forgotten(n) => count(keys::FORGOTTEN, *n),
        Note::AutoOn => texts.get(keys::AUTO_ON),
        Note::CheckStarted(n) => count(keys::CHECK_STARTED, *n),
        Note::CheckNothing => texts.get(keys::CHECK_NOTHING),
        Note::Failed(error) => texts.fill(keys::FAILED, &[("error", error.text(texts))]),
        Note::NoItem(n) => item(keys::NO_ITEM, *n),
        Note::Gone(n) => item(keys::ITEM_GONE, *n),
        Note::NothingToDo(n) => item(keys::NOTHING_TO_DO, *n),
        Note::Cancelled => texts.get(keys::CANCELLED),
        Note::Offline => texts.get(common::ROUTING_DISCONNECTED),
        Note::OwnRulesOnly => texts.get(crate::screens::rules::OWN_RULES_ONLY),
        Note::ManagedLocked => texts.get(crate::screens::managed_policy::MEMBER_HELP),
        Note::ManagedRecoveryRequired => {
            texts.get(crate::screens::managed_policy::RECOVERY_REQUIRED)
        }
    }
}

fn list_lines(app: &AppState, texts: &Texts) -> Vec<ViewLine> {
    let state = &app.suggestions;
    if !state.loaded {
        return Vec::new();
    }
    let shown = state.shown();
    if shown.is_empty() {
        return vec![ViewLine::text(empty_text(state, texts))];
    }
    let focused = app.focus == Focus::Feed;
    let chosen = state.chosen(&shown);
    shown
        .iter()
        .enumerate()
        .flat_map(|(i, group)| {
            let marked = state.marked.contains(&group_key(group));
            group_lines(
                group,
                i,
                focused && i == chosen,
                marked,
                &state.candidates,
                texts,
            )
        })
        .collect()
}

/// Why the list is empty, the most specific reason first, as the GUI says it.
fn empty_text(state: &Suggestions, texts: &Texts) -> String {
    if !state.query.is_empty() {
        return texts.get(keys::SEARCH_EMPTY);
    }
    let merged = group_rows(&state.candidates, &state.dismissed);
    if merged.is_empty() && state.inert_dropped > 0 {
        let sample: Vec<&str> = state
            .inert_sample
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        return texts.fill(
            keys::EMPTY_INERT,
            &[
                ("count", state.inert_dropped.to_string()),
                ("sample", sample.join(", ")),
            ],
        );
    }
    let by_status = filter_by_status(&merged, state.show_dismissed);
    if by_status.is_empty() {
        let answered = count_dismissed_hosts(&merged);
        return if answered > 0 && !state.show_dismissed {
            texts.fill(keys::EMPTY_ANSWERED, &[("n", answered.to_string())])
        } else {
            texts.get(keys::EMPTY)
        };
    }
    texts.fill(
        keys::EMPTY_SERVED,
        &[("n", count_served_by_main_link(&by_status).to_string())],
    )
}

/// Rows one group takes; [`group_lines`] must agree (a test holds them).
fn group_line_count(group: &SuggestionGroup) -> usize {
    let consumers = usize::from(!group.consumers.is_empty())
        + usize::from(!nrr_client_logic::auto_rules::any_zone_site(group).is_empty());
    let hosts: usize = group
        .hosts
        .iter()
        .map(|h| 2 + usize::from(has_evidence(h)))
        .sum();
    1 + consumers + hosts
}

/// `candidates`: the rows as the service sent them, for what the grouped
/// view does not carry (what the additional route was found to do).
fn group_lines(
    group: &SuggestionGroup,
    index: usize,
    selected: bool,
    marked: bool,
    candidates: &[AutoRuleCandidateDto],
    texts: &Texts,
) -> Vec<ViewLine> {
    let name = if group.is_app {
        texts.fill(keys::APP_GROUP, &[("name", display_text(&group.domain))])
    } else {
        display_text(&group.domain).into_owned()
    };
    let mut counts = Vec::new();
    let pending = group
        .hosts
        .iter()
        .filter(|h| h.status == HostStatus::Pending)
        .count();
    if pending > 0 {
        counts.push(format!("{} ({pending})", texts.get(keys::STATUS_PENDING)));
    }
    if !group.dismissed_ids.is_empty() {
        counts.push(format!(
            "{} ({})",
            texts.get(keys::STATUS_DISMISSED),
            group.dismissed_ids.len()
        ));
    }
    let marker = if selected { "> " } else { "" };
    let tick = if marked { "[x] " } else { "" };
    let number = format!("{marker}{}. {tick}", index + 1);
    let counts = format!(" — {}", counts.join(", "));
    let mut lines = vec![ViewLine::new(if selected {
        vec![Segment::selected(format!("{number}{name}{counts}"))]
    } else {
        vec![
            Segment::plain(number),
            Segment::strong(name),
            Segment::plain(counts),
        ]
    })];
    if !group.consumers.is_empty() {
        let names: Vec<_> = group
            .consumers
            .iter()
            .take(CONSUMERS_SHOWN)
            .map(|c| display_text(&c.hostname))
            .collect();
        let mut text = format!("   {} {}", texts.get(keys::NEEDED_BY), names.join(", "));
        let more = group.consumers.len().saturating_sub(CONSUMERS_SHOWN);
        if more > 0 {
            text.push(' ');
            text.push_str(&texts.fill(keys::MORE, &[("count", more.to_string())]));
        }
        lines.push(ViewLine::text(text));
    }
    let site = nrr_client_logic::auto_rules::any_zone_site(group);
    if !site.is_empty() {
        lines.push(ViewLine::text(format!(
            "   {}",
            texts.fill(keys::ANY_ZONE, &[("site", site)])
        )));
    }
    for host in &group.hosts {
        let reach = (host.status == HostStatus::Pending)
            .then(|| candidates.iter().find(|c| c.id == host.id))
            .flatten()
            .and_then(|c| c.secondary_reach);
        lines.extend(host_lines(group, host, reach, texts));
    }
    lines
}

fn host_lines(
    group: &SuggestionGroup,
    host: &SuggestionHost,
    reach: Option<bool>,
    texts: &Texts,
) -> Vec<ViewLine> {
    let shown_name = if host.match_kind == "suffix" {
        format!("*.{}", display_text(&host.match_value))
    } else {
        display_text(&host.match_value).into_owned()
    };
    let status = texts.get(match host.status {
        HostStatus::Pending => keys::STATUS_PENDING,
        HostStatus::Dismissed => keys::STATUS_DISMISSED,
    });
    let mut facts = vec![status, behavior_text(host, texts)];
    if !host.less_certain.is_empty() {
        facts.push(texts.get(keys::LESS_CERTAIN));
    }
    if let Some(third_party) = host.third_party {
        facts.push(texts.get(if third_party {
            keys::OWNERSHIP_THIRD_PARTY
        } else {
            keys::OWNERSHIP_OWN_NAME
        }));
    }
    let mut lines = vec![ViewLine::new(vec![
        Segment::plain("   "),
        Segment::strong(shown_name),
        Segment::plain(format!(" — {}", facts.join("; "))),
    ])];
    if has_evidence(host) {
        lines.push(ViewLine::text(format!(
            "     {}",
            evidence_text(host, reach, texts)
        )));
    }
    lines.push(ViewLine::text(format!(
        "     {}",
        reach_text(group, host, texts)
    )));
    lines
}

/// What the main route does with the address: a fact, never advice.
fn behavior_text(host: &SuggestionHost, texts: &Texts) -> String {
    texts.get(match host.primary_behavior.as_str() {
        "responds" if host.anchor_refuses_main_link => keys::BEHAVIOR_RESPONDS_REFUSING,
        "responds" => keys::BEHAVIOR_RESPONDS,
        "stalls" => keys::BEHAVIOR_STALLS,
        _ => keys::BEHAVIOR_UNKNOWN,
    })
}

fn has_evidence(host: &SuggestionHost) -> bool {
    !host.signal.is_empty()
        || host.observations > 0
        || host.affinity > 0.0
        || !host.less_certain.is_empty()
}

/// "How do you know?": the evidence travels with the offer, a less certain
/// offer's basis first.
fn evidence_text(host: &SuggestionHost, reach: Option<bool>, texts: &Texts) -> String {
    let mut parts = Vec::new();
    if !host.less_certain.is_empty() {
        let suffix = format!(".{}", host.less_certain);
        // A basis this build has no words for leaves the mark alone to say it.
        if let Some(basis) = keys::LESS_CERTAIN_BASES
            .iter()
            .find(|k| k.id.ends_with(&suffix))
        {
            parts.push(format!(
                "{}: {}",
                texts.get(keys::LESS_CERTAIN),
                texts.fill(*basis, &[("site", display_text(&host.anchor))])
            ));
        }
    }
    if !host.signal.is_empty() {
        let suffix = format!(".{}", host.signal);
        // A signal this build has no words for is shown by its slug.
        parts.push(
            keys::SIGNALS
                .iter()
                .find(|k| k.id.ends_with(&suffix))
                .map_or_else(|| host.signal.clone(), |k| texts.get(*k)),
        );
        // Only as sure as the probe of the additional route made it.
        let reach = (host.status == HostStatus::Pending)
            .then(|| nrr_client_logic::site_notice::site_offer_reach(&host.signal, reach))
            .flatten();
        if let Some(slug) = reach {
            let suffix = format!(".{slug}");
            if let Some(words) = keys::ADDITIONAL_REACH
                .iter()
                .find(|k| k.id.ends_with(&suffix))
            {
                parts.push(texts.get(*words));
            }
        }
    }
    if host.observations > 0 {
        parts.push(texts.fill(
            keys::OBSERVATIONS,
            &[("count", host.observations.to_string())],
        ));
    }
    if host.affinity > 0.0 {
        let percent = (host.affinity * 100.0).round();
        parts.push(texts.fill(keys::AFFINITY, &[("percent", format!("{percent:.0}"))]));
    }
    parts.join(" · ")
}

/// How far the rule reaches against what was actually seen.
fn reach_text(group: &SuggestionGroup, host: &SuggestionHost, texts: &Texts) -> String {
    let scope = if group.is_app {
        texts.fill(keys::REACH_APP, &[("app", display_text(&group.domain))])
    } else {
        texts.fill(keys::REACH, &[("domain", display_text(&host.match_value))])
    };
    let members = &host.observed_members;
    if members.is_empty() {
        return scope;
    }
    let mut seen = members
        .iter()
        .take(MEMBERS_SHOWN)
        .map(|m| display_text(m))
        .collect::<Vec<_>>()
        .join(", ");
    let more = members.len().saturating_sub(MEMBERS_SHOWN);
    if more > 0 {
        seen.push(' ');
        seen.push_str(&texts.fill(keys::MORE, &[("count", more.to_string())]));
    }
    format!(
        "{scope} {}",
        texts.fill(keys::REACH_SEEN, &[("hosts", seen.as_str())])
    )
}
