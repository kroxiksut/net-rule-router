//! Line mode (`--plain`): no redrawing and no cursor jumps. Every change is a
//! new line, the menu is numbered, input is a question answered with Enter —
//! the form screen readers in a console read reliably.

use std::io::{self, BufRead, Read, Write};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Instant;

use crate::backend::{Backend, BackendEvent, Command};
use crate::i18n::Texts;
use crate::keys;
use crate::screens::{connection_lines, screen, settings, ScreenId};
use crate::state::{AppState, Effect, Notice, NoticeLevel};
use crate::view::ViewLine;

pub struct PlainSession<W: Write> {
    out: W,
    /// What the user last saw of the current screen, line by line, to print
    /// only what changed.
    seen: Vec<String>,
    /// [`AppState::notice_count`] when notices were last printed.
    notices_seen: usize,
    /// A numbered search result remains selectable only until the next answer.
    search_results: Vec<SearchTarget>,
}

#[derive(Clone, Copy)]
pub(crate) enum SearchTarget {
    Screen(ScreenId),
    LeakProtection,
    Logs,
    Refresh,
    CheckSite,
    AddRule,
    Setting(&'static nrr_client_logic::search_navigation::SearchDescriptor),
    OtherAction(&'static nrr_client_logic::search_navigation::SearchDescriptor),
}

impl SearchTarget {
    fn descriptor_id(self) -> &'static str {
        match self {
            Self::Screen(ScreenId::Status) => "section.status",
            Self::Screen(ScreenId::Wizard) => "section.wizard",
            Self::Screen(ScreenId::Interfaces) => "section.interfaces",
            Self::Screen(ScreenId::Rules) => "section.rules",
            Self::Screen(ScreenId::AppGroups) => "section.app-groups",
            Self::Screen(ScreenId::Overlaps) => "section.overlaps",
            Self::Screen(ScreenId::Suggestions) => "section.suggestions",
            Self::Screen(ScreenId::Trace) => "section.trace",
            Self::Screen(ScreenId::OutageBlocks) => "section.outage-blocks",
            Self::Screen(ScreenId::Cache) => "section.cache",
            Self::Screen(ScreenId::Diagnostics) => "section.diagnostics",
            Self::Screen(ScreenId::Settings) => "section.settings",
            Self::LeakProtection => "setting.leak-protection",
            Self::Logs => "section.logs",
            Self::Refresh => "action.refresh-connections",
            Self::CheckSite => "action.check-site",
            Self::AddRule => "action.add-rule",
            Self::Setting(descriptor) | Self::OtherAction(descriptor) => &descriptor.id,
        }
    }

    pub(crate) fn available(self, app: &AppState) -> bool {
        let Some(descriptor) =
            nrr_client_logic::search_navigation::catalog()
                .iter()
                .find(|descriptor| {
                    descriptor.id == self.descriptor_id()
                        && descriptor.surfaces.iter().any(|surface| surface == "tui")
                })
        else {
            return false;
        };
        if !descriptor.tui_unavailable_reason.is_empty() {
            return false;
        }
        let Ok(serde_json::Value::Object(supports)) = serde_json::to_value(app.settings.supports)
        else {
            return false;
        };
        nrr_client_logic::search_navigation::supports_requirements(&descriptor.requires, &supports)
    }

    pub(crate) fn display(self, app: &AppState, texts: &Texts) -> String {
        let title = self.label(texts);
        if self.available(app) {
            title
        } else {
            format!("{title} — {}", self.unavailable_reason(texts))
        }
    }

    fn unavailable_reason(self, texts: &Texts) -> String {
        let in_development =
            nrr_client_logic::search_navigation::catalog()
                .iter()
                .any(|descriptor| {
                    descriptor.id == self.descriptor_id()
                        && descriptor.tui_unavailable_reason == "in-development"
                });
        if in_development {
            texts.dynamic("settings.experimental.in-development", "In development")
        } else {
            texts.dynamic(
                "navigation-search.unavailable",
                "Unavailable on this platform",
            )
        }
    }

    pub(crate) fn stays_in_rules(self, app: &AppState) -> bool {
        app.screen == ScreenId::Rules
            && match self {
                Self::Screen(ScreenId::Rules) => true,
                Self::OtherAction(entry) => matches!(
                    entry.id.as_str(),
                    "action.preset-import-primary"
                        | "action.preset-import-secondary"
                        | "action.preset-export-primary"
                        | "action.preset-export-secondary"
                        | "setting.settings.presets.user-folder.title"
                        | "action.rules-primary-probe"
                        | "action.rules-apply-review"
                        | "action.rules-save"
                        | "action.vpn-gateway-helper"
                ),
                _ => false,
            }
    }
    pub(crate) fn label(self, texts: &Texts) -> String {
        match self {
            Self::Screen(ScreenId::Diagnostics) => {
                texts.dynamic("section.diagnostics", "Diagnostics")
            }
            Self::Screen(screen) => texts.get(screen.title()),
            Self::LeakProtection => texts
                .get(keys::NAVIGATION_SEARCH_LEAK_PROTECTION)
                .to_owned(),
            Self::Logs => texts.dynamic("section.logs", "Logs"),
            Self::Refresh => texts.dynamic(
                "navigation-search.action-refresh-connections",
                "Refresh connections",
            ),
            Self::CheckSite => texts.dynamic("diag.site-check.title", "Check a site"),
            Self::AddRule => texts.dynamic("navigation-search.action-add-rule", "Add a rule"),
            Self::Setting(descriptor) | Self::OtherAction(descriptor) => {
                texts.dynamic(&descriptor.title_key, &descriptor.title_fallback)
            }
        }
    }

    pub(crate) fn open(self, app: &mut AppState) {
        if !self.available(app) {
            return;
        }
        match self {
            Self::Screen(screen) => app.open(screen),
            Self::LeakProtection => {
                app.open(ScreenId::Settings);
                if app.screen == ScreenId::Settings {
                    settings::open_leak_protection(app);
                }
            }
            Self::Logs => crate::screens::inspect::diagnostics::open_log(app),
            Self::CheckSite => crate::screens::inspect::diagnostics::open_site_check(app),
            Self::AddRule => crate::screens::rules::add_from_search(app),
            Self::Setting(descriptor) => {
                if let Some(category) = settings::Category::from_search_id(&descriptor.tui_category)
                {
                    app.open(ScreenId::Settings);
                    if app.screen == ScreenId::Settings {
                        if descriptor.id == "action.license-eula" {
                            settings::open_license_info(app);
                        } else {
                            settings::open_search_item(app, category, &descriptor.tui_item);
                        }
                    }
                }
            }
            Self::OtherAction(descriptor) => {
                use nrr_client_logic::Route;
                match descriptor.id.as_str() {
                    "action.emergency-reset-script" => {
                        settings::open_recovery_script_info(app);
                    }
                    "action.vpn-gateway-helper" => {
                        crate::screens::rules::open_gateway_from_search(app);
                    }
                    "action.preset-import-primary" => {
                        crate::screens::rules::open_route_file_from_search(
                            app,
                            Route::Primary,
                            true,
                        )
                    }
                    "action.preset-import-secondary" => {
                        crate::screens::rules::open_route_file_from_search(
                            app,
                            Route::Secondary,
                            true,
                        )
                    }
                    "action.preset-export-primary" => {
                        crate::screens::rules::open_route_file_from_search(
                            app,
                            Route::Primary,
                            false,
                        )
                    }
                    "action.preset-export-secondary" => {
                        crate::screens::rules::open_route_file_from_search(
                            app,
                            Route::Secondary,
                            false,
                        )
                    }
                    "action.archive-export" => {
                        crate::screens::inspect::diagnostics::open_archive(app)
                    }
                    "setting.settings.presets.user-folder.title" => {
                        crate::screens::rules::open_rules_folder_from_search(app)
                    }
                    "action.open-notification-center" => {
                        app.open(ScreenId::Status);
                        if app.screen == ScreenId::Status {
                            app.focus = crate::state::Focus::Feed;
                        }
                    }
                    "action.cache-seed-browser"
                    | "action.cache-clear-app"
                    | "action.cache-clear-os" => app.open(ScreenId::Cache),
                    "action.trace-entries" | "action.trace-refresh-entries" => {
                        app.open(ScreenId::Trace)
                    }
                    "action.audit-restart" => {
                        crate::screens::inspect::diagnostics::open_archive(app)
                    }
                    "action.external-address-probe" | "action.outage-open-routes" => {
                        app.open(ScreenId::Interfaces)
                    }
                    "action.logs-refresh" => crate::screens::inspect::diagnostics::open_log(app),
                    "action.outage-refresh" => app.open(ScreenId::OutageBlocks),
                    "action.rules-primary-probe"
                    | "action.rules-apply-review"
                    | "action.rules-save" => app.open(ScreenId::Rules),
                    _ => {}
                }
            }
            Self::Refresh => {
                app.open(ScreenId::Interfaces);
                if app.screen == ScreenId::Interfaces {
                    screen(ScreenId::Interfaces).on_key(
                        app,
                        crossterm::event::KeyEvent::new(
                            crossterm::event::KeyCode::Char('r'),
                            crossterm::event::KeyModifiers::NONE,
                        ),
                    );
                }
            }
        }
    }
}

impl<W: Write> PlainSession<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            seen: Vec::new(),
            notices_seen: 0,
            search_results: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn into_inner(self) -> W {
        self.out
    }

    pub fn start(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        self.notices_seen = app.notice_count;
        self.print_menu(texts)?;
        self.print_screen(app, texts)?;
        self.prompt(app, texts)
    }

    /// After a change from the service: new notices, then the lines of the
    /// screen that differ from what was printed.
    pub fn changed(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        let fresh = app.notice_count.saturating_sub(self.notices_seen);
        for notice in app
            .notices
            .iter()
            .skip(app.notices.len().saturating_sub(fresh))
        {
            let line = notice_line(notice, crate::feed::hide_addresses(app), texts);
            writeln!(self.out, "{}", strip_controls(&line))?;
        }
        self.notices_seen = app.notice_count;

        let now = summary(app, texts);
        let mut before = std::mem::take(&mut self.seen);
        // A transcript cannot erase an earlier "Checking DNS" line. Repeat
        // the current system-path verdict when the check stops but the
        // verdict has not changed (for example after network invalidation).
        if app.screen == ScreenId::Status && !app.dns_compatibility.recovery_pending {
            let title = texts.get(crate::dns_compatibility::TITLE);
            let checking = format!("{title}: {}", texts.get(crate::dns_compatibility::CHECKING));
            let verdict = format!(
                "{title}: {}",
                texts.get(crate::dns_compatibility::system_path(
                    app.dns_compatibility.resolver.system_path
                ))
            );
            if before.contains(&checking) && (before.contains(&verdict) || !now.contains(&verdict))
            {
                writeln!(self.out, "{}", strip_controls(&verdict))?;
            }
        }
        for line in &now {
            match before.iter().position(|b| b == line) {
                Some(i) => {
                    before.swap_remove(i);
                }
                None => writeln!(self.out, "{}", strip_controls(line))?,
            }
        }
        self.seen = now;
        self.out.flush()
    }

    /// One answer to the prompt.
    pub fn input(&mut self, line: &str, app: &mut AppState, texts: &Texts) -> io::Result<()> {
        let typed = strip_controls(line);
        let answer = typed.trim();
        // A screen waiting for its own answer reads it first: a number there
        // picks an option, it does not open a screen.
        let current = screen(app.screen);
        let had_search_results = !self.search_results.is_empty();
        if current.captures_keys(app) {
            // The answer belongs to the question, so the old numbered search
            // snapshot must not become active again after the question closes.
            self.search_results.clear();
        }
        if current.captures_keys(app) && current.on_line(app, answer) {
            self.show(app, texts)?;
            return self.prompt(app, texts);
        }
        // A pending question owns search commands and any numbered search
        // snapshot, even when its own parser did not recognise the answer.
        if current.captures_keys(app)
            && (answer.starts_with("search ")
                || (had_search_results && answer.parse::<usize>().is_ok()))
        {
            writeln!(
                self.out,
                "{}",
                texts.fill(keys::PLAIN_UNKNOWN, &[("input", answer)])
            )?;
            return self.prompt(app, texts);
        }
        if let Some(target) = answer
            .parse::<usize>()
            .ok()
            .and_then(|number| number.checked_sub(1))
            .and_then(|index| self.search_results.get(index))
            .copied()
        {
            if !target.available(app) {
                writeln!(self.out, "{}", target.unavailable_reason(texts))?;
                return self.prompt(app, texts);
            }
            if crate::screens::rules::holds_unapplied(app) && !target.stays_in_rules(app) {
                writeln!(self.out, "{}", texts.get(keys::RULES_NOT_APPLIED))?;
                return self.prompt(app, texts);
            }
            self.search_results.clear();
            target.open(app);
            self.show(app, texts)?;
            return self.prompt(app, texts);
        }
        if !self.search_results.is_empty() && answer.parse::<usize>().is_ok() {
            writeln!(
                self.out,
                "{}",
                texts.fill(keys::PLAIN_UNKNOWN, &[("input", answer)])
            )?;
            return self.prompt(app, texts);
        }
        self.search_results.clear();
        if let Some(query) = answer.strip_prefix("search ") {
            self.show_search(query, app, texts)?;
            return self.prompt(app, texts);
        }
        let mut chars = answer.chars();
        let target = match (chars.next(), chars.next()) {
            (Some(c), None) => ScreenId::from_hotkey(c),
            _ => None,
        };
        match answer {
            "" => self.show(app, texts)?,
            "q" => {
                app.request_quit();
                if app.quit {
                    return self.out.flush();
                }
                self.show(app, texts)?;
            }
            "h" | "?" => self.print_help(app, texts)?,
            _ => match target {
                Some(target) => {
                    app.open(target);
                    self.show(app, texts)?;
                }
                None if screen(app.screen).on_line(app, answer) => {
                    self.show(app, texts)?;
                }
                None => writeln!(
                    self.out,
                    "{}",
                    texts.fill(keys::PLAIN_UNKNOWN, &[("input", answer)])
                )?,
            },
        }
        self.prompt(app, texts)
    }

    fn show_search(&mut self, query: &str, app: &AppState, texts: &Texts) -> io::Result<()> {
        self.search_results = Self::search_targets(query, texts);
        writeln!(self.out, "{}:", texts.get(keys::NAVIGATION_SEARCH_TITLE))?;
        if self.search_results.is_empty() {
            writeln!(self.out, "  {}", texts.get(keys::NAVIGATION_SEARCH_EMPTY))?;
        } else {
            for (index, result) in self.search_results.iter().enumerate() {
                writeln!(self.out, "  {}. {}", index + 1, result.display(app, texts))?;
            }
        }
        Ok(())
    }

    pub(crate) fn search_targets(query: &str, texts: &Texts) -> Vec<SearchTarget> {
        use nrr_client_logic::search_navigation::{catalog, rank, SearchEntry};
        let descriptors: Vec<_> = catalog()
            .iter()
            .filter(|entry| entry.surfaces.iter().any(|surface| surface == "tui"))
            .collect();
        let resolved: Vec<_> = descriptors
            .iter()
            .map(|entry| {
                (
                    texts.dynamic(&entry.title_key, &entry.title_fallback),
                    texts.dynamic(&entry.path_key, &entry.path_fallback),
                    texts.dynamic(&entry.description_key, &entry.description_fallback),
                    texts.dynamic(&entry.aliases_key, &entry.aliases_fallback),
                )
            })
            .collect();
        let aliases: Vec<Vec<&str>> = resolved
            .iter()
            .map(|item| item.3.split(',').filter(|word| !word.is_empty()).collect())
            .collect();
        let entries: Vec<_> = descriptors
            .iter()
            .zip(resolved.iter())
            .zip(aliases.iter())
            .map(|((entry, value), words)| {
                SearchEntry::new(&entry.id, &value.0, &value.1, &value.2, words)
            })
            .collect();
        rank(query, &entries)
            .into_iter()
            .filter_map(|result| match result.entry.id {
                "section.status" => Some(SearchTarget::Screen(ScreenId::Status)),
                "section.wizard" => Some(SearchTarget::Screen(ScreenId::Wizard)),
                "section.interfaces" => Some(SearchTarget::Screen(ScreenId::Interfaces)),
                "section.rules" => Some(SearchTarget::Screen(ScreenId::Rules)),
                "section.app-groups" => Some(SearchTarget::Screen(ScreenId::AppGroups)),
                "section.overlaps" => Some(SearchTarget::Screen(ScreenId::Overlaps)),
                "section.suggestions" => Some(SearchTarget::Screen(ScreenId::Suggestions)),
                "section.trace" => Some(SearchTarget::Screen(ScreenId::Trace)),
                "section.outage-blocks" => Some(SearchTarget::Screen(ScreenId::OutageBlocks)),
                "section.cache" => Some(SearchTarget::Screen(ScreenId::Cache)),
                "section.diagnostics" => Some(SearchTarget::Screen(ScreenId::Diagnostics)),
                "section.logs" => Some(SearchTarget::Logs),
                "section.settings" => Some(SearchTarget::Screen(ScreenId::Settings)),
                "setting.leak-protection" => Some(SearchTarget::LeakProtection),
                "action.refresh-connections" => Some(SearchTarget::Refresh),
                "action.check-site" => Some(SearchTarget::CheckSite),
                "action.add-rule" => Some(SearchTarget::AddRule),
                "action.preset-import-primary"
                | "action.preset-import-secondary"
                | "action.preset-export-primary"
                | "action.preset-export-secondary"
                | "setting.settings.presets.user-folder.title"
                | "action.archive-export"
                | "action.open-notification-center"
                | "action.cache-seed-browser"
                | "action.cache-clear-app"
                | "action.cache-clear-os"
                | "action.trace-entries"
                | "action.trace-refresh-entries"
                | "action.audit-restart"
                | "action.external-address-probe"
                | "action.logs-refresh"
                | "action.outage-open-routes"
                | "action.outage-refresh"
                | "action.rules-primary-probe"
                | "action.rules-apply-review"
                | "action.rules-save"
                | "action.emergency-reset-script"
                | "action.vpn-gateway-helper" => descriptors
                    .iter()
                    .copied()
                    .find(|entry| entry.id == result.entry.id)
                    .map(SearchTarget::OtherAction),
                id => descriptors
                    .iter()
                    .copied()
                    .find(|entry| entry.id == id)
                    .filter(|entry| {
                        settings::Category::from_search_id(&entry.tui_category).is_some()
                    })
                    .map(SearchTarget::Setting),
            })
            .collect()
    }

    /// The screen printed in answer to the user: what its numbers mean now.
    fn show(&mut self, app: &mut AppState, texts: &Texts) -> io::Result<()> {
        self.print_screen(app, texts)?;
        screen(app.screen).on_printed(app);
        Ok(())
    }

    fn print_menu(&mut self, texts: &Texts) -> io::Result<()> {
        writeln!(self.out, "{}:", texts.get(keys::MENU_TITLE))?;
        // A sub-screen opens from its parent's commands.
        for id in ScreenId::ALL {
            if let Some(key) = id.hotkey() {
                writeln!(self.out, "  {key}. {}", texts.get(id.title()))?;
            }
        }
        Ok(())
    }

    fn print_screen(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        let view = screen(app.screen).view(app, texts);
        writeln!(self.out)?;
        writeln!(
            self.out,
            "{}",
            strip_controls(&texts.fill(keys::PLAIN_SCREEN, &[("name", &view.title)]))
        )?;
        for line in connection_lines(app, texts) {
            writeln!(self.out, "{}", strip_controls(&line.plain_text()))?;
        }
        for panel in &view.panels {
            writeln!(self.out, "{}:", strip_controls(&panel.title))?;
            for line in &panel.lines {
                writeln!(self.out, "  {}", strip_controls(&line.plain_text()))?;
            }
        }
        self.print_commands(app, texts)?;
        self.seen = summary(app, texts);
        self.notices_seen = app.notice_count;
        Ok(())
    }

    fn print_help(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        writeln!(
            self.out,
            "{} — {}:",
            texts.get(keys::HELP_TITLE),
            texts.get(app.screen.title())
        )?;
        for k in [
            keys::PLAIN_HELP_NUMBER,
            keys::PLAIN_HELP_ENTER,
            keys::PLAIN_HELP_HELP,
            keys::HELP_QUIT,
        ] {
            writeln!(self.out, "  {}", texts.get(k))?;
        }
        self.print_commands(app, texts)?;
        self.print_menu(texts)
    }

    /// The screen's own commands, so line mode offers what its keys do.
    fn print_commands(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        let commands = screen(app.screen).plain_help();
        if commands.is_empty() {
            return Ok(());
        }
        writeln!(self.out, "{}:", texts.get(keys::PLAIN_COMMANDS))?;
        for &k in commands {
            writeln!(self.out, "  {}", texts.get(k))?;
        }
        Ok(())
    }

    fn prompt(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        let prompt = screen(app.screen)
            .plain_prompt(app)
            .unwrap_or(keys::PLAIN_PROMPT);
        writeln!(self.out, "{}", texts.get(prompt))?;
        self.out.flush()
    }

    /// The input stream ended: unapplied rule edits cannot be asked about any
    /// more, so say they are gone rather than drop them silently.
    pub fn input_ended(&mut self, app: &AppState, texts: &Texts) -> io::Result<()> {
        if crate::screens::rules::holds_unapplied(app) {
            writeln!(self.out, "{}", texts.get(keys::PLAIN_INPUT_ENDED_UNAPPLIED))?;
        }
        self.out.flush()
    }

    pub fn bell(&mut self) -> io::Result<()> {
        self.out.write_all(b"\x07")?;
        self.out.flush()
    }
}

/// The screen as single lines that make sense on their own: the connection
/// line, then each line under its panel's title. The notice feed is left out:
/// its entries are printed as they arrive. Other scrolling lists stay in, so a
/// list the service sends after the screen was printed is printed too.
fn summary(app: &AppState, texts: &Texts) -> Vec<String> {
    let view = screen(app.screen).view(app, texts);
    let notice_feed = |panel: &crate::view::Panel| panel.feed && app.screen == ScreenId::Status;
    connection_lines(app, texts)
        .iter()
        .map(ViewLine::plain_text)
        .chain(
            view.panels
                .iter()
                .filter(|p| !notice_feed(p))
                .flat_map(|panel| {
                    panel
                        .lines
                        .iter()
                        .map(move |line| format!("{}: {}", panel.title, line.plain_text().trim()))
                }),
        )
        .collect()
}

/// Text from the service or the user's input, with control characters (escape
/// sequences, backspace, carriage return) taken out; a tab becomes a space.
fn strip_controls(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

/// Under the number the feed's commands name it by.
pub(crate) fn notice_line(notice: &Notice, hide_addresses: bool, texts: &Texts) -> String {
    let level = match notice.level {
        NoticeLevel::Warning => keys::LEVEL_WARNING,
        NoticeLevel::Info => keys::LEVEL_INFO,
    };
    format!(
        "{}. {}: {} — {}",
        notice.id,
        texts.get(level),
        notice.title,
        notice.shown_body(hide_addresses)
    )
}

/// One typed line is bounded: the rest of an overlong one arrives as the next.
const MAX_LINE_BYTES: u64 = 64 * 1024;

enum Incoming {
    Backend(BackendEvent),
    /// A line typed, or `None` at the end of input.
    Line(Option<String>),
}

pub fn run(
    app: &mut AppState,
    texts: &Texts,
    backend: &Backend,
    events: Receiver<BackendEvent>,
) -> io::Result<()> {
    let (tx, incoming) = channel();
    let from_backend = tx.clone();
    thread::Builder::new()
        .name("nrr-tui-events".into())
        .spawn(move || {
            while let Ok(event) = events.recv() {
                if from_backend.send(Incoming::Backend(event)).is_err() {
                    return;
                }
            }
        })?;
    thread::Builder::new()
        .name("nrr-tui-input".into())
        .spawn(move || {
            // A line that is not UTF-8 is still a line: it must not end the
            // session and take the unapplied edits with it.
            let mut input = io::stdin().lock();
            let mut raw = Vec::new();
            loop {
                raw.clear();
                match input
                    .by_ref()
                    .take(MAX_LINE_BYTES)
                    .read_until(b'\n', &mut raw)
                {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&raw)
                            .trim_end_matches(['\r', '\n'])
                            .to_string();
                        if tx.send(Incoming::Line(Some(line))).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = tx.send(Incoming::Line(None));
        })?;

    let mut session = PlainSession::new(io::stdout());
    // Replaced when the user picks another language.
    let mut current = texts.clone();
    current.follow_route_labels(app);
    session.start(app, &current)?;
    while !app.quit {
        current.follow_route_labels(app);
        let texts = &current;
        crate::screens::suggestions::retry_paced_notice(app);
        backend.send_outbox(&mut app.outbox);
        match incoming.recv_timeout(std::time::Duration::from_millis(250)) {
            Ok(Incoming::Backend(event)) => {
                let shown = app.screen;
                for effect in app.apply(event, texts, Instant::now()) {
                    match effect {
                        Effect::Refresh => backend.send(Command::Refresh),
                        Effect::Bell => session.bell()?,
                    }
                }
                backend.send_outbox(&mut app.outbox);
                if app.screen == shown {
                    session.changed(app, texts)?;
                } else {
                    // The service opened another screen (the first-run setup):
                    // announce it whole, with its prompt.
                    session.input("", app, texts)?;
                }
            }
            Ok(Incoming::Line(Some(line))) => {
                // The window writes the shared settings file too.
                crate::screens::rules::follow_settings_file(app);
                session.input(&line, app, texts)?;
                backend.send_outbox(&mut app.outbox);
                if let Some(language) = app.language_change.take() {
                    current = Texts::load(Some(&language), &[]);
                    current.follow_route_labels(app);
                    crate::screens::rules::on_texts(app, &current);
                    session.start(app, &current)?;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Ok(Incoming::Line(None)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                session.input_ended(app, texts)?;
                app.quit = true;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
