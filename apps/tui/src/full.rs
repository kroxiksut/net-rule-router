//! The full-screen renderer and its loop. Every line it draws comes from the
//! screen model; this module only lays it out and marks it.

use std::io::{self, Write};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, KeyCode, KeyEvent, KeyModifiers,
};
use nrr_shared::display_text::without_unsafe;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};

use crate::backend::{Backend, BackendEvent, Command};
use crate::elevation_prompt::PromptRequest;
use crate::i18n::Texts;
use crate::keys;
use crate::paste::{self, Input};
use crate::screens::{connection_lines, menu_step, screen, MenuItem, ScreenId, COMMON_HELP};
use crate::state::{AppState, Effect, Focus, NoticeLevel};
use crate::view::{Panel, Tone, ViewLine};

mod palette;
use palette::Palette;

/// How long a new notice also shows in the bottom line. It stays in the feed;
/// nothing the user must act on depends on this timer.
const NOTICE_LINE_FOR: Duration = Duration::from_secs(10);
/// Wait for a key at most this long, so pushes reach the screen promptly.
const INPUT_POLL: Duration = Duration::from_millis(250);
/// A quiet screen is still redrawn this often: timed lines (a notice leaving
/// the bottom line, a clock) change without any event.
const IDLE_REDRAW: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderOptions {
    pub colour: bool,
    /// Plain characters: no frame lines at all, panel titles carry the layout.
    pub ascii: bool,
}

pub fn run(
    app: &mut AppState,
    texts: &Texts,
    options: RenderOptions,
    backend: &Backend,
    events: &Receiver<BackendEvent>,
) -> io::Result<()> {
    let mut terminal = ratatui::try_init()?;
    bracketed_paste(true);
    let result = event_loop(&mut terminal, app, texts, options, backend, events);
    bracketed_paste(false);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut AppState,
    texts: &Texts,
    options: RenderOptions,
    backend: &Backend,
    events: &Receiver<BackendEvent>,
) -> io::Result<()> {
    // Replaced when the user picks another language.
    let mut current = texts.clone();
    current.follow_route_labels(app);
    // Building the whole screen model is the cost; it is paid when something
    // happened, not on every wake-up.
    let mut dirty = true;
    let mut drawn_at = Instant::now();
    let mut followed_at = Instant::now();
    let mut licence_scroll_bound = None;
    while !app.quit {
        if let Some(language) = app.language_change.take() {
            current = Texts::load(Some(&language), &[]);
            current.follow_route_labels(app);
            crate::screens::rules::on_texts(app, &current);
            dirty = true;
        }
        if followed_at.elapsed() >= IDLE_REDRAW {
            dirty |= current.follow_route_labels(app);
        }
        let texts = &current;
        while let Some(request) = backend.take_prompt_request() {
            hand_over_for_password(terminal, request, texts)?;
            dirty = true;
        }
        let now = Instant::now();
        while let Ok(event) = events.try_recv() {
            dirty = true;
            for effect in app.apply(event, texts, now) {
                match effect {
                    Effect::Refresh => backend.send(Command::Refresh),
                    Effect::Bell => ring_bell(),
                }
            }
        }
        crate::screens::suggestions::retry_paced_notice(app);
        backend.send_outbox(&mut app.outbox);
        // The window writes the shared settings file too: one stat a tick.
        if now.duration_since(followed_at) >= IDLE_REDRAW {
            followed_at = now;
            dirty |= crate::screens::rules::follow_settings_file(app);
            crate::screens::wizard::poll_adapters(app, now);
        }
        if dirty || now.duration_since(drawn_at) >= IDLE_REDRAW {
            terminal.draw(|frame| {
                licence_scroll_bound = draw_frame(frame, app, texts, options, now);
            })?;
            clamp_licence_scroll(app, licence_scroll_bound);
            dirty = false;
            drawn_at = now;
        }
        if event::poll(INPUT_POLL)? {
            dirty = true;
            let mut read = vec![event::read()?];
            while read.len() < 4096 && event::poll(Duration::ZERO)? {
                read.push(event::read()?);
            }
            // Only a console that cannot report a paste needs the burst guess.
            let detect =
                cfg!(windows) && screen(app.screen).text_target(app) != paste::TextTarget::None;
            for input in paste::group(read, detect) {
                match input {
                    Input::Key(key) => {
                        // The same input batch can resize the terminal or turn
                        // a page before scrolling it. Measure the new viewport
                        // before applying a scroll key in that batch.
                        if let Some(page) = app.wizard.licence_scroll_page().filter(|_| {
                            app.screen == ScreenId::Wizard
                                && app.focus == Focus::Feed
                                && !app.help_open
                                && matches!(key.code, KeyCode::PageUp | KeyCode::PageDown)
                        }) {
                            let size = terminal.size()?;
                            if !licence_scroll_bound
                                .is_some_and(|bound| bound.page == page && bound.size == size)
                            {
                                terminal.draw(|frame| {
                                    licence_scroll_bound =
                                        draw_frame(frame, app, texts, options, now);
                                })?;
                                clamp_licence_scroll(app, licence_scroll_bound);
                            }
                        }
                        handle_key(app, key, texts);
                    }
                    Input::Paste(text) => handle_paste(app, &text, texts),
                }
                clamp_licence_scroll(app, licence_scroll_bound);
                backend.send_outbox(&mut app.outbox);
            }
        }
    }
    Ok(())
}

/// The agent asks for the password on the terminal itself, so the screen goes
/// back to a plain terminal until the job that asked is done with it.
fn hand_over_for_password(
    terminal: &mut DefaultTerminal,
    request: PromptRequest,
    texts: &Texts,
) -> io::Result<()> {
    bracketed_paste(false);
    ratatui::restore();
    println!("{}", texts.get(keys::PASSWORD_PROMPT));
    let _ = request.ready.send(true);
    // Closes when the job is done, however it ended.
    let _ = request.done.recv();
    *terminal = ratatui::try_init()?;
    bracketed_paste(true);
    terminal.clear()
}

/// Asks the terminal to report a paste as one event. One that cannot keeps
/// sending keystrokes, which `paste::group` recognises on Windows.
fn bracketed_paste(on: bool) {
    let mut out = io::stdout();
    let _ = if on {
        crossterm::execute!(out, EnableBracketedPaste)
    } else {
        crossterm::execute!(out, DisableBracketedPaste)
    };
}

/// A paste is text for the focused field and nothing else: never a command.
pub fn handle_paste(app: &mut AppState, text: &str, texts: &Texts) {
    if let Some((query, selected)) = &mut app.navigation_search {
        for c in text
            .chars()
            .filter(|c| !c.is_control())
            .take(256_usize.saturating_sub(query.chars().count()))
        {
            query.push(c);
        }
        *selected = 0;
        app.navigation_search_blocked = false;
        return;
    }
    if app.help_open {
        return;
    }
    let current = screen(app.screen);
    let target = current.text_target(app);
    if target == paste::TextTarget::Lines && current.on_paste(app, text) {
        return;
    }
    for key in paste::keys_for(text, target) {
        handle_key(app, key, texts);
    }
}

fn ring_bell() {
    let mut out = io::stdout();
    let _ = out.write_all(b"\x07");
    let _ = out.flush();
}

/// Keys never change meaning between screens; a screen only adds its own.
pub fn handle_key(app: &mut AppState, key: KeyEvent, texts: &Texts) {
    let current = screen(app.screen);
    let ctrl_c = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
    if ctrl_c {
        app.navigation_search = None;
    }
    if app.navigation_search.is_some() && !ctrl_c {
        let (mut query, mut selected) = app.navigation_search.take().unwrap_or_default();
        let results = crate::plain::PlainSession::<Vec<u8>>::search_targets(&query, texts);
        if matches!(
            key.code,
            KeyCode::Up | KeyCode::Down | KeyCode::Backspace | KeyCode::Char(_)
        ) {
            app.navigation_search_blocked = false;
        }
        match key.code {
            KeyCode::Esc => return,
            KeyCode::Enter => {
                if let Some(target) = results.get(selected).copied() {
                    if !target.available(app) {
                        app.navigation_search = Some((query, selected));
                    } else if crate::screens::rules::holds_unapplied(app)
                        && !target.stays_in_rules(app)
                    {
                        app.navigation_search_blocked = true;
                        app.navigation_search = Some((query, selected));
                    } else {
                        target.open(app);
                    }
                } else {
                    app.navigation_search = Some((query, selected));
                }
                return;
            }
            KeyCode::Up => selected = selected.saturating_sub(1),
            KeyCode::Down => selected = (selected + 1).min(results.len().saturating_sub(1)),
            KeyCode::Backspace => {
                query.pop();
                selected = 0;
            }
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && query.chars().count() < 256 =>
            {
                query.push(c);
                selected = 0;
            }
            _ => {}
        }
        app.navigation_search = Some((query, selected));
        return;
    }
    if key.code == KeyCode::Char('k')
        && key.modifiers.contains(KeyModifiers::CONTROL)
        && !current.captures_keys(app)
    {
        app.navigation_search = Some((String::new(), 0));
        app.navigation_search_blocked = false;
        return;
    }
    // Typed text and pending questions take every key; the content takes the
    // keys it knows once it has the focus.
    if !ctrl_c
        && !app.help_open
        && (current.captures_keys(app) || app.focus == Focus::Feed)
        && current.on_key(app, key)
    {
        return;
    }
    match key.code {
        // A second Ctrl+C while the question is open leaves for good.
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            if crate::screens::rules::quit_question_open(app) {
                app.quit = true;
            } else {
                app.request_quit();
            }
        }
        KeyCode::F(1) | KeyCode::Char('?') => app.help_open = !app.help_open,
        KeyCode::Esc => {
            if app.help_open {
                app.help_open = false;
            } else {
                app.focus = Focus::Menu;
            }
        }
        KeyCode::Char('q') => app.request_quit(),
        KeyCode::Char(c) => {
            if let Some(target) = ScreenId::from_hotkey(c) {
                app.open(target);
                app.focus = Focus::Menu;
            } else if !app.help_open {
                // A screen's letter works from the menu too.
                current.on_key(app, key);
            }
        }
        KeyCode::Tab | KeyCode::BackTab => {
            app.focus = match app.focus {
                Focus::Menu if has_feed(app, texts) => Focus::Feed,
                _ => Focus::Menu,
            };
        }
        KeyCode::Enter if app.focus == Focus::Menu && has_feed(app, texts) => {
            app.focus = Focus::Feed;
        }
        KeyCode::Up => match app.focus {
            Focus::Menu => menu_step(app, false),
            Focus::Feed => app.scroll = app.scroll.saturating_sub(1),
        },
        KeyCode::Down => match app.focus {
            Focus::Menu => menu_step(app, true),
            Focus::Feed => app.scroll = app.scroll.saturating_add(1),
        },
        KeyCode::PageUp if app.focus == Focus::Feed => app.scroll = app.scroll.saturating_sub(10),
        KeyCode::PageDown if app.focus == Focus::Feed => {
            app.scroll = app.scroll.saturating_add(10);
        }
        _ => {}
    }
}

fn has_feed(app: &AppState, texts: &Texts) -> bool {
    let current = screen(app.screen);
    !app.help_open
        && (current.takes_focus() || current.view(app, texts).panels.iter().any(|p| p.feed))
}

// ── Lines ────────────────────────────────────────────────────────────────────

fn style_for(tone: Tone, options: RenderOptions) -> Style {
    Palette::new(options).tone(tone)
}

fn styled_line(line: &ViewLine, style: impl Fn(Tone) -> Style) -> Line<'static> {
    Line::from(
        line.segments
            .iter()
            .map(|s| Span::styled(without_unsafe(&s.text).into_owned(), style(s.tone)))
            .collect::<Vec<_>>(),
    )
}

pub fn to_line(line: &ViewLine, options: RenderOptions) -> Line<'static> {
    styled_line(line, |tone| style_for(tone, options))
}

/// The connection lines, drawn on the title bar.
pub fn header_lines(app: &AppState, texts: &Texts, options: RenderOptions) -> Vec<Line<'static>> {
    let palette = Palette::new(options);
    connection_lines(app, texts)
        .iter()
        .map(|l| styled_line(l, |tone| palette.on_bar(tone)))
        .collect()
}

/// The menu: the current row carries `>`; while the menu has the focus it is
/// also inverted, so focus never depends on colour. A sub-screen shows,
/// indented under its parent, only while it is open; so do the Settings
/// sections.
pub fn menu_lines(app: &AppState, texts: &Texts) -> Vec<Line<'static>> {
    let here = MenuItem::current(app);
    MenuItem::shown(app)
        .into_iter()
        .map(|item| {
            let current = item == here;
            let marker = if current { '>' } else { ' ' };
            let text = match item {
                MenuItem::Screen(id) => {
                    let title = texts.get(id.title());
                    match id.hotkey() {
                        Some(key) => format!("{marker} {key} {title}"),
                        None => format!("{marker}     {title}"),
                    }
                }
                MenuItem::Section(category) => {
                    format!("{marker}     {}", texts.get(category.title()))
                }
            };
            let text = without_unsafe(&text).into_owned();
            if current && app.focus == Focus::Menu {
                Line::styled(text, Palette::focus())
            } else {
                Line::from(text)
            }
        })
        .collect()
}

fn fit_menu_line(line: Line<'static>, width: usize) -> Line<'static> {
    if line.width() <= width {
        return line;
    }
    if width == 0 {
        return Line::default();
    }
    let mut remaining = width - 1;
    let mut text = String::new();
    for grapheme in line.styled_graphemes(Style::default()) {
        let cells = Span::raw(grapheme.symbol).width();
        if cells > remaining {
            break;
        }
        text.push_str(grapheme.symbol);
        remaining -= cells;
    }
    text.push('…');
    Line::styled(text, line.style)
}

/// The panels the content area shows: the screen's, or the help in their place.
pub fn content_panels(app: &AppState, texts: &Texts) -> Vec<Panel> {
    if app.help_open {
        let lines = COMMON_HELP
            .iter()
            .chain(screen(app.screen).help())
            .map(|&k| ViewLine::text(texts.get(k)))
            .collect();
        return vec![Panel {
            title: format!(
                "{} — {}",
                texts.get(keys::HELP_TITLE),
                texts.get(app.screen.title())
            ),
            lines,
            feed: false,
        }];
    }
    screen(app.screen).view(app, texts).panels
}

/// The bottom lines: a notice that just arrived, then the key hint, which
/// the status bar carries.
pub fn footer_lines(
    app: &AppState,
    texts: &Texts,
    options: RenderOptions,
    now: Instant,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let recent = app
        .last_notice_at
        .is_some_and(|at| now.saturating_duration_since(at) < NOTICE_LINE_FOR);
    if let Some(notice) = app.notices.last().filter(|_| recent) {
        let (word, tone) = match notice.level {
            NoticeLevel::Warning => (keys::LEVEL_WARNING, Tone::Caution),
            NoticeLevel::Info => (keys::LEVEL_INFO, Tone::Strong),
        };
        lines.push(Line::from(vec![
            Span::styled(texts.get(word), style_for(tone, options)),
            Span::raw(without_unsafe(&format!(": {}", notice.title)).into_owned()),
        ]));
    }
    lines.push(Line::from(texts.get(keys::FOOTER)));
    lines
}

// ── Layout ───────────────────────────────────────────────────────────────────

/// Rows `lines` take once wrapped at `width`. Word wrapping can need a row more
/// than the characters do, so a wrapped line is given one spare.
fn wrapped_rows(lines: &[Line<'_>], width: u16) -> u16 {
    let width = usize::from(width.max(1));
    let rows: usize = lines
        .iter()
        .map(|line| {
            let w = line.width();
            if w <= width {
                1
            } else {
                w.div_ceil(width) + 1
            }
        })
        .sum();
    u16::try_from(rows).unwrap_or(u16::MAX)
}

/// Rows `lines` need at least, whatever the wrapping: never more than are used.
fn unwrapped_rows(lines: &[Line<'_>], width: u16) -> u16 {
    let width = usize::from(width.max(1));
    let rows: usize = lines
        .iter()
        .map(|line| line.width().div_ceil(width).max(1))
        .sum();
    u16::try_from(rows).unwrap_or(u16::MAX)
}

#[derive(Clone, Copy)]
struct LicenceScrollBound {
    page: usize,
    max_scroll: u16,
    size: ratatui::layout::Size,
}

fn clamp_licence_scroll(app: &mut AppState, bound: Option<LicenceScrollBound>) {
    if let Some(bound) = bound.filter(|bound| {
        app.screen == ScreenId::Wizard && app.wizard.licence_scroll_page() == Some(bound.page)
    }) {
        app.scroll = app.scroll.min(bound.max_scroll);
    }
}

#[cfg(test)]
pub fn draw(
    frame: &mut Frame,
    app: &AppState,
    texts: &Texts,
    options: RenderOptions,
    now: Instant,
) {
    let _ = draw_frame(frame, app, texts, options, now);
}

fn draw_frame(
    frame: &mut Frame,
    app: &AppState,
    texts: &Texts,
    options: RenderOptions,
    now: Instant,
) -> Option<LicenceScrollBound> {
    let area = frame.area();
    let palette = Palette::new(options);
    if let Some((query, selected)) = &app.navigation_search {
        let mut lines = vec![Line::from(format!(
            "{}: {}",
            texts.get(keys::NAVIGATION_SEARCH_TITLE),
            query
        ))];
        if app.navigation_search_blocked {
            lines.push(Line::from(texts.get(keys::RULES_NOT_APPLIED)));
        }
        let results = crate::plain::PlainSession::<Vec<u8>>::search_targets(query, texts);
        for (index, target) in results.iter().enumerate() {
            lines.push(Line::from(format!(
                "{} {}",
                if index == *selected { ">" } else { " " },
                target.display(app, texts)
            )));
        }
        if results.is_empty() && !query.is_empty() {
            lines.push(Line::from(texts.get(keys::NAVIGATION_SEARCH_EMPTY)));
        }
        draw_panel(
            frame,
            area,
            texts.get(keys::NAVIGATION_SEARCH_TITLE),
            lines,
            true,
            0,
            options,
        );
        return None;
    }
    let header = header_lines(app, texts, options);
    let mut notice = footer_lines(app, texts, options, now);
    let hint: Vec<Line<'static>> = notice.pop().into_iter().collect();
    let [header_area, body_area, notice_area, hint_area] = Layout::vertical([
        Constraint::Length(wrapped_rows(&header, area.width)),
        Constraint::Min(3),
        Constraint::Length(wrapped_rows(&notice, area.width)),
        Constraint::Length(wrapped_rows(&hint, area.width)),
    ])
    .areas(area);
    frame.render_widget(
        Paragraph::new(header)
            .style(palette.bar())
            .wrap(Wrap { trim: false }),
        header_area,
    );
    frame.render_widget(
        Paragraph::new(notice).wrap(Wrap { trim: false }),
        notice_area,
    );
    frame.render_widget(
        Paragraph::new(hint)
            .style(palette.bar())
            .wrap(Wrap { trim: false }),
        hint_area,
    );

    // Measure the permanent rows only, including their four-column key prefix.
    let menu_width = ScreenId::ALL
        .into_iter()
        .filter(|id| id.hotkey().is_some())
        .map(|id| Span::raw(without_unsafe(&texts.get(id.title()))).width() + 4)
        .max()
        .unwrap_or(0)
        .saturating_add(if options.ascii { 2 } else { 3 });
    let menu_width = u16::try_from(menu_width)
        .unwrap_or(u16::MAX)
        .min((body_area.width / 5).saturating_mul(2))
        .max(12);
    let [menu_area, content_area] =
        Layout::horizontal([Constraint::Length(menu_width), Constraint::Min(10)]).areas(body_area);
    // Reserve the frame columns, or leave a gap before content in ASCII mode.
    let menu_text_width = usize::from(menu_area.width.saturating_sub(2));
    let menu = menu_lines(app, texts)
        .into_iter()
        .map(|line| fit_menu_line(line, menu_text_width))
        .collect();
    draw_panel(
        frame,
        menu_area,
        texts.get(keys::MENU_TITLE),
        menu,
        app.focus == Focus::Menu,
        0,
        options,
    );

    let panels = content_panels(app, texts);
    let frame_rows: u16 = if options.ascii { 1 } else { 2 };
    let inner_width = content_area
        .width
        .saturating_sub(if options.ascii { 0 } else { 2 });
    let rendered: Vec<Vec<Line<'static>>> = panels
        .iter()
        .map(|p| p.lines.iter().map(|l| to_line(l, options)).collect())
        .collect();
    let feeds = panels.iter().filter(|p| p.feed).count();
    let least = frame_rows + 1;
    let room = content_area
        .height
        .saturating_sub(least.saturating_mul(u16::try_from(feeds).unwrap_or(u16::MAX)));
    let wanted: Vec<u16> = panels
        .iter()
        .zip(&rendered)
        .filter(|(panel, _)| !panel.feed)
        .map(|(_, lines)| wrapped_rows(lines, inner_width) + frame_rows)
        .collect();
    let mut fitted = fit_heights(&wanted, room, least).into_iter();
    let constraints: Vec<Constraint> = panels
        .iter()
        .map(|panel| {
            if panel.feed {
                Constraint::Min(least)
            } else {
                Constraint::Length(fitted.next().unwrap_or(least))
            }
        })
        .collect();
    let areas = Layout::vertical(constraints).split(content_area);
    let mut licence_scroll_bound = None;
    for ((panel, lines), &panel_area) in panels.into_iter().zip(rendered).zip(areas.iter()) {
        let focused = panel.feed && app.focus == Focus::Feed;
        let mut title = panel.title;
        let mut scroll = if panel.feed { app.scroll } else { 0 };
        if let Some(page) = app
            .wizard
            .licence_scroll_page()
            .filter(|_| panel.feed && app.screen == ScreenId::Wizard)
        {
            let viewport_width = panel_area
                .width
                .saturating_sub(if options.ascii { 0 } else { 2 });
            let viewport_height = usize::from(panel_area.height.saturating_sub(frame_rows));
            let rows = Paragraph::new(lines.clone())
                .wrap(Wrap { trim: false })
                .line_count(viewport_width);
            let max_scroll =
                u16::try_from(rows.saturating_sub(viewport_height)).unwrap_or(u16::MAX);
            licence_scroll_bound = Some(LicenceScrollBound {
                page,
                max_scroll,
                size: area.as_size(),
            });
            scroll = scroll.min(max_scroll);
        }
        if !panel.feed {
            // A panel that cannot show everything says so and keeps the
            // cursor row in view.
            let room = panel_area.height.saturating_sub(frame_rows);
            let total = wrapped_rows(&lines, inner_width);
            if total > room {
                let cursor = panel
                    .lines
                    .iter()
                    .position(|l| l.segments.iter().any(|s| s.tone == Tone::Selected))
                    .map_or(0, |at| at.min(lines.len().saturating_sub(1)));
                let through = wrapped_rows(
                    &lines[..=cursor.min(lines.len().saturating_sub(1))],
                    inner_width,
                );
                // The wrapping estimate runs high, so the cursor row's first
                // line is held to the count that cannot overshoot.
                let start = unwrapped_rows(&lines[..cursor], inner_width);
                scroll = through.saturating_sub(room).min(start).min(total - room);
                title = format!(
                    "{title} — {}",
                    texts.fill(keys::CLIPPED, &[("count", (total - room).to_string())])
                );
            }
        }
        draw_panel(frame, panel_area, title, lines, focused, scroll, options);
    }
    licence_scroll_bound
}

/// Heights for panels that do not scroll: as asked while they fit in `room`,
/// else the tallest give up a row at a time, none below `least`.
fn fit_heights(wanted: &[u16], room: u16, least: u16) -> Vec<u16> {
    let mut heights = wanted.to_vec();
    let total: u32 = heights.iter().map(|&h| u32::from(h)).sum();
    let mut over = total.saturating_sub(u32::from(room));
    while over > 0 {
        let Some(tallest) = heights
            .iter()
            .enumerate()
            .filter(|(_, &h)| h > least)
            .max_by_key(|(_, &h)| h)
            .map(|(i, _)| i)
        else {
            break;
        };
        heights[tallest] -= 1;
        over -= 1;
    }
    heights
}

/// A panel: its title as text (marked `>` and inverted when focused), the
/// lines wrapped, never cut. Rounded frame lines only when `--ascii` is off.
fn draw_panel(
    frame: &mut Frame,
    area: Rect,
    title: String,
    lines: Vec<Line<'static>>,
    focused: bool,
    scroll: u16,
    options: RenderOptions,
) {
    let palette = Palette::new(options);
    let title = without_unsafe(&title).into_owned();
    let title_line = if focused {
        Line::styled(format!("> {title}"), palette.title(true))
    } else {
        Line::styled(title, palette.title(false))
    };
    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    if options.ascii {
        let [title_area, body_area] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
        frame.render_widget(Paragraph::new(title_line), title_area);
        frame.render_widget(body, body_area);
    } else {
        let block = Block::bordered()
            .border_type(palette.border_type())
            .border_style(palette.border(focused))
            .title(title_line);
        frame.render_widget(body.block(block), area);
    }
}

#[cfg(test)]
mod tests;
