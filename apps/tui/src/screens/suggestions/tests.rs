#![allow(clippy::expect_used)]

use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nrr_ipc_client::ConnectionStatus;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};

use super::*;
use crate::backend::{BackendEvent, PushEvent};
use crate::full::{draw, handle_key, RenderOptions};
use crate::link::Link;
use crate::plain::PlainSession;
use crate::testing::{app_at, assert_snapshot, snapshot_json, texts_en, FakeService, Fixture};

const COLOUR: RenderOptions = RenderOptions {
    colour: true,
    ascii: false,
};

/// The full-screen picture as text, one row per line.
pub(crate) fn render(app: &AppState, width: u16, height: u16) -> String {
    let texts = texts_en();
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test terminal");
    terminal
        .draw(|frame| draw(frame, app, &texts, COLOUR, Instant::now()))
        .expect("draw");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        let row: String = (0..width).map(|x| buffer[(x, y)].symbol()).collect();
        out.push_str(row.trim_end());
        out.push('\n');
    }
    out
}

/// Runs every queued job against the fake service, the replies' own jobs too.
pub(crate) fn drain(app: &mut AppState, service: &FakeService) {
    let texts = texts_en();
    for _ in 0..10 {
        let jobs = app.outbox.take();
        if jobs.is_empty() {
            return;
        }
        for job in jobs {
            let reply = job(service as &dyn IpcClient);
            app.apply(BackendEvent::Reply(reply), &texts, Instant::now());
        }
    }
    panic!("jobs keep queueing more jobs");
}

/// Keys missing from either locale file.
pub(crate) fn missing_in_locales(keys: &[Key]) -> Vec<String> {
    let mut missing = Vec::new();
    for language in ["en", "ru"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../locales")
            .join(format!("{language}.json"));
        let raw = std::fs::read_to_string(&path).expect("locale file");
        let root: Value =
            serde_json::from_str(raw.trim_start_matches('\u{feff}')).expect("locale JSON");
        for k in keys {
            let found =
                k.id.split('.')
                    .try_fold(&root, |node, part| node.get(part))
                    .and_then(Value::as_str)
                    .is_some();
            if !found {
                missing.push(format!("{language}: {}", k.id));
            }
        }
    }
    missing
}

pub(crate) fn press(app: &mut AppState, code: KeyCode) {
    handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), &texts_en());
}

fn candidate(id: &str, host: &str, extra: Value) -> Value {
    let mut row = json!({
        "id": id,
        "anchor": "news.example",
        "proposed-match": host,
        "match-kind": "suffix",
        "route": "secondary",
        "affinity": 0.75,
        "observations": 4,
        "first-seen-unix-ms": 1000,
        "last-seen-unix-ms": 2000,
        "signal": "co-activity",
        "consumers": [ { "hostname": "news.example", "route": "secondary" } ]
    });
    if let (Some(row), Some(extra)) = (row.as_object_mut(), extra.as_object()) {
        row.extend(extra.clone());
    }
    row
}

fn service() -> FakeService {
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [
                candidate("c1", "cdn.example.com", json!({ "primary-behavior": "responds", "third-party": true })),
                candidate("c2", "img.example.com", json!({ "observed-members": ["a.img.example.com", "b.img.example.com"] })),
                candidate("c3", "video.example.org", json!({
                    "primary-behavior": "stalls",
                    "consumers": [
                        { "hostname": "news.example", "route": "secondary" },
                        { "hostname": "shop.example", "route": "primary" }
                    ]
                })),
                candidate("c4", "served.example.net", json!({ "served-by-main-link": true })),
            ],
            "pending-count": 3,
            "inert-dropped": 0,
            "inert-sample": []
        }),
    );
    fake.answer(
        IpcOperationName::AutoRuleDismissedList,
        json!({ "dismissed": [ {
            "candidate-id": "d1", "anchor": "news.example",
            "proposed-match": "ads.example.com", "dismissed-at-unix-ms": 500
        } ] }),
    );
    fake.answer(
        IpcOperationName::AutoRuleCandidatesAccept,
        json!({ "applied": 1, "unknown": 0, "pending": 2, "anchor-skipped": true }),
    );
    fake.answer(
        IpcOperationName::AutoRuleCandidatesDismiss,
        json!({ "applied": 2, "unknown": 0, "pending": 1 }),
    );
    fake.answer(
        IpcOperationName::AutoRuleDismissedRestore,
        json!({ "restored": 1, "unknown": 0 }),
    );
    fake.answer(
        IpcOperationName::AutoRuleCandidatesProbe,
        json!({ "accepted": 3, "over-limit": 0 }),
    );
    fake.answer(
        IpcOperationName::SnapshotInitialGet,
        snapshot_json(&Fixture::healthy()),
    );
    fake.answer(IpcOperationName::RoutePolicyUpdate, json!({}));
    fake
}

/// A transport check never proves that the HTTPS page loaded.
#[test]
fn a_site_that_does_not_open_is_worded_by_what_the_additional_route_did() {
    let blocked = |id: &str, host: &str, reach: Value| {
        let mut extra = json!({
            "anchor": host, "signal": "main-link-blocked", "primary-behavior": "stalls",
            "observations": 0, "affinity": 0.0, "consumers": []
        });
        if !reach.is_null() {
            extra["secondary-reach"] = reach;
        }
        candidate(id, host, extra)
    };
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [
                blocked("b1", "opens.example", json!(true)),
                blocked("b2", "unasked.example", Value::Null),
                blocked("b3", "nowhere.example", json!(false)),
            ],
            "pending-count": 3, "inert-dropped": 0, "inert-sample": []
        }),
    );
    fake.answer(
        IpcOperationName::AutoRuleDismissedList,
        json!({ "dismissed": [] }),
    );
    let mut app = on_screen(&fake);
    app.suggestions.show_served = true;
    let texts = texts_en();
    let text_of = |host: &str| -> String {
        app.suggestions
            .shown()
            .iter()
            .enumerate()
            .filter(|(_, g)| g.hosts.iter().any(|h| h.match_value == host))
            .flat_map(|(i, g)| group_lines(g, i, false, false, &app.suggestions.candidates, &texts))
            .map(|l| l.plain_text())
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(
        text_of("opens.example").contains("the connection check passed over the additional connection; page loading has not been verified"),
        "{}",
        text_of("opens.example")
    );
    let unasked = text_of("unasked.example");
    assert!(
        unasked.contains("the additional connection may help"),
        "{unasked}"
    );
    assert!(
        !unasked.contains("the connection check passed"),
        "{unasked}"
    );
    let nowhere = text_of("nowhere.example");
    assert!(
        nowhere.is_empty()
            || nowhere.contains("the connection check failed over the additional connection too"),
        "{nowhere}"
    );
}

fn on_screen(fake: &FakeService) -> AppState {
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.open(ScreenId::Suggestions);
    drain(&mut app, fake);
    app
}

#[test]
fn managed_requests_tui_sends_only_review_intent_and_preserves_exact_revision() {
    let fake = service();
    let revision = "9007199254740993";
    fake.answer(IpcOperationName::ManagedPolicyRequestsList, json!({
        "policy": {"enabled": true, "revision": revision, "selected-owner": "unix:uid:1000",
            "caller-is-owner": false, "configuration-supported": false, "enforcement-confirmed": false},
        "own-requests": [], "owner-inbox": null,
    }));
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsSubmit,
        json!({"outcome":"queued", "request":null}),
    );
    let mut app = on_screen(&fake);
    assert!(SuggestionsScreen.on_line(&mut app, "u"));
    drain(&mut app, &fake);
    assert!(SuggestionsScreen.on_line(&mut app, "a site.example s 2"));
    drain(&mut app, &fake);
    assert_eq!(
        fake.sent(IpcOperationName::ManagedPolicyRequestsSubmit),
        vec![json!({
            "expected-revision": revision, "address":"site.example", "desired-route":"secondary",
            "reason":"manual-work-study",
        })]
    );
    assert!(fake
        .sent(IpcOperationName::AutoRuleCandidatesAccept)
        .is_empty());
    assert!(SuggestionsScreen.on_line(&mut app, "u"));
    assert!(SuggestionsScreen.on_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE)
    ));
    assert!(matches!(&app.suggestions.note, Some(Note::ManagedLocked)));
    drain(&mut app, &fake);
    assert!(fake
        .sent(IpcOperationName::AutoRuleCandidatesAccept)
        .is_empty());
    assert!(SuggestionsScreen.on_line(&mut app, "u"));
    drain(&mut app, &fake);
    fake.answer(IpcOperationName::ManagedPolicyRequestsList, json!({
        "policy": {"enabled": false, "revision": "9007199254740994", "selected-owner": null,
            "caller-is-owner": false, "configuration-supported": false, "enforcement-confirmed": false},
        "own-requests": [], "owner-inbox": null,
    }));
    assert!(SuggestionsScreen.on_line(&mut app, "r"));
    drain(&mut app, &fake);
    assert!(SuggestionsScreen.on_line(&mut app, "a another.example p 1"));
    drain(&mut app, &fake);
    assert_eq!(
        fake.sent(IpcOperationName::ManagedPolicyRequestsSubmit)
            .len(),
        1
    );
    assert!(render(&app, 120, 35).contains("Managed mode must be active"));
}

#[test]
fn managed_requests_tui_owner_declines_only_a_displayed_pending_request() {
    let fake = service();
    let revision = "9007199254740993";
    let id = "9007199254740995";
    let pending = json!({
        "id":id, "requester":"unix:uid:1001", "owner":"unix:uid:1000", "owner-revision":revision,
        "address-kind":"host", "address":"site.example", "desired-route":"secondary",
        "reason":"manual-access-needed", "evidence":null, "http-status":null,
        "created-at-ms":1, "expires-at-ms":1000, "status":"pending", "status-at-ms":1,
    });
    let policy = json!({"enabled":true, "revision":revision, "selected-owner":"unix:uid:1000",
        "caller-is-owner":true, "configuration-supported":false, "enforcement-confirmed":false});
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsList,
        json!({
            "policy":policy.clone(), "own-requests":[], "owner-inbox":[pending.clone()],
        }),
    );
    let mut decided = pending.clone();
    decided["status"] = json!("rejected");
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsReject,
        json!({"outcome":"decided", "request":decided.clone()}),
    );
    let mut app = on_screen(&fake);
    assert!(SuggestionsScreen.on_line(&mut app, "u"));
    drain(&mut app, &fake);
    assert!(SuggestionsScreen.on_line(&mut app, "d 7"));
    drain(&mut app, &fake);
    assert!(fake
        .sent(IpcOperationName::ManagedPolicyRequestsReject)
        .is_empty());
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsList,
        json!({
            "policy":policy.clone(), "own-requests":[], "owner-inbox":[decided],
        }),
    );
    assert!(SuggestionsScreen.on_line(&mut app, &format!("d {id}")));
    drain(&mut app, &fake);
    assert_eq!(
        fake.sent(IpcOperationName::ManagedPolicyRequestsReject),
        vec![json!({"request-id":id, "expected-policy-revision":revision})]
    );
    assert!(render(&app, 120, 35).contains("The service confirmed the request was declined."));
    assert!(SuggestionsScreen.on_line(&mut app, &format!("d {id}")));
    drain(&mut app, &fake);
    assert_eq!(
        fake.sent(IpcOperationName::ManagedPolicyRequestsReject)
            .len(),
        1
    );
    let mut other_policy = policy;
    other_policy["caller-is-owner"] = json!(false);
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsList,
        json!({
            "policy":other_policy, "own-requests":[pending], "owner-inbox":null,
        }),
    );
    assert!(SuggestionsScreen.on_line(&mut app, "r"));
    drain(&mut app, &fake);
    assert!(SuggestionsScreen.on_line(&mut app, &format!("d {id}")));
    drain(&mut app, &fake);
    assert_eq!(
        fake.sent(IpcOperationName::ManagedPolicyRequestsReject)
            .len(),
        1
    );
}

#[test]
fn managed_requests_tui_recovery_blocks_request_mutation() {
    let fake = service();
    let mut policy = json!({
        "enabled": true, "revision": "2", "selected-owner": "unix:uid:1000",
        "caller-is-owner": false, "configuration-supported": false,
        "enforcement-confirmed": false, "recovery-required": true,
    });
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsList,
        json!({
            "policy": policy.clone(), "own-requests": [], "owner-inbox": null,
        }),
    );
    let mut app = on_screen(&fake);
    assert!(SuggestionsScreen.on_line(&mut app, "u"));
    drain(&mut app, &fake);
    assert!(SuggestionsScreen.on_line(&mut app, "a site.example s 2"));
    drain(&mut app, &fake);
    assert!(fake
        .sent(IpcOperationName::ManagedPolicyRequestsSubmit)
        .is_empty());
    assert!(render(&app, 120, 35).contains("Managed policy recovery is required."));

    policy["caller-is-owner"] = json!(true);
    fake.answer(
        IpcOperationName::ManagedPolicyRequestsList,
        json!({
            "policy": policy, "own-requests": [], "owner-inbox": [{
                "id": "1", "requester": "unix:uid:1001", "owner": "unix:uid:1000",
                "owner-revision": "2", "address-kind": "host", "address": "site.example",
                "desired-route": "secondary", "reason": "manual-access-needed", "evidence": null,
                "http-status": null, "created-at-ms": 1, "expires-at-ms": 1000,
                "status": "pending", "status-at-ms": 1,
            }],
        }),
    );
    assert!(SuggestionsScreen.on_line(&mut app, "r"));
    drain(&mut app, &fake);
    assert!(SuggestionsScreen.on_line(&mut app, "d 1"));
    drain(&mut app, &fake);
    assert!(fake
        .sent(IpcOperationName::ManagedPolicyRequestsReject)
        .is_empty());
    assert!(render(&app, 120, 35).contains("Managed policy recovery is required."));
}

#[test]
fn an_empty_offer_list_still_explains_an_unidentified_connection() {
    let fake = service();
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [], "pending-count": 0,
            "discovery-episodes": [{
                "id": "opaque-1", "host": null, "destination": "192.0.2.1:443",
                "state": "not-created", "reason": "name-unknown", "stage": "identity",
                "first-seen-unix-ms": 1, "last-seen-unix-ms": 2,
                "history": []
            }],
            "discovery-omitted": 3
        }),
    );
    let app = on_screen(&fake);
    let view = SuggestionsScreen.view(&app, &texts_en());
    let text = view
        .panels
        .iter()
        .flat_map(|p| &p.lines)
        .map(ViewLine::plain_text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("192.0.2.1:443"),
        "the failed connection vanished: {text}"
    );
    assert!(
        text.contains("The service could not identify the site name"),
        "{text}"
    );
    assert!(
        text.contains("3 older episodes"),
        "bounded history must disclose omitted records: {text}"
    );
}

#[test]
fn a_site_with_no_candidate_can_be_checked_by_its_entered_domain() {
    let fake = service();
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({"candidates": []}),
    );
    let mut app = on_screen(&fake);
    assert!(SuggestionsScreen.on_line(&mut app, "h unknown.example"));
    drain(&mut app, &fake);
    assert_eq!(app.screen, ScreenId::Diagnostics);
    assert!(fake.operations().contains(&IpcOperationName::SiteCheckRun));
}

#[test]
fn every_key_is_in_both_locale_files() {
    let missing = missing_in_locales(&keys::all());
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn the_list_groups_by_domain_with_the_main_route_verdict() {
    let fake = service();
    let app = on_screen(&fake);
    assert_eq!(
        fake.operations(),
        vec![
            IpcOperationName::ManagedPolicyStatusGet,
            IpcOperationName::AutoRuleCandidatesList,
            IpcOperationName::AutoRuleDismissedList
        ]
    );
    let wide = render(&app, 160, 60);
    // A stall sorts first; the address the main route already serves stays
    // behind its toggle; answered ones are counted, not listed.
    let stalls = wide.find("1. example.org").expect("stalling group first");
    let other = wide.find("2. example.com").expect("then the rest");
    assert!(stalls < other, "{wide}");
    assert!(
        wide.contains("connections to it stall on the main connection"),
        "{wide}"
    );
    assert!(
        wide.contains("the main connection reaches it; a third-party"),
        "{wide}"
    );
    assert!(
        wide.contains("Needed by: news.example, shop.example"),
        "{wide}"
    );
    assert!(
        wide.contains("Seen so far: a.img.example.com, b.img.example.com."),
        "{wide}"
    );
    assert!(!wide.contains("served.example.net"), "{wide}");
    assert!(wide.contains("Show answered (1): No"), "{wide}");
    assert_snapshot("suggestions-80x24", &render(&app, 80, 24));
}

#[test]
fn the_rows_counted_for_scrolling_are_the_rows_drawn() {
    let fake = service();
    let mut app = on_screen(&fake);
    app.suggestions.show_dismissed = true;
    app.suggestions.show_served = true;
    let texts = texts_en();
    for (i, group) in app.suggestions.shown().iter().enumerate() {
        assert_eq!(
            group_line_count(group),
            group_lines(group, i, false, false, &app.suggestions.candidates, &texts).len(),
            "{}",
            group.domain
        );
    }
}

/// The offers as they are after the stalling site was answered elsewhere:
/// only `example.com` is left.
fn without_the_stalling_site(fake: &FakeService) {
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [
                candidate("c1", "cdn.example.com", json!({ "primary-behavior": "responds", "third-party": true })),
                candidate("c2", "img.example.com", json!({})),
            ],
            "pending-count": 2,
            "inert-dropped": 0,
            "inert-sample": []
        }),
    );
}

/// `--plain` does not print the list again when it changes: a number names
/// the site printed under it, and one that has gone is said, not replaced.
#[test]
fn a_typed_number_names_the_site_as_printed() {
    let fake = service();
    let mut app = on_screen(&fake);
    let screen = crate::screens::screen(ScreenId::Suggestions);
    screen.on_printed(&mut app);
    without_the_stalling_site(&fake);
    load(&mut app);
    drain(&mut app, &fake);

    assert!(screen.on_line(&mut app, "a 1"));
    drain(&mut app, &fake);
    assert!(fake
        .sent(IpcOperationName::AutoRuleCandidatesAccept)
        .is_empty());
    assert_eq!(app.suggestions.note, Some(Note::Gone(1)));

    assert!(screen.on_line(&mut app, "a 2"));
    drain(&mut app, &fake);
    let sent = fake.sent(IpcOperationName::AutoRuleCandidatesAccept);
    assert_eq!(sent.len(), 1);
    let mut ids: Vec<String> = serde_json::from_value(sent[0]["ids"].clone()).expect("ids");
    ids.sort();
    assert_eq!(ids, ["c1", "c2"]);
}

/// A re-read that drops the group above keeps the cursor on its group.
#[test]
fn the_chosen_group_survives_a_re_read() {
    let fake = service();
    let mut app = on_screen(&fake);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Down);
    let shown = app.suggestions.shown();
    assert_eq!(shown[app.suggestions.chosen(&shown)].domain, "example.com");
    without_the_stalling_site(&fake);
    load(&mut app);
    drain(&mut app, &fake);
    let shown = app.suggestions.shown();
    assert_eq!(shown[app.suggestions.chosen(&shown)].domain, "example.com");
}

#[test]
fn keys_answer_the_chosen_group() {
    let fake = service();
    let mut app = on_screen(&fake);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.focus, Focus::Feed);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.suggestions.selected, 1);
    press(&mut app, KeyCode::Char('a'));
    drain(&mut app, &fake);
    let ops = fake.operations();
    let accepted = ops
        .iter()
        .position(|op| *op == IpcOperationName::AutoRuleCandidatesAccept)
        .expect("the chosen group was sent to the service");
    // Both views are refreshed from the service after the answer.
    let after_accept = &ops[accepted + 1..];
    assert!(after_accept.contains(&IpcOperationName::AutoRuleDismissedList));
    assert!(after_accept.contains(&IpcOperationName::RulesList));
    let wide = render(&app, 160, 60);
    assert!(wide.contains("Added to your rules: 1."), "{wide}");
    assert!(wide.contains("Reload the page you were on"), "{wide}");
}

/// `f` forgets the chosen group's offers and answers, `x` asks before
/// forgetting every one, and `/` narrows the list to what matches.
#[test]
fn forget_clear_all_and_search_act_as_the_window_does() {
    let fake = service();
    fake.answer(
        IpcOperationName::AutoRuleCandidatesForget,
        json!({ "applied": 2, "unknown": 0, "pending": 1 }),
    );
    let mut app = on_screen(&fake);
    let screen = crate::screens::screen(ScreenId::Suggestions);
    let view_text = |app: &AppState| render(app, 160, 60);

    assert!(screen.on_line(&mut app, "/ img"));
    let shown = app.suggestions.shown();
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert_eq!(shown[0].domain, "example.com");
    assert!(screen.on_line(&mut app, "/ nothing-like-this"));
    assert!(view_text(&app).contains("No addresses match your search."));
    assert!(screen.on_line(&mut app, "/"));
    assert!(app.suggestions.shown().len() > 1);

    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('f'));
    drain(&mut app, &fake);
    let sent = fake.sent(IpcOperationName::AutoRuleCandidatesForget);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(!sent[0]["ids"].as_array().expect("ids").is_empty());
    assert!(view_text(&app).contains("Forgotten with their answers: 2."));

    press(&mut app, KeyCode::Char('x'));
    assert!(
        view_text(&app).contains("forget all"),
        "{}",
        view_text(&app)
    );
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(
        fake.sent(IpcOperationName::AutoRuleCandidatesForget).len(),
        1
    );
    press(&mut app, KeyCode::Char('x'));
    press(&mut app, KeyCode::Char('y'));
    drain(&mut app, &fake);
    let sent = fake.sent(IpcOperationName::AutoRuleCandidatesForget);
    assert_eq!(sent.len(), 2);
    let all = sent[1]["ids"].as_array().expect("ids");
    assert!(
        all.iter().any(|id| id == "d1"),
        "answered ones too: {all:?}"
    );
}

/// Marked items take one answer together; `p` narrows the list to what one
/// site relies on, as clicking a site in the window does.
#[test]
fn marked_items_answer_together_and_a_site_filters_the_list() {
    let fake = service();
    let mut app = on_screen(&fake);
    let screen = crate::screens::screen(ScreenId::Suggestions);
    screen.on_printed(&mut app);
    let before = app.suggestions.shown().len();
    assert!(before >= 2, "the fixture lists several groups");

    assert!(screen.on_line(&mut app, "* 1"));
    assert!(screen.on_line(&mut app, "* 2"));
    assert!(render(&app, 160, 60).contains("Marked: 2."));
    assert!(screen.on_line(&mut app, "n 1"));
    drain(&mut app, &fake);
    let sent = fake.sent(IpcOperationName::AutoRuleCandidatesDismiss);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(
        sent[0]["ids"].as_array().expect("ids").len() >= 2,
        "both marked groups: {sent:?}"
    );
    assert!(
        app.suggestions.marked.is_empty(),
        "an answer clears the marks"
    );

    assert!(screen.on_line(&mut app, "p news.example"));
    let filtered = app.suggestions.shown();
    assert!(!filtered.is_empty());
    assert!(filtered
        .iter()
        .all(|g| g.consumers.iter().any(|c| c.hostname == "news.example")));
    assert!(render(&app, 160, 60).contains("Showing only what news.example needs"));
    assert!(screen.on_line(&mut app, "p"));
    assert!(app.suggestions.consumer.is_empty());
}

/// An offer in another zone of its site says so, and `z` takes it as the
/// site in every zone; a group that names no site sends nothing.
#[test]
fn z_adds_the_site_in_every_zone_where_one_is_named() {
    let fake = service();
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [
                candidate("z1", "example.net", json!({ "any-zone-site": "example" })),
                candidate("c2", "img.other.org", json!({})),
            ],
            "pending-count": 2, "inert-dropped": 0, "inert-sample": []
        }),
    );
    let mut app = on_screen(&fake);
    let wide = render(&app, 160, 60);
    assert!(wide.contains("example.* instead"), "{wide}");

    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('z'));
    drain(&mut app, &fake);
    let sent = fake.sent(IpcOperationName::AutoRuleCandidatesAccept);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["as-any-zone"], true, "{sent:?}");

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('z'));
    drain(&mut app, &fake);
    assert_eq!(
        fake.sent(IpcOperationName::AutoRuleCandidatesAccept).len(),
        1
    );
}

/// An offer resting on one sighting of the site's name says so, and says what
/// it rests on, as the window does.
#[test]
fn a_less_certain_offer_shows_its_mark_and_basis() {
    let fake = service();
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [
                candidate("w1", "login.news.test", json!({
                    "signal": "brand-related",
                    "observations": 1,
                    "affinity": 0.0,
                    "less-certain": "brand-seen-once"
                })),
                candidate("c2", "img.other.org", json!({})),
            ],
            "pending-count": 2, "inert-dropped": 0, "inert-sample": []
        }),
    );
    let app = on_screen(&fake);
    let wide = render(&app, 160, 60);
    assert!(
        wide.contains(
            "*.login.news.test — Pending; not checked on the main connection; less certain"
        ),
        "{wide}"
    );
    assert!(
        wide.contains(
            "less certain: named like news.example, seen once · shares a name with the site"
        ),
        "{wide}"
    );
    // The certain offer beside it carries no mark.
    assert_eq!(wide.matches("less certain").count(), 2, "{wide}");

    let texts = texts_en();
    for (i, group) in app.suggestions.shown().iter().enumerate() {
        assert_eq!(
            group_line_count(group),
            group_lines(group, i, false, false, &app.suggestions.candidates, &texts).len(),
            "{}",
            group.domain
        );
    }
}

#[test]
fn automatic_mode_asks_first_and_cancel_changes_nothing() {
    let fake = service();
    let mut app = on_screen(&fake);
    press(&mut app, KeyCode::Char('m'));
    assert!(app.suggestions.confirm.is_some());
    let asked = render(&app, 160, 60);
    assert!(asked.contains("Turn on “Apply automatically”?"), "{asked}");
    let before = fake.operations().len();
    press(&mut app, KeyCode::Esc);
    drain(&mut app, &fake);
    assert_eq!(fake.operations().len(), before, "a cancel sends nothing");
    assert!(render(&app, 160, 60).contains("Nothing was changed."));

    press(&mut app, KeyCode::Char('m'));
    press(&mut app, KeyCode::Char('y'));
    drain(&mut app, &fake);
    let ops = fake.operations()[before..].to_vec();
    assert_eq!(
        &ops[..3],
        &[
            IpcOperationName::SnapshotInitialGet,
            IpcOperationName::RoutePolicyUpdate,
            IpcOperationName::AutoRuleCandidatesAccept
        ],
        "the policy is read whole, written whole, then the items added"
    );
    let wide = render(&app, 160, 60);
    assert!(wide.contains("Mode: Apply automatically"), "{wide}");
}

/// Rules taken by "always" reach the bound files as rules taken one by one
/// do: both re-read the rules, which then writes the files.
#[test]
fn an_always_answer_rewrites_the_bound_files_like_an_accept() {
    let answers: [&[KeyCode]; 2] = [
        &[KeyCode::Char('a')],
        &[KeyCode::Char('m'), KeyCode::Char('y')],
    ];
    for keys in answers {
        let fake = service();
        let mut app = on_screen(&fake);
        press(&mut app, KeyCode::Enter);
        let before = fake.operations().len();
        for key in keys {
            press(&mut app, *key);
        }
        drain(&mut app, &fake);
        let ops = fake.operations()[before..].to_vec();
        assert!(
            ops.contains(&IpcOperationName::AutoRuleCandidatesAccept),
            "{ops:?}"
        );
        assert!(
            ops.contains(&IpcOperationName::RulesList),
            "{keys:?}: the rules are read back so the files follow: {ops:?}"
        );
    }
}

#[test]
fn a_push_rereads_and_points_to_the_screen_when_more_wait() {
    let fake = service();
    let mut app = on_screen(&fake);
    let texts = texts_en();
    let push = |count: u64, announces: bool| {
        BackendEvent::Push(PushEvent::Status(Box::new(
            nrr_shared::ipc_payloads::StatusUpdateEvent::AutoRuleCandidatesChanged {
                sid: "S".into(),
                pending_count: count,
                top_anchor: "news.example".into(),
                announces,
            },
        )))
    };
    app.apply(push(5, true), &texts, Instant::now());
    assert_eq!(app.outbox.take().len(), 1, "the list is read again");
    let notice = app.notices.last().expect("more offers wait");
    assert!(notice.body.contains("news.example"), "{}", notice.body);
    assert!(notice.body.contains("screen 6"), "{}", notice.body);
    let before = app.notices.len();
    app.apply(push(2, false), &texts, Instant::now());
    assert_eq!(
        app.notices.len(),
        before,
        "a count that only moved is not news"
    );
    assert_eq!(app.suggestions.pending_count, 2, "yet the count follows it");
    app.apply(push(6, false), &texts, Instant::now());
    assert_eq!(
        app.notices.len(),
        before,
        "nor is one that grew without news"
    );
    app.apply(push(0, true), &texts, Instant::now());
    assert_eq!(
        app.notices.len(),
        before,
        "nothing waiting is never announced"
    );
    assert_eq!(app.suggestions.pending_count, 0);
}

/// The list title carries the service's count, the number the tray menu and
/// the window's sidebar show; a push that only moves it is followed at once.
#[test]
fn the_list_title_counts_what_the_service_counts() {
    let fake = service();
    let mut app = on_screen(&fake);
    let texts = texts_en();
    let push = |count: u64| {
        BackendEvent::Push(PushEvent::Status(Box::new(
            nrr_shared::ipc_payloads::StatusUpdateEvent::AutoRuleCandidatesChanged {
                sid: "S".into(),
                pending_count: count,
                top_anchor: String::new(),
                announces: false,
            },
        )))
    };
    let title = |app: &AppState| SuggestionsScreen.view(app, &texts).panels[1].title.clone();
    app.apply(push(6), &texts, Instant::now());
    assert_eq!(title(&app), "Suggested addresses (6)");
    app.apply(push(0), &texts, Instant::now());
    assert_eq!(title(&app), "Suggested addresses");
}

/// A program out of reach of site rules is not announced as a site missing
/// addresses: the notice says what the offer is about.
#[test]
fn a_push_about_a_program_resolving_names_itself_says_so() {
    let fake = service();
    let mut app = on_screen(&fake);
    let texts = texts_en();
    let offer: AutoRuleCandidateDto = serde_json::from_value(json!({
        "id": "own-1",
        "anchor": "fetcher.exe",
        "proposed-match": "fetcher.exe",
        "match-kind": "application",
        "route": "secondary",
        "affinity": 0.0,
        "first-seen-unix-ms": 1000,
        "last-seen-unix-ms": 1000,
        "signal": "app-own-resolver"
    }))
    .expect("offer row");
    app.suggestions.candidates = vec![offer];
    app.suggestions.pending_count = 0;
    app.apply(
        BackendEvent::Push(PushEvent::Status(Box::new(
            nrr_shared::ipc_payloads::StatusUpdateEvent::AutoRuleCandidatesChanged {
                sid: "S".into(),
                pending_count: 1,
                top_anchor: "fetcher.exe".into(),
                announces: true,
            },
        ))),
        &texts,
        Instant::now(),
    );
    let notice = app.notices.last().expect("a new offer waits");
    assert_eq!(notice.title, "Programs your site rules do not reach");
    assert!(notice.body.contains("fetcher.exe"), "{}", notice.body);
    assert!(
        !notice.body.contains("will not work fully"),
        "{}",
        notice.body
    );
}

#[test]
fn line_mode_offers_the_same_answers_by_number() {
    let fake = service();
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session.start(&app, &texts).expect("start");
    session.input("6", &mut app, &texts).expect("open");
    drain(&mut app, &fake);
    session.input("", &mut app, &texts).expect("read again");
    session.input("n 2", &mut app, &texts).expect("never");
    drain(&mut app, &fake);
    session.changed(&app, &texts).expect("answered");
    session
        .input("a 9", &mut app, &texts)
        .expect("no such item");
    session.input("m 1", &mut app, &texts).expect("ask");
    session.input("n", &mut app, &texts).expect("cancel");
    session.input("c", &mut app, &texts).expect("check");
    drain(&mut app, &fake);
    session.changed(&app, &texts).expect("checked");
    let text = String::from_utf8(session.into_inner()).expect("UTF-8");
    assert!(text.contains("1. example.org"), "{text}");
    assert!(text.contains("Will not be suggested again: 2."), "{text}");
    assert!(text.contains("There is no item 9 in the list."), "{text}");
    assert!(
        text.contains("y: turn it on and add item 1. n: cancel."),
        "{text}"
    );
    assert!(text.contains("Nothing was changed."), "{text}");
    assert!(
        text.contains("Checking 3 addresses over the main connection..."),
        "{text}"
    );
    assert!(
        text.contains("a and an item number"),
        "the commands are listed:\n{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text}");
    assert_snapshot("suggestions-plain", &text);
}

#[test]
fn without_the_service_nothing_is_sent() {
    let fake = service();
    let mut app = on_screen(&fake);
    let texts = texts_en();
    app.apply(BackendEvent::Link(Link::Stopped), &texts, Instant::now());
    let before = fake.operations().len();
    press(&mut app, KeyCode::Char('a'));
    press(&mut app, KeyCode::Char('c'));
    drain(&mut app, &fake);
    assert_eq!(fake.operations().len(), before);
    let picture = render(&app, 160, 60);
    assert!(picture.contains("Status data may be outdated"), "{picture}");
    assert!(picture.contains("Service not connected"), "{picture}");
}

/// Connected after a site failed to open while no surface ran: the list was
/// never read, so the announcement waits for it rather than calling the site
/// "a site missing addresses" — and then names it as a site that does not open.
#[test]
fn a_site_that_did_not_open_while_away_is_named_as_one_when_the_list_was_unread() {
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::AutoRuleCandidatesList,
        json!({
            "candidates": [{
                "id": "blocked-1",
                "anchor": "forum.talk.example",
                "proposed-match": "forum.talk.example",
                "match-kind": "suffix",
                "route": "secondary",
                "affinity": 0.0,
                "first-seen-unix-ms": 1000,
                "last-seen-unix-ms": 1000,
                "signal": "main-link-blocked",
                "primary-behavior": "stalls"
            }],
            "pending-count": 1,
            "inert-dropped": 0,
            "inert-sample": []
        }),
    );
    fake.answer(
        IpcOperationName::AutoRuleDismissedList,
        json!({ "dismissed": [] }),
    );
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    assert!(!app.suggestions.loaded);
    let texts = texts_en();
    app.apply(
        BackendEvent::Push(PushEvent::Status(Box::new(
            nrr_shared::ipc_payloads::StatusUpdateEvent::AutoRuleCandidatesChanged {
                sid: "S".into(),
                pending_count: 1,
                top_anchor: "forum.talk.example".into(),
                announces: true,
            },
        ))),
        &texts,
        Instant::now(),
    );
    drain(&mut app, &fake);

    let told: Vec<_> = app
        .notices
        .iter()
        .filter(|n| n.body.contains("forum.talk.example"))
        .collect();
    assert_eq!(told.len(), 1, "told once");
    assert_eq!(told[0].title, "Sites the main connection will not carry");
    assert!(
        !told[0].body.contains("will not work fully"),
        "{}",
        told[0].body
    );
}
