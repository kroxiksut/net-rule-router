#![allow(clippy::expect_used)]

use std::time::Instant;

use crossterm::event::KeyCode;
use nrr_ipc_client::ConnectionStatus;
use nrr_shared::ipc::IpcOperationName;
use serde_json::{json, Value};

use super::*;
use crate::backend::BackendEvent;
use crate::link::Link;
use crate::plain::PlainSession;
use crate::screens::suggestions::tests::{drain, missing_in_locales, press, render};
use crate::testing::{app_at, assert_snapshot, texts_en, FakeService, Fixture};

fn row(id: &str, rule_type: &str, value: &str, route: &str) -> Value {
    json!({
        "id": id,
        "rule-type": rule_type,
        "match-value": value,
        "target-route": route,
        "enabled": true,
        "validation-status": "ok"
    })
}

fn unsure(id: &str, rule_type: &str, value: &str, route: &str) -> Value {
    let mut entry = row(id, rule_type, value, route);
    entry["verify"] = Value::Bool(true);
    entry
}

fn service() -> FakeService {
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::RulesList,
        json!({
            "rows": [
                row("R-1", "suffix-domain", "example.com", "primary"),
                row("R-2", "exact-fqdn", "video.example.com", "secondary"),
                row("R-3", "exact-fqdn", "dup.test", "primary"),
                row("R-4", "exact-fqdn", "dup.test", "secondary"),
                unsure("R-5", "suffix-domain", "chat.test", "secondary"),
                row("R-6", "exact-fqdn", "api.chat.test", "primary"),
                row("R-7", "exact-fqdn", "ads.example.net", "block"),
                row("R-8", "exact-fqdn", "ads.example.net", "primary"),
            ],
            "supported-rule-types": ["zone", "domain", "exact-ip", "application"]
        }),
    );
    fake
}

fn on_screen(fake: &FakeService) -> AppState {
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.open(ScreenId::Overlaps);
    drain(&mut app, fake);
    app
}

/// Rule-list and rule-change calls, excluding the two permission/status reads
/// the Rules screen makes beside its list.
fn rule_calls(fake: &FakeService) -> Vec<IpcOperationName> {
    fake.operations()
        .into_iter()
        .filter(|op| {
            !matches!(
                op,
                IpcOperationName::ServiceStabilityConfigGet
                    | IpcOperationName::ManagedPolicyStatusGet
            )
        })
        .collect()
}

fn winners(app: &AppState) -> Vec<String> {
    app.overlaps
        .shown()
        .iter()
        .map(|p| p.winner.value.clone())
        .collect()
}

#[test]
fn every_key_is_in_both_locale_files() {
    let missing = missing_in_locales(&keys::all());
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn intersecting_ranges_explain_priority_for_each_shared_address() {
    // Each route wins one address in the intersection (.3 and .4).
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::RulesList,
        json!({
            "rows": [
                row("p", "ip-range", "10.0.0.1-10.0.0.4", "primary"),
                row("s", "ip-range", "10.0.0.3-10.0.0.6", "secondary"),
            ],
            "supported-rule-types": ["ip-range"]
        }),
    );
    let app = on_screen(&fake);
    let [pair] = app.overlaps.pairs.as_slice() else {
        panic!("expected one overlap, got {:?}", app.overlaps.pairs);
    };
    assert_eq!(pair.kind, RouteOverlapKind::Intersecting);
    let wide = render(&app, 200, 60);
    assert!(wide.contains("Reason: Priority by address"), "{wide}");
    for (texts, explanation, majority) in [
        (
            texts_en(),
            "Rule priority is evaluated separately for each shared address.",
            "most of them",
        ),
        (
            Texts::fallback_only(),
            "Rule priority is evaluated separately for each shared address.",
            "most of them",
        ),
        (
            Texts::load(Some("ru"), &[]),
            "Для каждого общего адреса приоритет правил определяется отдельно.",
            "большая часть",
        ),
    ] {
        let sentence = explain(
            pair,
            route_of(&app, &pair.winner),
            route_of(&app, &pair.loser),
            &texts,
        );
        for side in [&pair.winner, &pair.loser] {
            let rule = describe(side, &texts);
            let route = route_label(route_of(&app, side), &texts);
            let named_side = if texts.language() == "ru" {
                format!("{rule} («{route}»)")
            } else {
                format!("{rule} on {route}")
            };
            assert!(sentence.contains(&named_side), "{sentence}");
        }
        assert!(sentence.contains(explanation), "{sentence}");
        assert!(!sentence.contains(majority), "{sentence}");
        let expected = if texts.language() == "ru" {
            ("Причина", "Приоритет по адресам")
        } else {
            ("Reason", "Priority by address")
        };
        assert_eq!(texts.get(keys::REASON_LABEL), expected.0);
        assert_eq!(
            texts.get(reason(
                pair,
                route_of(&app, &pair.winner),
                route_of(&app, &pair.loser),
            )),
            expected.1
        );
    }
}

#[test]
fn nested_deny_explains_the_outcome_instead_of_naming_a_deny_connection() {
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::RulesList,
        json!({
            "rows": [
                row("p1", "suffix-domain", "example.com", "primary"),
                row("b1", "exact-fqdn", "ads.example.com", "block"),
                row("p2", "exact-fqdn", "news.example.net", "primary"),
                row("b2", "suffix-domain", "example.net", "block"),
            ],
            "supported-rule-types": ["domain"]
        }),
    );
    let app = on_screen(&fake);
    assert_eq!(app.overlaps.pairs.len(), 2);
    for pair in &app.overlaps.pairs {
        assert_eq!(pair.kind, RouteOverlapKind::Nested);
        assert!(!pair.block_wins_tie);
        for texts in [
            texts_en(),
            Texts::fallback_only(),
            Texts::load(Some("ru"), &[]),
        ] {
            let winner = route_of(&app, &pair.winner);
            let loser = route_of(&app, &pair.loser);
            let sentence = explain(pair, winner, loser, &texts);
            let denied = route_label("block", &texts);
            assert!(!sentence.contains(&denied), "{sentence}");
            assert!(sentence.contains(&pair.winner.value), "{sentence}");
            assert!(sentence.contains(&pair.loser.value), "{sentence}");
            let outcome = match (texts.language(), winner) {
                ("ru", "block") => "блокирует",
                ("ru", _) => "запрещающее правило",
                (_, "block") => "blocks",
                _ => "deny rule",
            };
            assert!(sentence.contains(outcome), "{sentence}");
        }
    }
}

#[test]
fn intersecting_deny_explains_priority_and_names_both_rules() {
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::RulesList,
        json!({
            "rows": [
                row("p1", "ip-range", "10.0.0.1-10.0.0.5", "primary"),
                row("b1", "ip-range", "10.0.0.3-10.0.0.7", "block"),
                row("p2", "ip-range", "10.0.1.3-10.0.1.7", "primary"),
                row("b2", "ip-range", "10.0.1.1-10.0.1.5", "block"),
            ],
            "supported-rule-types": ["ip-range"]
        }),
    );
    let app = on_screen(&fake);
    assert_eq!(app.overlaps.pairs.len(), 2);
    assert!(app
        .overlaps
        .pairs
        .iter()
        .any(|pair| route_of(&app, &pair.winner) == "block"));
    assert!(app
        .overlaps
        .pairs
        .iter()
        .any(|pair| route_of(&app, &pair.loser) == "block"));
    for pair in &app.overlaps.pairs {
        assert_eq!(pair.kind, RouteOverlapKind::Intersecting);
        for texts in [
            texts_en(),
            Texts::fallback_only(),
            Texts::load(Some("ru"), &[]),
        ] {
            let sentence = explain(
                pair,
                route_of(&app, &pair.winner),
                route_of(&app, &pair.loser),
                &texts,
            );
            assert!(
                !sentence.contains(&route_label("block", &texts)),
                "{sentence}"
            );
            assert!(sentence.contains(&pair.winner.value), "{sentence}");
            assert!(sentence.contains(&pair.loser.value), "{sentence}");
            let (action, priority) = if texts.language() == "ru" {
                (
                    "запрещающее правило",
                    "Для каждого общего адреса приоритет правил определяется отдельно.",
                )
            } else {
                (
                    "deny rule",
                    "Rule priority is evaluated separately for each shared address.",
                )
            };
            assert!(sentence.contains(action), "{sentence}");
            assert!(sentence.contains(priority), "{sentence}");
        }
    }
}

#[test]
fn missing_side_is_not_described_as_a_connection_or_offered_for_rerouting() {
    let mut app = on_screen(&service());
    let mut pair = app
        .overlaps
        .pairs
        .iter()
        .find(|pair| pair.kind == RouteOverlapKind::Nested && pair.loser.route == "secondary")
        .expect("one nested overlap with a secondary loser")
        .clone();
    pair.loser.rule_id = "missing".into();
    let sentence = explain(
        &pair,
        route_of(&app, &pair.winner),
        route_of(&app, &pair.loser),
        &texts_en(),
    );
    assert!(sentence.contains(&pair.loser.value), "{sentence}");
    assert!(!sentence.contains("Additional"), "{sentence}");
    assert!(!can_reroute(&app, &pair));
    app.overlaps.pairs = vec![pair];
    let wide = render(&app, 200, 60);
    assert!(!wide.contains("A deny rule is part of this pair"), "{wide}");
}

#[test]
fn duplicate_id_in_one_bucket_is_not_used_to_pick_an_action() {
    let mut app = on_screen(&service());
    let pair = app
        .overlaps
        .pairs
        .iter()
        .find(|pair| pair.kind == RouteOverlapKind::Nested && pair.loser.route == "secondary")
        .expect("one nested overlap with a secondary loser")
        .clone();
    let index = app
        .rules
        .table
        .find(Route::Secondary, &pair.loser.rule_id)
        .expect("original secondary rule");
    let mut duplicate = app.rules.table.rows[index].clone();
    duplicate.rule.target_route = TargetRoute::Block;
    app.rules.table.rows.push(duplicate);
    let sentence = explain(
        &pair,
        route_of(&app, &pair.winner),
        route_of(&app, &pair.loser),
        &texts_en(),
    );
    assert!(!sentence.contains("Additional"), "{sentence}");
    assert!(!sentence.contains("Denied"), "{sentence}");
    assert!(!can_reroute(&app, &pair));
}

#[test]
fn pairs_say_which_route_the_sites_take() {
    let fake = service();
    let app = on_screen(&fake);
    assert_eq!(rule_calls(&fake), vec![IpcOperationName::RulesList]);
    assert_eq!(
        winners(&app),
        [
            "ads.example.net",
            "api.chat.test",
            "dup.test",
            "video.example.com"
        ]
    );
    let wide = render(&app, 200, 60);
    assert!(wide.contains("4 overlaps not confirmed"), "{wide}");
    assert!(
        wide.contains(
            "video.example.com (Domain) goes over Additional: it is narrower than *.example.com (Domain) on Main."
        ),
        "{wide}"
    );
    assert!(
        wide.contains("dup.test (Domain) is set on both connections. It goes over Main"),
        "{wide}"
    );
    assert!(
        wide.contains("They are denied: on a tie")
            && wide.contains("deny wins over a choice of connection."),
        "{wide}"
    );
    assert!(
        wide.contains("A deny rule is part of this pair; change it in the rules list."),
        "{wide}"
    );
    assert!(
        wide.contains("than *.chat.test (Domain) on Additional."),
        "a ? rule is a rule of its route: {wide}"
    );
    assert!(wide.contains("Decision: Not confirmed"), "{wide}");
    assert_snapshot("overlaps-80x24", &render(&app, 80, 24));
}

#[test]
fn the_rows_counted_for_scrolling_are_the_rows_drawn() {
    let fake = service();
    let app = on_screen(&fake);
    let texts = texts_en();
    for (i, pair) in app.overlaps.shown().iter().enumerate() {
        assert_eq!(
            pair_line_count(&app, pair),
            pair_item_lines(&app, pair, i, false, &texts).len(),
            "{}",
            pair.key
        );
    }
}

#[test]
fn scrolling_to_next_pair_starts_after_the_rows_drawn_for_a_missing_side() {
    let mut app = on_screen(&service());
    let mut stale = app.overlaps.pairs[1].clone();
    assert_eq!(stale.kind, RouteOverlapKind::Nested);
    stale.loser.rule_id = "missing".into();
    let next = app.overlaps.pairs[2].clone();
    app.overlaps.pairs = vec![stale.clone(), next];
    let drawn = pair_item_lines(&app, &stale, 0, true, &texts_en()).len();
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.overlaps.selected, 1);
    assert_eq!(usize::from(app.scroll), drawn);
}

#[test]
fn confirmation_limit_counts_utf8_after_deduplication() {
    let mut app = on_screen(&service());
    let mut pair = app.overlaps.pairs[0].clone();
    pair.key = format!("{}é", "a".repeat(16_382));
    app.overlaps.pairs = vec![pair.clone(), pair.clone()];
    confirm_all(&mut app);
    assert_eq!(app.overlaps.confirmed, BTreeSet::from([pair.key.clone()]));
    for key in [
        format!("{}é", "b".repeat(16_383)),
        "line\nbreak".into(),
        "line\rbreak".into(),
    ] {
        app.overlaps.confirmed.clear();
        pair.key = key;
        app.overlaps.pairs = vec![pair.clone()];
        command(&mut app, 'c', 0);
        assert!(app.overlaps.confirmed.is_empty());
    }
}

#[test]
fn rejected_batch_leaves_accepted_confirmation_available_to_ask_again() {
    let mut app = on_screen(&service());
    let mut accepted = app.overlaps.pairs[0].clone();
    accepted.key = "first".into();
    let mut next = app.overlaps.pairs[1].clone();
    next.key = format!("{}é", "b".repeat(16_377));
    app.overlaps.pairs = vec![accepted.clone(), next.clone()];
    app.overlaps.show_resolved = true;
    app.overlaps.confirm([accepted.key.clone()]);
    confirm_all(&mut app);
    assert_eq!(
        app.overlaps.confirmed,
        BTreeSet::from([accepted.key.clone()])
    );
    assert!(render(&app, 120, 45)
        .contains("Could not confirm these overlaps. The confirmation limit was reached."));
    command(&mut app, 'u', 1);
    assert!(app.overlaps.confirmed.is_empty());
}

#[test]
fn subdomain_toggle_reopens_only_the_pair_whose_shared_scope_changes() {
    let fake = FakeService::new(ConnectionStatus::Connected);
    fake.answer(
        IpcOperationName::RulesList,
        json!({
            "rows": [
                row("p1", "suffix-domain", "example.com", "primary"),
                row("p2", "zone", "example.net", "primary"),
                row("s1", "exact-fqdn", "api.example.com", "secondary"),
                row("s2", "suffix-domain", "api.example.net", "secondary"),
            ],
            "supported-rule-types": ["zone", "domain"]
        }),
    );
    let mut app = on_screen(&fake);
    let set_subdomains = |app: &mut AppState, include_subdomains| {
        app.snapshot
            .as_mut()
            .and_then(|snapshot| snapshot.route_policy.as_mut())
            .expect("the fixture has a route policy")
            .include_subdomains = include_subdomains;
        refresh(app);
    };
    set_subdomains(&mut app, false);
    assert_eq!(app.overlaps.pending_count(), 2);
    assert!(render(&app, 120, 45).contains("The overlap covers only api.example.com."));
    confirm_all(&mut app);
    assert_eq!(app.overlaps.pending_count(), 0);

    set_subdomains(&mut app, true);
    let shown = app.overlaps.shown();
    let [changed] = shown.as_slice() else {
        panic!("one changed pair should become pending");
    };
    assert_eq!(changed.winner.value, "api.example.com");
    let winner_id = changed.winner.rule_id.clone();
    press(&mut app, KeyCode::Enter);
    let first = render(&app, 80, 24);
    assert!(
        first.contains("> 1. The overlap covers api.example.com"),
        "{first}"
    );
    let russian = Texts::load(Some("ru"), &[]);
    let changed = app.overlaps.shown()[0];
    let explanation = explain(changed, "secondary", "primary", &russian);
    assert!(
        explanation.contains("Правила пересекаются на домене api.example.com и его поддоменах."),
        "{explanation}"
    );

    app.overlaps.show_resolved = true;
    press(&mut app, KeyCode::Down);
    let second = render(&app, 80, 24);
    assert!(
        second.contains("> 2. The overlap covers api.example.net"),
        "{second}"
    );

    app.overlaps.show_resolved = false;
    confirm_own_edit(&mut app, &winner_id);
    assert_eq!(app.overlaps.pending_count(), 0);
}

#[test]
fn a_confirmed_overlap_is_pending_again_after_the_same_rule_changes_action() {
    for (route, verify) in [(TargetRoute::Block, false), (TargetRoute::Secondary, true)] {
        let mut app = on_screen(&service());
        let original = app
            .overlaps
            .pairs
            .iter()
            .find(|pair| pair.winner.value == "video.example.com")
            .expect("one overlap for the nested host")
            .clone();
        app.overlaps.confirm([original.key.clone()]);
        assert!(app.overlaps.is_confirmed(&original));

        let at = app
            .rules
            .table
            .find(Route::Secondary, &original.winner.rule_id)
            .expect("the exact name rule");
        let rule = &mut app.rules.table.rows[at].rule;
        rule.target_route = route;
        rule.verify = verify;
        refresh(&mut app);

        let changed = app
            .overlaps
            .shown()
            .into_iter()
            .find(|pair| pair.winner == original.winner)
            .expect("the changed rule must be shown as pending again");
        assert!(!app.overlaps.is_confirmed(changed));
    }
}

#[test]
fn a_confirmed_pair_leaves_the_list_until_asked_for() {
    let fake = service();
    let mut app = on_screen(&fake);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('c'));
    assert_eq!(app.overlaps.pending_count(), 3);
    assert_eq!(winners(&app)[0], "api.chat.test");
    press(&mut app, KeyCode::Char('s'));
    assert_eq!(
        winners(&app).last().map(String::as_str),
        Some("ads.example.net"),
        "confirmed pairs come last"
    );
    assert!(render(&app, 200, 60).contains("Decision: Confirmed"));
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(app.overlaps.pending_count(), 4);
    press(&mut app, KeyCode::Char('C'));
    assert_eq!(app.overlaps.pending_count(), 0);
    assert_eq!(rule_calls(&fake).len(), 1, "confirming is local");
}

#[test]
fn sending_over_a_displayed_pair_cannot_move_a_replacement_with_the_same_id() {
    let mut app = on_screen(&service());
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::End);
    let selected = app.overlaps.selected;
    let pair = app.overlaps.shown()[selected].clone();
    assert_eq!(pair.winner.value, "video.example.com");
    let index = app
        .rules
        .table
        .find(Route::Secondary, &pair.winner.rule_id)
        .expect("displayed secondary rule");
    app.rules.table.rows[index].rule.match_value = "replacement.example".into();
    let expected = app.rules.table.rules().cloned().collect::<Vec<_>>();
    press(&mut app, KeyCode::Char('o'));
    assert_eq!(
        app.rules.table.rules().cloned().collect::<Vec<_>>(),
        expected
    );
    assert_eq!(app.overlaps.selected, selected);
    let wide = render(&app, 200, 60);
    assert!(wide.contains("changed in the meantime"), "{wide}");
}

#[test]
fn sending_over_a_displayed_pair_cannot_move_a_rule_after_its_action_changes() {
    let mut app = on_screen(&service());
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::End);
    let pair = app.overlaps.shown()[app.overlaps.selected].clone();
    let index = app
        .rules
        .table
        .find(Route::Secondary, &pair.winner.rule_id)
        .expect("displayed secondary rule");
    app.rules.table.rows[index].rule.verify = true;
    let expected = app.rules.table.rows[index].rule.clone();
    assert!(expected.is_verify());
    press(&mut app, KeyCode::Char('o'));
    assert_eq!(app.rules.table.rows[index].rule, expected);
}

#[test]
fn sending_over_edits_the_rules_and_waits_for_apply() {
    let fake = service();
    let mut app = on_screen(&fake);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Char('o'));
    let moved = app
        .rules
        .table
        .rules()
        .find(|r| r.match_value == "video.example.com")
        .expect("video.example.com");
    assert_eq!(moved.target_route, TargetRoute::Primary);
    assert!(rules::holds_unapplied(&app), "the Rules screen applies it");
    assert!(!winners(&app).contains(&"video.example.com".to_string()));
    let wide = render(&app, 200, 60);
    assert!(
        wide.contains("Rule changes take effect only after you review and apply them."),
        "{wide}"
    );
    assert!(wide.contains("on screen 4, Rules"), "{wide}");

    // Of a duplicate the winning copy is switched off.
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('o'));
    let copy = app
        .rules
        .table
        .rules()
        .find(|r| r.id == "R-0003")
        .expect("R-0003");
    assert!(!copy.enabled);

    // A `?` rule is a rule of its route: its pair trades places too.
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('o'));
    let api = app
        .rules
        .table
        .rules()
        .find(|r| r.match_value == "api.chat.test")
        .expect("api.chat.test");
    assert_eq!(api.target_route, TargetRoute::Secondary);

    // A block side cannot.
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char('o'));
    assert!(render(&app, 200, 60).contains("cannot be sent over the other connection here"));

    // Coming back does not throw the edit away with a re-read.
    app.open(ScreenId::Status);
    app.open(ScreenId::Overlaps);
    assert!(app.outbox.take().is_empty());
    assert_eq!(rule_calls(&fake), vec![IpcOperationName::RulesList]);
}

#[test]
fn the_pairs_follow_an_edit_on_the_rules_screen() {
    let fake = service();
    let mut app = on_screen(&fake);
    assert!(winners(&app).contains(&"video.example.com".to_string()));
    assert!(!render(&app, 200, 60).contains("Rule changes take effect only after"));

    // Rule 2 of the list is video.example.com; switching it off on the Rules
    // screen ends its pair here, before anything is applied.
    app.open(ScreenId::Rules);
    assert!(crate::screens::screen(ScreenId::Rules).on_line(&mut app, "t 2"));
    app.open(ScreenId::Overlaps);
    assert!(!winners(&app).contains(&"video.example.com".to_string()));
    assert_eq!(app.overlaps.pending_count(), 3);
    let wide = render(&app, 200, 60);
    assert!(
        wide.contains("Rule changes take effect only after you review and apply them."),
        "{wide}"
    );
    assert_eq!(rule_calls(&fake), vec![IpcOperationName::RulesList]);
}

#[test]
fn conflicts_in_the_applied_rules_are_worded() {
    let fake = service();
    let mut app = on_screen(&fake);
    let conflict: RuleConflictDto = serde_json::from_value(json!({
        "kind": "block-leaks-shared-address",
        "rule-id": "R-9",
        "rule-value": "*.tracker.example",
        "ip": "192.0.2.7",
        "count": 3,
        "host": "pixel.tracker.example",
        "via-host": "cdn.example.com"
    }))
    .expect("conflict");
    if let Some(snapshot) = app.snapshot.as_mut() {
        snapshot.rule_conflicts.push(conflict);
    }
    let wide = render(&app, 260, 60);
    assert!(wide.contains("Conflicts in the applied rules"), "{wide}");
    assert!(
        wide.contains(
            "*.tracker.example does not deny pixel.tracker.example: it shares 192.0.2.7 with cdn.example.com"
        ),
        "{wide}"
    );
    assert!(
        wide.contains("Addresses affected besides this one: 2."),
        "{wide}"
    );
}

/// A folder's count is how many programs the rule covers, never "more
/// addresses".
#[test]
fn a_folder_larger_than_the_cap_says_how_much_it_covers() {
    let conflict: RuleConflictDto = serde_json::from_value(json!({
        "kind": "folder-over-cap",
        "rule-id": "R-10",
        "rule-value": "/opt/tools/*",
        "ip": "",
        "count": 64,
        "app": "/opt/tools/*"
    }))
    .expect("conflict");
    let text = conflict_text(&conflict, &texts_en());
    assert!(
        text.starts_with("/opt/tools/* covers the first 64 programs of its folder."),
        "{text}"
    );
    assert!(!text.contains("Addresses affected"), "{text}");
}

/// A rules file line on another user's folder is listed as not applied, with
/// the way to name each user's own folder.
#[test]
fn a_rule_on_another_users_folder_is_listed_as_not_applied() {
    let conflict: RuleConflictDto = serde_json::from_value(json!({
        "kind": "other-users-folder",
        "rule-id": "R-11",
        "rule-value": "/home/bob/tools/*",
        "ip": "",
        "count": 0,
        "app": "/home/bob/tools/*"
    }))
    .expect("conflict");
    let text = conflict_text(&conflict, &texts_en());
    assert!(
        text.starts_with("The rule /home/bob/tools/* is not applied"),
        "{text}"
    );
    assert!(text.contains("~"), "{text}");
    assert!(!text.contains("Addresses affected"), "{text}");
}

/// Line mode: pairs read after the screen was printed are printed when they
/// arrive, not only on the next Enter.
#[test]
fn line_mode_prints_the_pairs_when_they_arrive() {
    let fake = service();
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session.start(&app, &texts).expect("start");
    session.input("5", &mut app, &texts).expect("open");
    drain(&mut app, &fake);
    session.changed(&app, &texts).expect("arrived");
    let text = String::from_utf8(session.into_inner()).expect("UTF-8");
    assert!(text.contains("video.example.com"), "{text}");
}

/// Line mode: a pair that left the list after it was printed is not replaced
/// by its neighbour under the same number.
#[test]
fn a_typed_number_names_the_pair_as_printed() {
    let fake = service();
    let mut app = on_screen(&fake);
    let video = winners(&app)
        .iter()
        .position(|w| w == "video.example.com")
        .expect("the pair is listed")
        + 1;
    let other = if video == 1 { 2 } else { 1 };
    crate::screens::screen(ScreenId::Overlaps).on_printed(&mut app);
    // Rule 2 of the list is video.example.com: switched off, its pair ends.
    app.open(ScreenId::Rules);
    assert!(crate::screens::screen(ScreenId::Rules).on_line(&mut app, "t 2"));
    app.open(ScreenId::Overlaps);
    let screen = crate::screens::screen(ScreenId::Overlaps);
    assert!(screen.on_line(&mut app, &format!("c {video}")));
    assert_eq!(app.overlaps.pending_count(), 3, "nothing confirmed");
    assert!(render(&app, 200, 60).contains("no longer in the list"));
    assert!(screen.on_line(&mut app, &format!("c {other}")));
    assert_eq!(app.overlaps.pending_count(), 2);
}

#[test]
fn line_mode_offers_the_same_answers_by_number() {
    let fake = service();
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session.start(&app, &texts).expect("start");
    session.input("5", &mut app, &texts).expect("open");
    drain(&mut app, &fake);
    session.input("", &mut app, &texts).expect("read again");
    session.input("c 1", &mut app, &texts).expect("confirm");
    session
        .input("o 9", &mut app, &texts)
        .expect("no such item");
    session.input("o 3", &mut app, &texts).expect("send over");
    session
        .input("c all", &mut app, &texts)
        .expect("confirm all");
    session.input("s", &mut app, &texts).expect("show resolved");
    let text = String::from_utf8(session.into_inner()).expect("UTF-8");
    assert!(text.contains("4 overlaps not confirmed"), "{text}");
    assert!(text.contains("There is no item 9 in the list."), "{text}");
    assert!(text.contains("on screen 4, Rules"), "{text}");
    assert!(text.contains("Show resolved: Yes"), "{text}");
    assert!(text.contains("c all: confirm every item"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
    assert_snapshot("overlaps-plain", &text);
}

#[test]
fn a_failed_read_says_why() {
    let fake = FakeService::new(ConnectionStatus::Connected);
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.open(ScreenId::Overlaps);
    drain(&mut app, &fake);
    let picture = render(&app, 200, 40);
    assert!(picture.contains("Could not read your rules"), "{picture}");
    let texts = texts_en();
    app.apply(BackendEvent::Link(Link::Stopped), &texts, Instant::now());
    assert!(render(&app, 200, 40).contains("No data from the service yet"));
}

/// A revision event makes the loop read the snapshot again (the conflicts
/// come from it) and the rules list again (the pairs come from it).
#[test]
fn a_revision_event_reads_the_conflicts_and_the_rules_again() {
    let fake = service();
    let mut app = on_screen(&fake);
    let before = fake.sent(IpcOperationName::RulesList).len();
    let effects = app.apply(
        BackendEvent::Push(crate::backend::PushEvent::Status(Box::new(
            nrr_shared::ipc_payloads::StatusUpdateEvent::RevisionStatusChanged {
                revision_id: "rev-2".into(),
                status: "applied".into(),
                sid: None,
            },
        ))),
        &texts_en(),
        Instant::now(),
    );
    assert!(effects.contains(&crate::state::Effect::Refresh));
    drain(&mut app, &fake);
    assert!(fake.sent(IpcOperationName::RulesList).len() > before);
}

/// A hole in the push stream may have swallowed a revision event, so it reads
/// the rules again as well as asking for the snapshot.
#[test]
fn a_hole_in_the_push_stream_reads_the_rules_again() {
    let fake = service();
    let mut app = on_screen(&fake);
    let before = fake.sent(IpcOperationName::RulesList).len();
    let effects = app.apply(
        BackendEvent::Push(crate::backend::PushEvent::Gap),
        &texts_en(),
        Instant::now(),
    );
    assert_eq!(effects, vec![crate::state::Effect::Refresh]);
    drain(&mut app, &fake);
    assert!(fake.sent(IpcOperationName::RulesList).len() > before);
}

/// An apply that finished asks for the snapshot, so the conflicts it caused
/// show without a new session.
#[test]
fn a_finished_apply_asks_for_the_snapshot() {
    let fake = service();
    let mut app = on_screen(&fake);
    app.snapshot_refresh_due = true;
    let effects = app.apply(
        BackendEvent::Reply(crate::backend::Reply::new(|_| {})),
        &texts_en(),
        Instant::now(),
    );
    assert!(effects.contains(&crate::state::Effect::Refresh));
    assert!(!app.snapshot_refresh_due);
}
