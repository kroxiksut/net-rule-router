#![allow(clippy::expect_used)]

use std::time::Instant;

use super::*;
use crate::link::Link;
use crate::testing::{app_at, assert_snapshot, enforcement, texts_en, Fixture};

fn transcript(session: PlainSession<Vec<u8>>) -> String {
    String::from_utf8(session.into_inner()).expect("line mode writes UTF-8")
}

#[test]
fn a_session_reads_as_a_transcript() {
    let texts = texts_en();
    let mut app = app_at(Link::Connecting, None);
    let mut session = PlainSession::new(Vec::new());
    session.start(&app, &texts).expect("start");

    app.apply(BackendEvent::Link(Link::Connected), &texts, Instant::now());
    app.apply(
        BackendEvent::Snapshot(Box::new(Fixture::healthy().snapshot())),
        &texts,
        Instant::now(),
    );
    session.changed(&app, &texts).expect("connected");

    app.apply(
        enforcement("secondary-down", "secondary"),
        &texts,
        Instant::now(),
    );
    session.changed(&app, &texts).expect("limited");

    for answer in ["4", "h", "w", "", "q"] {
        session.input(answer, &mut app, &texts).expect("answer");
    }
    assert!(app.quit);
    let text = transcript(session);

    // Each change is a line of its own, after what was already printed.
    let connected = text
        .find("Service: OK")
        .expect("the connection is announced");
    let limited = text
        .find("Rules status: Some rules not working")
        .expect("the routing change is announced with its panel");
    let notice = text
        .find("Warning: The additional connection is not up")
        .expect("the notice is printed with its level in words");
    assert!(connected < limited && notice < limited, "{text}");
    assert!(text.contains("  4. Rules"), "the menu is numbered:\n{text}");
    assert!(text.contains("Not understood: w"), "{text}");
    assert!(
        !text.contains('\u{1b}'),
        "line mode never moves the cursor or styles text:\n{text}"
    );
    assert_snapshot("plain-session", &text);
}

#[test]
fn an_unchanged_state_prints_nothing_new() {
    let texts = texts_en();
    let app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session.start(&app, &texts).expect("start");
    let before = session.out.len();
    session.changed(&app, &texts).expect("no change");
    assert_eq!(session.out.len(), before);
}

#[test]
fn dns_check_stopping_without_a_new_verdict_is_announced() {
    use nrr_shared::ipc_payloads::DnsCompatibilityStatus;

    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.dns_compatibility.status = DnsCompatibilityStatus::NeedsRecheck;
    app.dns_compatibility.recovery_pending = true;
    let mut session = PlainSession::new(Vec::new());
    session.start(&app, &texts).expect("start");
    let before = session.out.len();

    app.dns_compatibility.recovery_pending = false;
    session.changed(&app, &texts).expect("check ended");
    let added = String::from_utf8_lossy(&session.out[before..]);
    assert!(
        added.contains("DNS compatibility: The system DNS path has not been verified."),
        "{added}"
    );
}

#[test]
fn control_characters_from_the_service_never_reach_the_terminal() {
    assert_eq!(
        strip_controls("a\u{1b}[2Jb\u{8}c\rd\te"),
        "a[2Jbcd e",
        "escape, backspace and carriage return are dropped, a tab is a space"
    );
}

#[test]
fn an_ended_input_says_that_unapplied_edits_are_gone() {
    use nrr_client_logic::rules_table::{RuleRow, RuleType, TargetRoute};
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session.input_ended(&app, &texts).expect("clean end");
    assert!(session.out.is_empty(), "nothing to lose, nothing said");

    app.rules.table.import(
        vec![RuleRow {
            id: String::new(),
            enabled: true,
            rule_type: RuleType::Domain,
            match_value: "example.org".into(),
            target_route: TargetRoute::Secondary,
            verify: false,
            comment: String::new(),
            origin: None,
        }],
        true,
    );
    session.input_ended(&app, &texts).expect("dirty end");
    assert!(transcript(session).contains("were not applied"));
}

#[test]
fn search_opens_the_selected_settings_destination() {
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());

    session
        .input("search leak", &mut app, &texts)
        .expect("search");
    session.input("1", &mut app, &texts).expect("open result");

    assert_eq!(app.screen, ScreenId::Settings);
    assert_eq!(
        app.settings.open,
        Some(crate::screens::settings::Category::Routing)
    );
    let text = transcript(session);
    assert!(text.contains("Leak protection"), "{text}");
}

#[test]
fn search_number_zero_does_not_open_the_first_result() {
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let before = app.screen;
    let mut session = PlainSession::new(Vec::new());
    session
        .input("search leak", &mut app, &texts)
        .expect("search");
    session
        .input("0", &mut app, &texts)
        .expect("invalid number");
    assert_eq!(app.screen, before);
    session.input("1", &mut app, &texts).expect("choose first");
    assert_eq!(app.screen, ScreenId::Settings);
}

#[test]
fn search_does_not_open_a_setting_missing_from_the_platform() {
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.settings.supports.kill_switch = false;
    let before = app.screen;
    let mut session = PlainSession::new(Vec::new());
    session
        .input("search leak protection", &mut app, &texts)
        .expect("search");
    session
        .input("1", &mut app, &texts)
        .expect("select unavailable setting");
    assert_eq!(
        app.screen, before,
        "an unsupported setting must not open an unrelated row"
    );
    assert!(transcript(session).contains("Unavailable"));
}

#[test]
fn legacy_search_explains_unavailable_without_changing_policy_in_both_languages() {
    for (language, query, reason) in [
        ("en", "Allow the legacy routing method", "In development"),
        ("ru", "Разрешить устаревший", "В разработке"),
    ] {
        let texts = Texts::load(Some(language), &[]);
        let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
        let before_screen = app.screen;
        let before_outbox = app.outbox.len();
        let mut session = PlainSession::new(Vec::new());
        session
            .input(&format!("search {query}"), &mut app, &texts)
            .expect("search");
        let result = session
            .search_results
            .iter()
            .position(|target| {
                target.descriptor_id() == "setting.settings.experimental.allow-mode-a.label"
            })
            .expect("legacy option must be discoverable");
        session
            .input(&(result + 1).to_string(), &mut app, &texts)
            .expect("choose result");
        assert_eq!(
            app.screen, before_screen,
            "unavailable mode must not navigate or change settings"
        );
        assert_eq!(
            app.outbox.len(),
            before_outbox,
            "search must not send a policy operation"
        );
        assert!(
            transcript(session).contains(reason),
            "the reason must use the UI language"
        );
    }
}

#[test]
fn plain_search_rechecks_capability_after_printing_the_results() {
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.settings.supports.kill_switch = true;
    let before = app.screen;
    let mut session = PlainSession::new(Vec::new());
    session
        .input("search leak protection", &mut app, &texts)
        .expect("search");
    app.settings.supports.kill_switch = false;
    session
        .input("1", &mut app, &texts)
        .expect("select old result");
    assert_eq!(
        app.screen, before,
        "a stale result cannot open a setting the platform no longer offers"
    );
}

#[test]
fn search_command_does_not_interrupt_the_first_run_question() {
    let texts = texts_en();
    let mut app = AppState::new(ScreenId::Wizard, false);
    let mut session = PlainSession::new(Vec::new());

    session
        .input("search leak", &mut app, &texts)
        .expect("answer");

    assert!(
        session.search_results.is_empty(),
        "search must wait until the question is answered"
    );
    assert_eq!(app.screen, ScreenId::Wizard);
}

#[test]
fn search_snapshot_expires_when_a_question_consumes_the_next_answer() {
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session
        .input("search leak", &mut app, &texts)
        .expect("search");
    assert!(!session.search_results.is_empty());
    app.open(ScreenId::Wizard);
    session
        .input("1", &mut app, &texts)
        .expect("answer question");
    app.open(ScreenId::Status);
    session.input("1", &mut app, &texts).expect("choose status");
    assert_eq!(
        app.screen,
        ScreenId::Status,
        "a number answered to the menu must not activate an older search result"
    );
}

#[test]
fn each_tui_catalog_target_can_be_found_and_opens_its_screen() {
    use nrr_client_logic::search_navigation::catalog;
    let texts = texts_en();
    for descriptor in catalog()
        .iter()
        .filter(|entry| entry.surfaces.iter().any(|surface| surface == "tui"))
    {
        let title = texts.dynamic(&descriptor.title_key, &descriptor.title_fallback);
        let targets = PlainSession::<Vec<u8>>::search_targets(&title, &texts);
        let target = targets
            .into_iter()
            .find(|target| target.descriptor_id() == descriptor.id)
            .unwrap_or_else(|| panic!("missing TUI handler: {}", descriptor.id));
        let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
        if !descriptor.tui_unavailable_reason.is_empty() {
            let screen = app.screen;
            let outbox = app.outbox.len();
            assert!(!target.available(&app), "{}", descriptor.id);
            target.open(&mut app);
            assert_eq!(app.screen, screen, "{}", descriptor.id);
            assert_eq!(app.outbox.len(), outbox, "{}", descriptor.id);
            continue;
        }
        target.open(&mut app);
        let expected = match target {
            SearchTarget::Screen(screen) => screen,
            SearchTarget::Refresh => ScreenId::Interfaces,
            SearchTarget::AddRule => ScreenId::Rules,
            SearchTarget::Logs | SearchTarget::CheckSite => ScreenId::Diagnostics,
            SearchTarget::LeakProtection | SearchTarget::Setting(_) => ScreenId::Settings,
            SearchTarget::OtherAction(descriptor) => match descriptor.id.as_str() {
                "action.open-notification-center" => ScreenId::Status,
                "action.emergency-reset-script" => ScreenId::Settings,
                "action.archive-export" | "action.audit-restart" | "action.logs-refresh" => {
                    ScreenId::Diagnostics
                }
                "action.cache-seed-browser"
                | "action.cache-clear-app"
                | "action.cache-clear-os" => ScreenId::Cache,
                "action.trace-entries" | "action.trace-refresh-entries" => ScreenId::Trace,
                "action.external-address-probe" | "action.outage-open-routes" => {
                    ScreenId::Interfaces
                }
                "action.outage-refresh" => ScreenId::OutageBlocks,
                _ => ScreenId::Rules,
            },
        };
        assert_eq!(app.screen, expected, "{}", descriptor.id);
    }
}

#[test]
fn every_terminal_screen_and_settings_category_is_searchable() {
    let catalog = nrr_client_logic::search_navigation::catalog();
    for screen in ScreenId::ALL {
        let id = SearchTarget::Screen(screen).descriptor_id();
        assert!(
            catalog
                .iter()
                .any(|entry| entry.id == id && entry.surfaces.iter().any(|s| s == "tui")),
            "missing screen {screen:?}"
        );
    }
    for category in [
        "notifications",
        "routing",
        "browser-extension",
        "failure-policy",
        "service",
        "presets",
        "logs",
        "traffic",
        "updates",
        "terminal",
    ] {
        assert!(
            catalog.iter().any(|entry| entry.kind == "section"
                && entry.tui_category == category
                && entry.tui_item.is_empty()
                && entry.surfaces.iter().any(|s| s == "tui")),
            "missing settings category {category}"
        );
    }
}

#[test]
fn route_file_and_archive_results_open_forms_without_running_operations() {
    let texts = texts_en();
    for (id, screen) in [
        ("action.preset-import-primary", ScreenId::Rules),
        ("action.preset-import-secondary", ScreenId::Rules),
        ("action.preset-export-primary", ScreenId::Rules),
        ("action.preset-export-secondary", ScreenId::Rules),
        ("action.archive-export", ScreenId::Diagnostics),
    ] {
        let descriptor = nrr_client_logic::search_navigation::catalog()
            .iter()
            .find(|d| d.id == id)
            .expect("descriptor");
        let title = texts.dynamic(&descriptor.title_key, &descriptor.title_fallback);
        let target = PlainSession::<Vec<u8>>::search_targets(&title, &texts)
            .into_iter()
            .find(|target| target.descriptor_id() == id)
            .expect("result");
        let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
        target.open(&mut app);
        assert_eq!(app.screen, screen, "{id}");
    }
}

#[test]
fn navigation_to_cache_actions_does_not_clear_or_seed_the_cache() {
    use nrr_ipc_client::ConnectionStatus;
    use nrr_shared::ipc::IpcOperationName;
    let texts = texts_en();
    for id in [
        "action.cache-seed-browser",
        "action.cache-clear-app",
        "action.cache-clear-os",
    ] {
        let descriptor = nrr_client_logic::search_navigation::catalog()
            .iter()
            .find(|d| d.id == id)
            .expect("descriptor");
        let title = texts.dynamic(&descriptor.title_key, &descriptor.title_fallback);
        let target = PlainSession::<Vec<u8>>::search_targets(&title, &texts)
            .into_iter()
            .find(|target| target.descriptor_id() == id)
            .expect("result");
        let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
        let fake = crate::testing::FakeService::new(ConnectionStatus::Connected);
        target.open(&mut app);
        crate::screens::suggestions::tests::drain(&mut app, &fake);
        assert_eq!(app.screen, ScreenId::Cache);
        assert!(
            fake.sent(IpcOperationName::CacheClear).is_empty(),
            "{id} cleared cache"
        );
        assert!(
            fake.sent(IpcOperationName::SeedFromBrowserHistory)
                .is_empty(),
            "{id} seeded cache"
        );
    }
}

#[test]
fn third_party_search_opens_the_existing_information_section() {
    let texts = texts_en();
    let target = PlainSession::<Vec<u8>>::search_targets("third-party components", &texts)
        .into_iter()
        .find(|target| target.descriptor_id() == "action.license-third-party")
        .expect("third-party information is searchable");
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    target.open(&mut app);
    assert_eq!(app.screen, ScreenId::Settings);
    assert_eq!(
        app.settings.open,
        Some(crate::screens::settings::Category::Updates)
    );
}

#[test]
fn emergency_script_is_searchable_in_both_languages_without_running_it() {
    for (language, query) in [
        ("en", "Emergency network reset script"),
        ("ru", "Скрипт аварийного сброса сети"),
    ] {
        let texts = Texts::load(Some(language), &[]);
        let target = PlainSession::<Vec<u8>>::search_targets(query, &texts)
            .into_iter()
            .find(|target| target.descriptor_id() == "action.emergency-reset-script")
            .expect("recovery script is searchable");
        let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
        target.open(&mut app);
        assert_eq!(app.screen, ScreenId::Settings);
        assert!(
            app.settings.recovery_script_info,
            "the read-only script information opens"
        );
        let view = screen(ScreenId::Settings).view(&app, &texts);
        assert!(
            view.panels
                .iter()
                .flat_map(|panel| &panel.lines)
                .any(|line| line.plain_text().contains("reset-network")),
            "the packaged path is shown in a development build"
        );
    }
}

#[test]
fn project_information_search_opens_the_existing_about_section() {
    let texts = texts_en();
    let target = PlainSession::<Vec<u8>>::search_targets("project", &texts)
        .into_iter()
        .find(|target| target.descriptor_id() == "action.project-information")
        .expect("project information is searchable");
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    target.open(&mut app);
    assert_eq!(app.screen, ScreenId::Settings);
    assert_eq!(
        app.settings.open,
        Some(crate::screens::settings::Category::Updates)
    );
}

#[test]
fn license_agreement_search_displays_the_session_language_without_accepting() {
    for (language, query, expected) in [
        (
            "en",
            "license agreement",
            "NetRuleRouter End-User License Agreement",
        ),
        (
            "ru",
            "пользовательское соглашение",
            "Пользовательское соглашение NetRuleRouter",
        ),
    ] {
        let texts = Texts::load(Some(language), &[]);
        let target = PlainSession::<Vec<u8>>::search_targets(query, &texts)
            .into_iter()
            .find(|target| target.descriptor_id() == "action.license-eula")
            .expect("agreement is searchable");
        let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
        target.open(&mut app);
        let view = screen(ScreenId::Settings).view(&app, &texts);
        assert!(
            view.panels
                .iter()
                .flat_map(|panel| &panel.lines)
                .any(|line| line.plain_text().contains(expected)),
            "agreement text in {language}"
        );
        assert!(
            !app.wizard.licence_pending(),
            "viewing must not request acceptance"
        );
    }
}

#[test]
fn line_mode_can_close_the_read_only_agreement_without_accepting() {
    let texts = texts_en();
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    let mut session = PlainSession::new(Vec::new());
    session
        .input("search license agreement", &mut app, &texts)
        .expect("search");
    session.input("1", &mut app, &texts).expect("open");
    assert!(app.settings.license_info);
    session.input("b", &mut app, &texts).expect("back");
    assert!(!app.settings.license_info);
    assert!(!app.wizard.licence_pending());
    assert!(transcript(session).contains("NetRuleRouter End-User License Agreement"));
}

#[test]
fn notification_center_search_only_opens_the_feed() {
    use nrr_ipc_client::ConnectionStatus;
    use nrr_shared::ipc::IpcOperationName;
    let descriptor = nrr_client_logic::search_navigation::catalog()
        .iter()
        .find(|entry| entry.id == "action.open-notification-center")
        .expect("descriptor");
    let mut app = app_at(Link::Connected, Some(&Fixture::healthy()));
    app.open(ScreenId::Rules);
    let _ = app.outbox.take();
    let fake = crate::testing::FakeService::new(ConnectionStatus::Connected);
    SearchTarget::OtherAction(descriptor).open(&mut app);
    crate::screens::suggestions::tests::drain(&mut app, &fake);
    assert_eq!(app.screen, ScreenId::Status);
    assert_eq!(app.focus, crate::state::Focus::Feed);
    assert!(fake.sent(IpcOperationName::BlockNoticeMutesSet).is_empty());
    assert!(fake
        .sent(IpcOperationName::BlockNoticeJournalAck)
        .is_empty());
}

#[test]
fn search_destinations_cannot_bypass_the_licence_screen() {
    let mut app = AppState::new(ScreenId::Wizard, false);
    app.wizard.at_startup(0, "en", None);
    assert!(app.wizard.licence_pending());
    for target in [
        SearchTarget::Screen(ScreenId::Rules),
        SearchTarget::LeakProtection,
        SearchTarget::Logs,
        SearchTarget::Refresh,
        SearchTarget::CheckSite,
    ] {
        target.open(&mut app);
        assert_eq!(app.screen, ScreenId::Wizard);
        assert!(app.settings.open.is_none());
    }
}
