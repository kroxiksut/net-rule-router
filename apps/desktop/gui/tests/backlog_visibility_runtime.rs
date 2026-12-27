use std::path::PathBuf;
use std::process::Command;

#[test]
fn scrolling_a_backlog_card_into_view_is_required_to_report_it_visible() {
    run_qml_test("tst_backlog_visibility.qml");
}

#[test]
fn intersecting_ranges_explain_each_shared_address() {
    run_qml_test("tst_overlap_explanation.qml");
}

#[test]
fn asking_again_waits_for_a_durable_revoke_and_does_not_restore_unknown_state() {
    run_qml_test("tst_overlap_ask_again_race.qml");
}

#[test]
fn managed_requests_ui_requires_the_current_owner_and_confirmed_decision() {
    run_qml_test("tst_managed_policy_requests.qml");
}

#[test]
fn managed_policy_changes_require_a_current_review() {
    run_qml_test("tst_managed_policy_settings.qml");
}

#[test]
fn overlap_rule_columns_have_neutral_labels_in_both_locales() {
    for (source, first, second) in [
        (
            include_str!("../../../../locales/en.json"),
            "Rule",
            "Other rule",
        ),
        (
            include_str!("../../../../locales/ru.json"),
            "Правило",
            "Другое правило",
        ),
    ] {
        let locale: serde_json::Value = serde_json::from_str(source.trim_start_matches('\u{feff}'))
            .unwrap_or_else(|error| panic!("read locale: {error}"));
        assert_eq!(locale["rules"]["overlaps"]["column"]["winner"], first);
        assert_eq!(locale["rules"]["overlaps"]["column"]["loser"], second);
    }
}

fn run_qml_test(file: &str) {
    let executable = if cfg!(windows) {
        "qmltestrunner.exe"
    } else {
        "qmltestrunner"
    };
    let mut directories: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default();
    if let Some(prefixes) = std::env::var_os("CMAKE_PREFIX_PATH") {
        directories.extend(std::env::split_paths(&prefixes).map(|path| path.join("bin")));
    }
    directories.push(PathBuf::from("/usr/lib/qt6/bin"));
    let runner = std::env::var_os("NRR_QMLTESTRUNNER")
        .map(PathBuf::from)
        .or_else(|| {
            directories
                .into_iter()
                .map(|directory| directory.join(executable))
                .find(|path| path.is_file())
        });
    let Some(runner) = runner else {
        assert!(
            std::env::var_os("NRR_REQUIRE_QT_TESTS").is_none(),
            "Qt runtime tests require NRR_QMLTESTRUNNER or qmltestrunner on PATH"
        );
        eprintln!("Qt SDK absent: skipping {file}");
        return;
    };
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/qml")
        .join(file);
    let output = Command::new(runner)
        .env("QT_QUICK_CONTROLS_STYLE", "Basic")
        .args(["-platform", "offscreen", "-input"])
        .arg(fixture)
        .output()
        .unwrap_or_else(|error| panic!("run {file}: {error}"));
    assert!(
        output.status.success(),
        "{file} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
