//! Guard the existing settings debt and reject a newly unindexed control.
//!
//! This scans source rather than an instantiated QML tree: inactive Loaders and
//! Repeater delegates must not disappear from the check. Unknown custom control
//! types need to be added to `is_setting_control` when they are introduced.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

#[derive(Clone, Debug)]
struct Token {
    text: String,
    line: usize,
}

#[derive(Debug)]
struct Control {
    kind: String,
    line: usize,
    fingerprint: String,
    target: Option<String>,
}

fn is_setting_control(name: &str) -> bool {
    matches!(
        name,
        "CheckBox"
            | "Switch"
            | "RadioButton"
            | "ThemedRadioButton"
            | "Slider"
            | "ComboBox"
            | "SpinBox"
            | "TextField"
            | "ThemedComboBox"
            | "ThemedSpinBox"
            | "ThemedTextField"
    )
}

// A small lexer is enough here: braces in comments and quoted strings are not
// object boundaries, and token-based fingerprints ignore formatting/comments.
fn tokens(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let mut result = Vec::new();
    let (mut i, mut line) = (0, 1);
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            i += 2;
            while i + 1 < bytes.len() && !bytes[i..].starts_with(b"*/") {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let start = i;
        let start_line = line;
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if bytes[i].is_ascii_alphanumeric()
            || matches!(bytes[i], b'_' | b'$')
            || bytes[i] >= 128
        {
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'_' | b'$')
                    || bytes[i] >= 128)
            {
                i += 1;
            }
        } else {
            i += 1;
        }
        // All boundaries above fall on UTF-8 boundaries: non-ASCII bytes are
        // collected as part of a token and quoted strings remain whole.
        result.push(Token {
            text: source[start..i].to_owned(),
            line: start_line,
        });
    }
    result
}

fn controls(source: &str) -> Vec<Control> {
    let ts = tokens(source);
    let mut stack: Vec<Option<usize>> = Vec::new();
    let mut result = Vec::new();
    for (i, token) in ts.iter().enumerate() {
        if token.text == "{" {
            let start = i.checked_sub(1).filter(|&n| {
                is_setting_control(&ts[n].text)
                    || matches!(
                        ts[n].text.as_str(),
                        "GroupBox"
                            | "ThemedButton"
                            | "LogWindowDurationCombo"
                            | "DnsCompatibilityCard"
                    )
            });
            stack.push(start);
        } else if token.text == "}" {
            let Some(start) = stack.pop().flatten() else {
                continue;
            };
            let body = &ts[start..=i];
            let mut depth = 0usize;
            let mut target = None;
            for (j, t) in body.iter().enumerate() {
                if t.text == "{" {
                    depth += 1;
                }
                if t.text == "}" {
                    depth = depth.saturating_sub(1);
                }
                if depth == 1
                    && t.text == "searchTargetId"
                    && !body
                        .get(j.wrapping_sub(1))
                        .is_some_and(|previous| previous.text == ".")
                    && body.get(j + 1).is_some_and(|v| v.text == ":")
                {
                    target = body
                        .get(j + 2)
                        .and_then(|v| v.text.strip_prefix('"'))
                        .and_then(|v| v.strip_suffix('"'))
                        .map(str::to_owned);
                    if target.as_deref() == Some("setting.settings.routing.kill-switch.protocols.")
                        && body.get(j + 3).is_some_and(|v| v.text == "+")
                    {
                        target = Some("@protocol-delegate".to_owned());
                    } else if body.get(j + 2).is_some_and(|v| v.text == "hiddenKindRow")
                        && body.iter().any(|v| v.text == "MUTABLE_NOTICE_KINDS")
                        && body
                            .iter()
                            .any(|v| v.text == "\"setting.settings.block-notices.mutes.row-all\"")
                    {
                        target = Some("@notice-delegate".to_owned());
                    }
                }
            }
            if matches!(
                ts[start].text.as_str(),
                "GroupBox" | "ThemedButton" | "LogWindowDurationCombo" | "DnsCompatibilityCard"
            ) && target.is_none()
            {
                continue;
            }
            let mut hash = 0xcbf29ce484222325u64;
            for t in body {
                for b in t.text.as_bytes().iter().copied().chain(std::iter::once(0)) {
                    hash = (hash ^ u64::from(b)).wrapping_mul(0x100000001b3);
                }
            }
            result.push(Control {
                kind: ts[start].text.clone(),
                line: ts[start].line,
                fingerprint: format!("{hash:016x}"),
                target,
            });
        }
    }
    result
}

fn coverage_errors(
    path: &str,
    source: &str,
    catalog: &Value,
    debt: &mut BTreeMap<(String, String, String), usize>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut targets = BTreeMap::new();
    for control in controls(source) {
        if let Some(id) = &control.target {
            if id == "@protocol-delegate" || id == "@notice-delegate" {
                continue;
            }
            let present = catalog.as_array().is_some_and(|rows| {
                rows.iter().any(|row| {
                    row["id"] == *id
                        && row["kind"]
                            == if control.kind == "ThemedButton"
                                || (control.kind == "ThemedTextField" && id.starts_with("action."))
                            {
                                "action"
                            } else {
                                "setting"
                            }
                        && row["surfaces"]
                            .as_array()
                            .is_some_and(|s| s.iter().any(|v| v == "gui"))
                })
            });
            if !present {
                errors.push(format!(
                    "{path}:{}: {id} has no GUI catalog entry",
                    control.line
                ));
            }
            if targets.insert(id.clone(), control.line).is_some() {
                errors.push(format!("{path}:{}: duplicate target {id}", control.line));
            }
            continue;
        }
        let key = (
            path.to_owned(),
            control.kind.clone(),
            control.fingerprint.clone(),
        );
        if let Some(count) = debt.get_mut(&key).filter(|n| **n > 0) {
            *count -= 1;
        } else {
            errors.push(format!(
                "{path}:{}: {} is not indexed (fingerprint {})",
                control.line, control.kind, control.fingerprint
            ));
        }
    }
    errors
}

fn settings_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../qml/sections/settings")
}

fn qml_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("settings directory") {
        let entry = entry.expect("settings entry");
        let kind = entry.file_type().expect("settings entry type");
        if kind.is_dir() {
            qml_files(&entry.path(), files);
        } else if kind.is_file() && entry.path().extension().is_some_and(|e| e == "qml") {
            files.push(entry.path());
        }
    }
}

#[test]
fn a_new_unindexed_control_cannot_hide_among_existing_debt() {
    let old = "GroupBox { CheckBox { text: \"old\" } }";
    let old_control = controls(old).pop().expect("old checkbox");
    let mut debt = BTreeMap::from([(
        (
            "group.qml".to_owned(),
            old_control.kind,
            old_control.fingerprint,
        ),
        1,
    )]);
    let changed = "GroupBox { CheckBox { text: \"old\" } Loader { active: false; sourceComponent: CheckBox { text: \"new\" } } }";
    let errors = coverage_errors("group.qml", changed, &serde_json::json!([]), &mut debt);
    assert_eq!(
        errors.len(),
        1,
        "inactive delegates must not hide new controls: {errors:?}"
    );
    assert!(errors[0].contains("not indexed"));
}

#[test]
fn a_duplicate_legacy_control_is_not_covered_by_one_debt_entry() {
    let source = "GroupBox { CheckBox { text: \"old\" } CheckBox { text: \"old\" } }";
    let old_control = controls(source).pop().expect("old checkbox");
    let mut debt = BTreeMap::from([(
        (
            "group.qml".to_owned(),
            old_control.kind,
            old_control.fingerprint,
        ),
        1,
    )]);
    assert_eq!(
        coverage_errors("group.qml", source, &serde_json::json!([]), &mut debt).len(),
        1
    );
}

#[test]
fn an_action_cannot_be_used_as_a_setting_target() {
    let source = r#"CheckBox { property string searchTargetId: "action.refresh" }"#;
    let catalog = serde_json::json!([{"id":"action.refresh", "kind":"action", "surfaces":["gui"]}]);
    assert_eq!(
        coverage_errors("group.qml", source, &catalog, &mut BTreeMap::new()).len(),
        1
    );
}

#[test]
fn a_named_action_button_requires_an_action_descriptor() {
    let source = r#"ThemedButton { property string searchTargetId: "action.example" }"#;
    let action = serde_json::json!([{"id":"action.example", "kind":"action", "surfaces":["gui"]}]);
    assert!(coverage_errors("group.qml", source, &action, &mut BTreeMap::new()).is_empty());
    let setting =
        serde_json::json!([{"id":"action.example", "kind":"setting", "surfaces":["gui"]}]);
    assert_eq!(
        coverage_errors("group.qml", source, &setting, &mut BTreeMap::new()).len(),
        1
    );
}

#[test]
fn two_settings_cannot_share_one_target() {
    let source = r#"GroupBox { CheckBox { property string searchTargetId: "setting.test" } CheckBox { property string searchTargetId: "setting.test" } }"#;
    let catalog = serde_json::json!([{"id":"setting.test", "kind":"setting", "surfaces":["gui"]}]);
    assert_eq!(
        coverage_errors("group.qml", source, &catalog, &mut BTreeMap::new()).len(),
        1
    );
}

#[test]
fn every_settings_control_is_indexed_or_has_an_individual_existing_debt() {
    let catalog: Value =
        serde_json::from_str(nrr_client_logic::search_navigation::catalog_source())
            .expect("catalog");
    let rows: Value =
        serde_json::from_str(include_str!("search_settings_debt.json")).expect("debt JSON");
    let mut debt = BTreeMap::new();
    for row in rows.as_array().expect("debt list") {
        let field = |key| row[key].as_str().expect("debt field").to_owned();
        assert!(
            !field("reason").trim().is_empty(),
            "each exception needs a reason"
        );
        *debt
            .entry((field("file"), field("kind"), field("fingerprint")))
            .or_insert(0usize) += 1;
    }
    let mut failures = Vec::new();
    let base = settings_dir();
    let mut files = Vec::new();
    qml_files(&base, &mut files);
    files.sort();
    let mut global_targets = BTreeMap::new();
    for path in files {
        let name = path
            .strip_prefix(&base)
            .expect("within settings")
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).expect("QML source");
        failures.extend(coverage_errors(&name, &source, &catalog, &mut debt));
        for control in controls(&source) {
            if let Some(id) = control.target {
                if let Some(previous) = global_targets.insert(id.clone(), name.clone()) {
                    if previous != name {
                        failures.push(format!(
                            "{name}:{}: target {id} already used in {previous}",
                            control.line
                        ));
                    }
                }
            }
        }
    }
    for ((file, kind, hash), count) in debt {
        if count > 0 {
            failures.push(format!("{file}: obsolete debt {kind} {hash} ({count})"));
        }
    }
    assert!(
        failures.is_empty(),
        "settings search coverage:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_gui_setting_in_catalog_has_exactly_one_control() {
    let catalog: Value =
        serde_json::from_str(nrr_client_logic::search_navigation::catalog_source())
            .expect("catalog");
    let mut files = Vec::new();
    qml_files(&settings_dir(), &mut files);
    let qml = Path::new(env!("CARGO_MANIFEST_DIR")).join("../qml");
    files.push(qml.join("components/ConnTraceSwitches.qml"));
    files.push(qml.join("components/DnsCompatibilityCard.qml"));
    files.push(qml.join("components/LinkProvidersPanel.qml"));
    files.push(qml.join("components/VpnGatewayHelper.qml"));
    files.push(qml.join("sections/CacheSection.qml"));
    files.push(qml.join("sections/SettingsSection.qml"));
    for name in [
        "ConnTraceSection.qml",
        "DiagnosticsSection.qml",
        "InterfacesRoutesSection.qml",
        "LogsSection.qml",
        "OutageBlocksSection.qml",
        "RulesSection.qml",
    ] {
        files.push(qml.join("sections").join(name));
    }
    let mut targets = BTreeMap::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("QML source");
        for control in controls(&source) {
            if let Some(id) = control.target {
                if id == "@protocol-delegate" {
                    for slug in ["tcp", "udp", "icmp", "igmp", "gre", "esp"] {
                        *targets
                            .entry(format!(
                                "setting.settings.routing.kill-switch.protocols.{slug}"
                            ))
                            .or_insert(0usize) += 1;
                    }
                    continue;
                }
                if id == "@notice-delegate" {
                    *targets
                        .entry("setting.settings.block-notices.mutes.row-all".to_owned())
                        .or_insert(0usize) += 1;
                    for notice in nrr_client_logic::notice_mutes::MUTABLE_NOTICE_KINDS {
                        *targets
                            .entry(format!("setting.{}", notice.title_key))
                            .or_insert(0usize) += 1;
                    }
                    continue;
                }
                *targets.entry(id).or_insert(0usize) += 1;
            }
        }
    }
    for row in catalog.as_array().expect("catalog array") {
        let gui = row["surfaces"]
            .as_array()
            .is_some_and(|s| s.iter().any(|v| v == "gui"));
        if !matches!(row["kind"].as_str(), Some("setting" | "action"))
            || !gui
            || (row["gui_category"].as_str().is_none() && row["gui_section"].as_str().is_none())
        {
            continue;
        }
        let id = row["id"].as_str().expect("setting ID");
        assert_eq!(
            targets.get(id).copied().unwrap_or(0),
            1,
            "{id} must resolve to one GUI control"
        );
    }
}
