#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod js_harness;

use js_harness::{arg, check, JsLib};
use nrr_client_logic::search_navigation::{catalog, rank, SearchEntry};
use serde_json::Value;

#[test]
fn gui_catalog_route_templates_follow_shared_connection_vectors() {
    let cases: Value = serde_json::from_str(include_str!("vectors/search_route_templates.json"))
        .expect("route template vectors");
    let mut js = JsLib::load("search_navigation.js");
    for case in cases.as_array().expect("cases") {
        let key = case["key"].as_str().expect("locale key");
        let template = format!(
            "tui.settings.{}",
            case["template"].as_str().expect("template")
        );
        let when = case["when"].as_str().expect("condition");
        for (primary, secondary) in [("", ""), ("Home", ""), ("", "VPN"), ("Home", "VPN")] {
            let expected = match when {
                "primary" => !primary.is_empty(),
                "secondary" => !secondary.is_empty(),
                "either" => !primary.is_empty() || !secondary.is_empty(),
                _ => panic!("invalid condition {when}"),
            };
            let args = serde_json::json!([key, primary, secondary]);
            let result = js.eval_json(&format!("searchTemplate(...{args})"));
            assert_eq!(
                result.as_str(),
                Some(if expected { &template } else { "" }),
                "{key} {primary} {secondary}"
            );
        }
    }
}

#[test]
fn every_gui_search_result_has_a_real_destination() {
    let mut js = JsLib::load("search_navigation.js");
    let source: Value = serde_json::from_str(nrr_client_logic::search_navigation::catalog_source())
        .expect("catalog JSON");
    for entry in catalog()
        .iter()
        .filter(|entry| entry.surfaces.iter().any(|s| s == "gui"))
    {
        let id = serde_json::to_string(&entry.id).expect("ID JSON");
        let descriptor = source
            .as_array()
            .expect("catalog array")
            .iter()
            .find(|row| row["id"] == entry.id)
            .expect("catalog descriptor");
        let destination = js.eval_json(&format!("guiDestination({id}, {descriptor})"));
        assert!(
            destination.is_object(),
            "{} is offered without a GUI destination",
            entry.id
        );
        assert!(
            destination["section"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "{} has no section",
            entry.id
        );
        if let Some(action) = destination["action"].as_str() {
            assert!(
                matches!(
                    action,
                    "leak-protection"
                        | "refresh-connections"
                        | "check-site"
                        | "add-rule"
                        | "language"
                        | "setting"
                        | "category"
                        | "section-setting"
                        | "open-suggestions"
                        | "open-overlaps"
                        | "open-app-groups"
                        | "check-rules-sync"
                        | "about"
                        | "licenses"
                        | "license-eula"
                        | "license-third-party"
                        | "documentation"
                        | "check-updates"
                        | "load-rules"
                        | "export-rules"
                        | "export-settings"
                        | "check-service"
                        | "safe-rollback"
                        | "logs-folder"
                        | "telegram"
                        | "notification-center"
                ),
                "{} declares an unknown GUI action {action}",
                entry.id
            );
        }
    }
    assert!(
        js.eval_json("guiDestination('setting.new-unregistered')")
            .is_null(),
        "an unregistered setting must not look navigable"
    );
}

#[test]
fn search_navigation_matches_js() {
    check(
        "search_navigation",
        &mut JsLib::load("search_navigation.js"),
        |input| format!("rank({}, {})", arg(input, "query"), arg(input, "entries")),
        |input| {
            let rows = input["entries"].as_array().expect("entries");
            let aliases: Vec<Vec<&str>> = rows
                .iter()
                .map(|row| {
                    row.get("aliases")
                        .and_then(Value::as_array)
                        .map_or_else(Vec::new, |values| {
                            values.iter().filter_map(Value::as_str).collect()
                        })
                })
                .collect();
            let entries: Vec<_> = rows
                .iter()
                .zip(&aliases)
                .map(|(row, words)| {
                    SearchEntry::new(
                        row["id"].as_str().expect("id"),
                        row["title"].as_str().expect("title"),
                        row["path"].as_str().expect("path"),
                        row["description"].as_str().expect("description"),
                        words,
                    )
                })
                .collect();
            Value::Array(
                rank(input["query"].as_str().unwrap_or_default(), &entries)
                    .into_iter()
                    .map(|result| Value::String(result.entry.id.to_owned()))
                    .collect(),
            )
        },
    );
}

#[test]
fn catalog_has_one_identity_and_translations_on_both_surfaces() {
    use std::collections::HashSet;
    let mut ids = HashSet::new();
    let source: Value = serde_json::from_str(nrr_client_logic::search_navigation::catalog_source())
        .expect("catalog JSON");
    let js_entries = source.as_array().expect("catalog is an array");
    assert_eq!(js_entries.len(), catalog().len());
    assert!(
        !catalog().is_empty(),
        "a broken embedded catalog must not silently erase search"
    );
    for (entry, js_entry) in catalog().iter().zip(js_entries) {
        assert!(ids.insert(&entry.id), "duplicate search ID: {}", entry.id);
        for (name, rust_value) in [
            ("id", &entry.id),
            ("kind", &entry.kind),
            ("title_key", &entry.title_key),
            ("title_fallback", &entry.title_fallback),
            ("path_key", &entry.path_key),
            ("path_fallback", &entry.path_fallback),
            ("description_key", &entry.description_key),
            ("description_fallback", &entry.description_fallback),
            ("aliases_key", &entry.aliases_key),
            ("aliases_fallback", &entry.aliases_fallback),
        ] {
            assert_eq!(
                js_entry[name].as_str(),
                Some(rust_value.as_str()),
                "{}: {name}",
                entry.id
            );
        }
        let js_surfaces: Vec<_> = js_entry["surfaces"]
            .as_array()
            .expect("surfaces")
            .iter()
            .map(|surface| surface.as_str().expect("surface string"))
            .collect();
        assert_eq!(
            js_surfaces,
            entry
                .surfaces
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        assert_eq!(js_entry["requires"], serde_json::json!(entry.requires));
        assert_eq!(
            js_entry["tui_unavailable_reason"].as_str().unwrap_or(""),
            entry.tui_unavailable_reason,
            "{}: the terminal must not lose its availability reason",
            entry.id
        );
        assert!(
            !entry.surfaces.is_empty(),
            "{} has no supported surface",
            entry.id
        );
        assert!(
            entry
                .surfaces
                .iter()
                .all(|surface| surface == "gui" || surface == "tui"),
            "{} has an unknown surface",
            entry.id
        );
        for locale in [
            include_str!("../../../locales/en.json"),
            include_str!("../../../locales/ru.json"),
        ] {
            let translations: Value = serde_json::from_str(locale).expect("locale JSON");
            for key in [
                &entry.title_key,
                &entry.path_key,
                &entry.description_key,
                &entry.aliases_key,
            ] {
                if key.is_empty() {
                    continue;
                }
                let value = key
                    .split('.')
                    .try_fold(&translations, |parent, part| parent.get(part));
                assert!(
                    value
                        .and_then(Value::as_str)
                        .is_some_and(|text| !text.is_empty()),
                    "missing locale key {key}"
                );
            }
        }
    }
}

#[test]
fn leak_protection_search_result_declares_the_capability_it_needs() {
    let source: Value = serde_json::from_str(nrr_client_logic::search_navigation::catalog_source())
        .expect("catalog JSON");
    let entries = source.as_array().expect("catalog array");
    let leak = entries
        .iter()
        .find(|entry| entry["id"] == "setting.leak-protection")
        .expect("leak protection is searchable");
    assert_eq!(leak["kind"], "setting");
    assert_eq!(leak["requires"], serde_json::json!(["killSwitch"]));
    for entry in entries {
        assert!(
            matches!(
                entry["kind"].as_str(),
                Some("section" | "setting" | "action")
            ),
            "unrecognised type: {}",
            entry["id"]
        );
        assert!(
            entry["requires"].is_array(),
            "{} has no capability list",
            entry["id"]
        );
    }
}

#[test]
fn search_never_offers_an_unsupported_or_unknown_capability() {
    let mut js = JsLib::load("search_navigation.js");
    for (requirements, supports, expected) in [
        (serde_json::json!([]), serde_json::json!({}), true),
        (
            serde_json::json!(["killSwitch"]),
            serde_json::json!({"killSwitch": true}),
            true,
        ),
        (
            serde_json::json!(["killSwitch"]),
            serde_json::json!({"killSwitch": false}),
            false,
        ),
        (
            serde_json::json!(["killSwitch"]),
            serde_json::json!({}),
            false,
        ),
        (
            serde_json::json!(["futureCapability"]),
            serde_json::json!({"futureCapability": true}),
            false,
        ),
    ] {
        let result = js.eval_json(&format!("supportsRequirements({requirements}, {supports})"));
        assert_eq!(
            result,
            Value::Bool(expected),
            "requirements {requirements}, supports {supports}"
        );
        let requirements: Vec<String> = serde_json::from_value(requirements).expect("requirements");
        assert_eq!(
            nrr_client_logic::search_navigation::supports_requirements(
                &requirements,
                supports.as_object().expect("supports")
            ),
            expected
        );
    }
}
