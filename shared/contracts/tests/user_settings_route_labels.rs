use nrr_shared::user_settings::{format_user_settings, parse_user_settings, UserSettingsStore};
use serde_json::{json, Value};

#[test]
fn damaged_route_label_never_gets_overwritten_by_an_unrelated_update() {
    for (key, bad) in [
        ("route-primary-label", json!(42)),
        ("route-secondary-label", json!(["wrong"])),
        ("route-primary-label", json!("one\ntwo")),
        ("route-secondary-label", json!("one\rtwo")),
    ] {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("settings.json");
        let bytes = format!("{{\"{key}\":{bad},\"selected-set\":\"user:keep\"}}");
        std::fs::write(&path, &bytes).expect("write damaged input");
        let store = UserSettingsStore::at(path.clone());
        assert!(
            store
                .update(|s| s.selected_set = "user:new".into())
                .is_err(),
            "{key}: {bad}"
        );
        assert_eq!(std::fs::read_to_string(path).expect("read input"), bytes);
    }
}

#[test]
fn concurrent_route_label_edits_merge_per_key() {
    let base = parse_user_settings(
        r#"{"route-primary-label":"old primary","route-secondary-label":"old secondary"}"#,
    )
    .expect("base");
    let mut primary = base.clone();
    primary
        .other
        .insert("route-primary-label".into(), json!("new primary"));
    let mut secondary = base.clone();
    secondary
        .other
        .insert("route-secondary-label".into(), json!("new secondary"));
    let mut current = base.clone();
    assert!(current.adopt_changes(&base, &primary));
    assert!(current.adopt_changes(&base, &secondary));
    assert_eq!(
        current.other.get("route-primary-label"),
        Some(&json!("new primary"))
    );
    assert_eq!(
        current.other.get("route-secondary-label"),
        Some(&json!("new secondary"))
    );
}

#[test]
fn absent_and_empty_labels_remain_distinct_after_roundtrip() {
    for input in [
        r#"{}"#,
        r#"{"route-primary-label":"","route-secondary-label":""}"#,
    ] {
        let settings = parse_user_settings(input).expect("parse");
        let output = format_user_settings(&settings).expect("format");
        let original: Value = serde_json::from_str(input).expect("json");
        let written: Value = serde_json::from_str(&output).expect("json");
        for key in ["route-primary-label", "route-secondary-label"] {
            assert_eq!(written.get(key), original.get(key), "{key}");
        }
    }
}
