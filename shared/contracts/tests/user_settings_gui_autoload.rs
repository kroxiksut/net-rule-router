use nrr_shared::user_settings::{parse_user_settings, UserSettingsStore};
use serde_json::json;

#[test]
fn concurrent_gui_autoload_change_survives_an_unrelated_stale_edit() {
    let base = parse_user_settings(r#"{"auto-load-rules-on-launch":true}"#).expect("base");
    let mut current = base.clone();
    current
        .other
        .insert("auto-load-rules-on-launch".into(), json!(false));
    let mut stale = base.clone();
    stale.selected_set = "user:other".into();
    assert!(current.adopt_changes(&base, &stale));
    assert_eq!(
        current.other.get("auto-load-rules-on-launch"),
        Some(&json!(false))
    );
    let mut changed = base.clone();
    changed
        .other
        .insert("auto-load-rules-on-launch".into(), json!(false));
    let mut untouched = base.clone();
    assert!(untouched.adopt_changes(&base, &changed));
    assert_eq!(
        untouched.other.get("auto-load-rules-on-launch"),
        Some(&json!(false))
    );
}

#[test]
fn malformed_gui_autoload_preference_is_not_overwritten() {
    let dir = tempfile::tempdir().expect("temp directory");
    let path = dir.path().join("settings.json");
    let original = r#"{"auto-load-rules-on-launch":"yes","selected-set":"user:keep"}"#;
    std::fs::write(&path, original).expect("write");
    let store = UserSettingsStore::at(path.clone());
    assert!(store
        .update(|s| s.selected_set = "user:new".into())
        .is_err());
    assert_eq!(std::fs::read_to_string(path).expect("read"), original);
}
