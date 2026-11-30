//! Desktop and terminal clients share the user's notice preferences.

use nrr_shared::user_settings::{parse_user_settings, UserSettingsStore};
use serde_json::json;

#[test]
fn invalid_desktop_notice_preference_cannot_be_silently_overwritten() {
    let dir = tempfile::tempdir().expect("temp directory");
    let path = dir.path().join("settings.json");
    let original = r#"{"desktop-show-notifications":"false","selected-set":"user:keep"}"#;
    std::fs::write(&path, original).expect("write");
    assert!(UserSettingsStore::at(path.clone())
        .update(|s| s.selected_set = "user:new".into())
        .is_err());
    assert_eq!(std::fs::read_to_string(path).expect("read"), original);
}

#[test]
fn unrelated_stale_desktop_edit_does_not_erase_terminal_notice_choice() {
    let base = parse_user_settings(r#"{"desktop-notify-block-notices":true}"#).expect("base");
    let mut current = base.clone();
    current
        .other
        .insert("desktop-notify-block-notices".into(), json!(false));
    let mut stale = base.clone();
    stale.selected_set = "user:other".into();
    assert!(current.adopt_changes(&base, &stale));
    assert_eq!(
        current.other.get("desktop-notify-block-notices"),
        Some(&json!(false))
    );
}
