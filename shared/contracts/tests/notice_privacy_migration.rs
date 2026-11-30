//! The two old privacy choices remain separate until the user resolves them.
use nrr_shared::user_settings::{parse_user_settings, UserSettingsStore};
use serde_json::json;

#[test]
fn corrupted_shared_privacy_value_is_not_replaced_by_an_unrelated_edit() {
    let dir = tempfile::tempdir().expect("temp directory");
    let path = dir.path().join("settings.json");
    let original = r#"{"hide-block-addresses-shared":"yes"}"#;
    std::fs::write(&path, original).expect("write");
    assert!(UserSettingsStore::at(path.clone())
        .update(|s| s.selected_set = "other".into())
        .is_err());
    assert_eq!(std::fs::read_to_string(path).expect("read"), original);
}

#[test]
fn stale_desktop_change_cannot_revert_an_explicit_terminal_privacy_choice() {
    let base = parse_user_settings(r#"{"hide-block-addresses-desktop-observed":true,"hide-block-addresses-tui-observed":false}"#).expect("base");
    let mut current = base.clone();
    current
        .other
        .insert("hide-block-addresses-shared".into(), json!(true));
    let mut stale = base.clone();
    stale
        .other
        .insert("hide-block-addresses-desktop-observed".into(), json!(false));
    assert!(current.adopt_changes(&base, &stale));
    assert_eq!(
        current.other.get("hide-block-addresses-shared"),
        Some(&json!(true))
    );
    assert_eq!(
        current.other.get("hide-block-addresses-tui-observed"),
        Some(&json!(false))
    );
}
