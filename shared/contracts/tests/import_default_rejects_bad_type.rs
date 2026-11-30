//! A malformed shared choice must not silently become an import decision.

#[test]
fn an_import_default_of_the_wrong_type_is_not_silently_accepted() {
    let result = nrr_shared::user_settings::parse_user_settings(
        r#"{"format":1,"import-only-active":"false"}"#,
    );
    assert!(
        result.is_err(),
        "the user's malformed preference must not be silently replaced"
    );
}
