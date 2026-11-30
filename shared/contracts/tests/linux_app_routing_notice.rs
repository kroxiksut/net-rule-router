use serde_json::Value;

#[test]
fn linux_application_route_text_warns_that_first_connection_can_use_primary() {
    let locales = [
        (
            "en",
            include_str!("../../../locales/en.json"),
            "first",
            "primary",
        ),
        (
            "ru",
            include_str!("../../../locales/ru.json"),
            "перв",
            "основ",
        ),
    ];
    for (language, source, first, primary) in locales {
        let catalog: Value = serde_json::from_str(source).expect("locale must be valid JSON");
        for pointer in [
            "/rules/application-routing-note-linux",
            "/tui/settings/custom-app-routing-linux",
        ] {
            let message = catalog
                .pointer(pointer)
                .and_then(Value::as_str)
                .expect("Linux application routing notice must exist")
                .to_lowercase();
            assert!(
                message.contains(first) && message.contains(primary),
                "{language} {pointer}: warn that the first connection may use the primary route"
            );
        }
    }
}
