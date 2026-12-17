use serde_json::Value;

#[test]
fn shared_ip_notice_does_not_promise_rules_always_use_the_vpn() {
    for (language, source) in [
        ("en", include_str!("../../../locales/en.json")),
        ("ru", include_str!("../../../locales/ru.json")),
    ] {
        let catalog: Value = serde_json::from_str(source).expect("locale must be valid JSON");
        for pointer in [
            "/settings/routing-behavior/ip-routing-note",
            "/tui/settings/custom-ip-routing-note",
        ] {
            let note = catalog
                .pointer(pointer)
                .and_then(Value::as_str)
                .expect("shared IP notice");
            let lower = note.to_lowercase();
            assert!(
                !lower.contains("routed sites still go through the vpn")
                    && !lower.contains("сайты из правил всё равно идут через vpn"),
                "{language} {pointer}: no unconditional VPN guarantee"
            );
            assert!(
                !lower.contains("not a routing failure")
                    && !lower.contains("не сбой маршрутизации"),
                "{language} {pointer}: an IP check alone cannot exclude a routing failure"
            );
            assert!(
                note.contains("href=\"https://2ip.ru\"")
                    && note.contains("href=\"https://whatismyipaddress.com\""),
                "{language} {pointer}: keep both links"
            );
            if pointer.starts_with("/tui/") {
                assert!(
                    note.contains("{primary}") && note.contains("{secondary}"),
                    "{language}: custom connection names must remain available"
                );
            }
        }
    }
}

#[test]
fn gui_and_terminal_fallbacks_do_not_restore_the_unconditional_claim() {
    for (surface, source) in [
        (
            "GUI",
            include_str!("../../../apps/desktop/qml/sections/settings/RoutingSettings.qml"),
        ),
        (
            "TUI custom labels",
            include_str!("../../../apps/tui/src/i18n.rs"),
        ),
        (
            "TUI default",
            include_str!("../../../apps/tui/src/screens/settings/text.rs"),
        ),
    ] {
        assert!(
            !source.contains("your routed sites still go through the VPN"),
            "{surface}: no unconditional VPN guarantee"
        );
        assert!(
            !source.contains("This is a known limitation, not a routing failure"),
            "{surface}: do not rule out a routing failure"
        );
    }
}

#[test]
fn subdomain_notice_does_not_guarantee_the_applied_connection() {
    for (language, source) in [
        ("en", include_str!("../../../locales/en.json")),
        ("ru", include_str!("../../../locales/ru.json")),
    ] {
        let catalog: Value = serde_json::from_str(source).expect("locale must be valid JSON");
        for pointer in [
            "/settings/routing-behavior/include-subdomains/note",
            "/tui/settings/custom-subdomains-note",
        ] {
            let note = catalog
                .pointer(pointer)
                .and_then(Value::as_str)
                .expect("subdomain notice");
            let lower = note.to_lowercase();
            assert!(
                !lower.contains("go over the same connection")
                    && !lower.contains("идут через то же подключение"),
                "{language} {pointer}: subdomain matching does not guarantee applied routing"
            );
            if pointer.starts_with("/tui/") {
                assert!(
                    note.contains("{secondary}"),
                    "{language}: preserve the custom connection name"
                );
            }
        }
    }
    for (surface, source) in [
        (
            "GUI",
            include_str!("../../../apps/desktop/qml/sections/settings/RoutingSettings.qml"),
        ),
        ("TUI", include_str!("../../../apps/tui/src/i18n.rs")),
    ] {
        assert!(
            !source.contains("go over the same connection as “example.com”"),
            "{surface}: do not promise an applied route"
        );
    }
}
