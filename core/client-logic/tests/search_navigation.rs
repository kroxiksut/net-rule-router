use nrr_client_logic::search_navigation::{rank, SearchEntry};

#[test]
fn exact_title_beats_alias_and_description_matches() {
    let entries = [
        SearchEntry::new(
            "settings.dns",
            "DNS servers",
            "Routing",
            "Choose resolvers",
            &["name lookup"],
        ),
        SearchEntry::new(
            "settings.dns-compatibility",
            "DNS compatibility",
            "Routing",
            "Fix name lookup problems",
            &["dns"],
        ),
        SearchEntry::new(
            "diagnostics.logs",
            "Logs",
            "Diagnostics",
            "DNS events are recorded here",
            &[],
        ),
    ];

    let found = rank("dns", &entries);

    assert_eq!(
        found
            .iter()
            .map(|result| result.entry.id)
            .collect::<Vec<_>>(),
        vec![
            "settings.dns",
            "settings.dns-compatibility",
            "diagnostics.logs"
        ]
    );
}

#[test]
fn search_ignores_case_and_extra_space_but_not_an_empty_query() {
    let entries = [SearchEntry::new(
        "settings.leak-protection",
        "Leak protection",
        "Routing",
        "Keep traffic from using the wrong connection",
        &["kill switch"],
    )];

    assert_eq!(rank("  KILL   SWITCH ", &entries).len(), 1);
    assert!(rank("", &entries).is_empty());
}

#[test]
fn short_name_help_finds_the_domain_completion_setting_in_both_languages() {
    use nrr_client_logic::search_navigation::catalog;
    use serde_json::Value;

    let entry = catalog()
        .iter()
        .find(|entry| entry.id == "setting.settings.routing.short-names.enable")
        .expect("short-name setting");
    for (locale, needle) in [
        (include_str!("../../../locales/en.json"), "work computers"),
        (
            include_str!("../../../locales/ru.json"),
            "рабочие компьютеры",
        ),
    ] {
        let translations: Value = serde_json::from_str(locale).expect("locale");
        let resolve = |key: &str| {
            key.split('.')
                .try_fold(&translations, |node, part| node.get(part))
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        let searchable = SearchEntry::new(
            &entry.id,
            resolve(&entry.title_key),
            resolve(&entry.path_key),
            resolve(&entry.description_key),
            &[],
        );
        assert_eq!(
            rank(needle, &[searchable]).len(),
            1,
            "short-name help must find the setting for {needle}"
        );
    }
}

#[test]
fn console_path_can_be_found_for_adding_or_removing_without_claiming_its_state() {
    use nrr_client_logic::search_navigation::catalog;
    use serde_json::Value;

    let entry = catalog()
        .iter()
        .find(|entry| entry.id == "action.console-path")
        .expect("console PATH action");
    for (locale, queries, forbidden) in [
        (
            include_str!("../../../locales/en.json"),
            ["add", "remove"],
            ["add", "remove"],
        ),
        (
            include_str!("../../../locales/ru.json"),
            ["добавить", "удалить"],
            ["добавить", "удалить"],
        ),
    ] {
        let translations: Value = serde_json::from_str(locale).expect("locale");
        let resolve = |key: &str| {
            key.split('.')
                .try_fold(&translations, |node, part| node.get(part))
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        let title = resolve(&entry.title_key);
        let aliases: Vec<&str> = resolve(&entry.aliases_key).split(',').collect();
        let searchable = SearchEntry::new(&entry.id, title, "", "", &aliases);
        for query in queries {
            assert_eq!(rank(query, &[searchable]).len(), 1, "query: {query}");
        }
        for word in forbidden {
            assert!(
                !title.to_lowercase().contains(word),
                "search result cannot promise an action before the current PATH state is known"
            );
        }
    }
}
