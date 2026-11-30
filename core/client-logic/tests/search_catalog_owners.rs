#![allow(clippy::expect_used)]

//! A feature owner can add searchable entries without editing a central list.

use std::collections::BTreeSet;
use std::path::Path;

use nrr_client_logic::search_navigation::catalog_source;
use serde_json::Value;

#[path = "../build_support/search_catalog.rs"]
mod search_catalog_builder;

fn fragment(owner: &str, id: &str) -> String {
    serde_json::json!([{
        "owner": owner, "id": id, "kind": "setting", "requires": [],
        "title_key": "test.title", "title_fallback": "Test",
        "path_key": "", "path_fallback": "", "description_key": "", "description_fallback": "",
        "aliases_key": "test.aliases", "aliases_fallback": "test", "surfaces": ["gui", "tui"]
    }])
    .to_string()
}

#[test]
fn a_new_owner_fragment_is_included_without_a_central_registry_change() {
    let dir = tempfile::tempdir().expect("temporary catalog");
    std::fs::write(
        dir.path().join("10-first.json"),
        fragment("10-first", "setting.first"),
    )
    .expect("first owner");
    let first: Value =
        serde_json::from_str(&search_catalog_builder::collect(dir.path()).expect("collect first"))
            .expect("first catalog");
    assert_eq!(first[0]["id"], "setting.first");

    std::fs::write(
        dir.path().join("20-new.json"),
        fragment("20-new", "setting.new"),
    )
    .expect("new owner");
    let next: Value =
        serde_json::from_str(&search_catalog_builder::collect(dir.path()).expect("collect both"))
            .expect("new catalog");
    assert_eq!(next.as_array().expect("array").len(), 2);
    assert_eq!(next[0]["id"], "setting.first");
    assert_eq!(next[1]["id"], "setting.new");
}

#[test]
fn duplicate_ids_from_two_owners_are_refused() {
    let dir = tempfile::tempdir().expect("temporary catalog");
    std::fs::write(
        dir.path().join("10-first.json"),
        fragment("10-first", "setting.duplicate"),
    )
    .expect("first owner");
    std::fs::write(
        dir.path().join("20-second.json"),
        fragment("20-second", "setting.duplicate"),
    )
    .expect("second owner");
    assert!(
        search_catalog_builder::collect(dir.path()).is_err(),
        "a duplicate ID must not silently replace a destination"
    );
}

#[test]
fn each_search_destination_is_owned_by_a_discoverable_fragment() {
    let catalog: Value = serde_json::from_str(catalog_source()).expect("catalog JSON");
    let entries = catalog.as_array().expect("catalog array");
    assert!(
        !entries.is_empty(),
        "an empty catalog would hide every destination"
    );

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("search");
    let mut owners = BTreeSet::new();
    for entry in entries {
        let id = entry["id"].as_str().expect("destination ID");
        let owner = entry["owner"]
            .as_str()
            .filter(|owner| !owner.is_empty())
            .unwrap_or_else(|| panic!("{id}: search destination has no owner"));
        assert!(
            owner
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{id}: unsafe owner name"
        );
        let path = dir.join(format!("{owner}.json"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("{id}: missing owner fragment {}: {error}", path.display())
        });
        let fragment: Value = serde_json::from_str(&text).expect("owner fragment JSON");
        let matches = fragment
            .as_array()
            .expect("fragment array")
            .iter()
            .filter(|row| row["id"] == id)
            .count();
        assert_eq!(
            matches, 1,
            "{id}: expected one declaration in its owner fragment"
        );
        owners.insert(owner);
    }
    assert!(
        owners.len() >= 2,
        "search entries must be owned by more than one feature"
    );
}
