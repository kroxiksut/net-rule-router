//! Ranking for client-side search and navigation catalogs.
//!
//! The declarative catalog is shared with the QML client. Each surface resolves
//! the translation keys and implements the destinations it supports.

use std::sync::OnceLock;

/// A destination's locale keys and supported client surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchDescriptor {
    pub id: String,
    pub kind: String,
    pub requires: Vec<String>,
    pub title_key: String,
    pub title_fallback: String,
    pub path_key: String,
    pub path_fallback: String,
    pub description_key: String,
    pub description_fallback: String,
    pub aliases_key: String,
    pub aliases_fallback: String,
    pub surfaces: Vec<String>,
    pub gui_category: String,
    pub gui_section: String,
    /// Stable TUI destination, independent of labels and row positions.
    pub tui_category: String,
    pub tui_item: String,
    /// Nonempty when the terminal may describe, but must not open, a target.
    pub tui_unavailable_reason: String,
}

/// The catalog compiled into Rust and passed to graphical clients at launch.
pub fn catalog() -> &'static [SearchDescriptor] {
    static CATALOG: OnceLock<Vec<SearchDescriptor>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let Ok(values) = serde_json::from_str::<Vec<serde_json::Value>>(catalog_source()) else {
            return Vec::new();
        };
        values
            .into_iter()
            .map(|value| {
                let field = |name: &str| {
                    value
                        .get(name)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                SearchDescriptor {
                    id: field("id"),
                    kind: field("kind"),
                    requires: value
                        .get("requires")
                        .and_then(serde_json::Value::as_array)
                        .map_or_else(
                            || vec![String::new()],
                            |items| {
                                items
                                    .iter()
                                    .map(|item| item.as_str().unwrap_or_default().to_owned())
                                    .collect()
                            },
                        ),
                    title_key: field("title_key"),
                    title_fallback: field("title_fallback"),
                    path_key: field("path_key"),
                    path_fallback: field("path_fallback"),
                    description_key: field("description_key"),
                    description_fallback: field("description_fallback"),
                    aliases_key: field("aliases_key"),
                    aliases_fallback: field("aliases_fallback"),
                    gui_category: field("gui_category"),
                    gui_section: field("gui_section"),
                    tui_category: field("tui_category"),
                    tui_item: field("tui_item"),
                    tui_unavailable_reason: field("tui_unavailable_reason"),
                    surfaces: value
                        .get("surfaces")
                        .and_then(serde_json::Value::as_array)
                        .map_or_else(Vec::new, |items| {
                            items
                                .iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        }),
                }
            })
            .collect()
    })
}

/// An unknown or unconfirmed capability never makes a destination available.
pub fn supports_requirements(
    requires: &[String],
    supports: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    requires.iter().all(|requirement| {
        requirement == "killSwitch"
            && supports.get(requirement) == Some(&serde_json::Value::Bool(true))
    })
}

/// The same neutral source used by [`catalog`], for the launcher's QML context.
pub const fn catalog_source() -> &'static str {
    include_str!(concat!(env!("OUT_DIR"), "/search_catalog.json"))
}

/// One searchable destination after the client has resolved its localised
/// title, path and explanatory text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchEntry<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub path: &'a str,
    pub description: &'a str,
    pub aliases: &'a [&'a str],
}

impl<'a> SearchEntry<'a> {
    pub const fn new(
        id: &'a str,
        title: &'a str,
        path: &'a str,
        description: &'a str,
        aliases: &'a [&'a str],
    ) -> Self {
        Self {
            id,
            title,
            path,
            description,
            aliases,
        }
    }
}

/// A matching destination, ordered by the strength of its match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchResult<'a> {
    pub entry: &'a SearchEntry<'a>,
}

/// Returns matching entries in the stable order a search palette presents.
///
/// An exact title is strongest, then a title beginning with the request, then
/// an alias and finally words found in the path or description. Empty input
/// deliberately returns no results: the palette must not become a second,
/// unfiltered navigation menu.
pub fn rank<'a>(query: &str, entries: &'a [SearchEntry<'a>]) -> Vec<SearchResult<'a>> {
    let needle = normalise(query);
    if needle.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<(usize, usize, SearchResult<'a>)> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            match_rank(&needle, entry).map(|strength| (strength, index, SearchResult { entry }))
        })
        .collect();
    found.sort_by_key(|(strength, index, _)| (*strength, *index));
    found.into_iter().map(|(_, _, result)| result).collect()
}

fn match_rank(needle: &str, entry: &SearchEntry<'_>) -> Option<usize> {
    let title = normalise(entry.title);
    if title == needle {
        return Some(0);
    }
    if starts_with_word(&title, needle) {
        return Some(1);
    }
    if title.contains(needle) {
        return Some(2);
    }
    if entry
        .aliases
        .iter()
        .any(|alias| normalise(alias).contains(needle))
    {
        return Some(3);
    }
    let path = normalise(entry.path);
    if path.contains(needle) {
        return Some(4);
    }
    normalise(entry.description).contains(needle).then_some(5)
}

fn normalise(value: &str) -> String {
    value
        .split(crate::js::is_whitespace)
        .filter(|word| !word.is_empty())
        .map(crate::js::key_lower)
        .collect::<Vec<_>>()
        .join(" ")
}

fn starts_with_word(haystack: &str, needle: &str) -> bool {
    haystack.starts_with(needle)
        || haystack
            .split(' ')
            .skip(1)
            .any(|word| word.starts_with(needle))
}
