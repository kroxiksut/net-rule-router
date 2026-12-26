//! Read-only inventory of extension entries in the current user's browser profiles.
//!
//! Browser preference files are local, mutable evidence. They cannot establish
//! that a running browser loaded the extension or applied a setting.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_METADATA: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;
const MAX_PROFILES: usize = 64;

/// The ID declared in the Firefox extension manifest.
pub const FIREFOX_EXTENSION_ID: &str = "browser-extension@netrulerouter.local";

/// ID derived from the Chromium development manifest's public key.
/// Store publications may have different IDs.
pub const CHROMIUM_DEVELOPMENT_EXTENSION_ID: &str =
    include_str!("../../../../apps/browser-extension/manifests/chromium-id.txt").trim_ascii();

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserFamily {
    Chrome,
    Edge,
    Chromium,
    Firefox,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionEntry {
    Enabled,
    Disabled,
    NotListed,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserProfile {
    pub browser: BrowserFamily,
    pub profile: String,
    pub extension: ExtensionEntry,
}

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct BrowserInventory {
    pub profiles: Vec<BrowserProfile>,
    /// Some roots or entries could not be inspected within the limits.
    pub incomplete: bool,
}

/// A browser's standard profile directory, supplied by the OS implementation.
pub struct BrowserRoot {
    pub browser: BrowserFamily,
    pub path: PathBuf,
}

pub trait BrowserExtensionInventory {
    /// Inspect only the current user's standard profile directories.
    fn inspect(&self) -> BrowserInventory;
}

fn is_link(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return true;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn read_metadata(path: &Path) -> Option<Vec<u8>> {
    if is_link(path) || !path.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_METADATA + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_METADATA).then_some(bytes)
}

fn parse_entry(bytes: &[u8], browser: BrowserFamily, id: &str) -> ExtensionEntry {
    if bytes.len() as u64 > MAX_METADATA || id.is_empty() {
        return ExtensionEntry::Unknown;
    }
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return ExtensionEntry::Unknown;
    };
    if browser == BrowserFamily::Firefox {
        let Some(addons) = value.get("addons").and_then(Value::as_array) else {
            return ExtensionEntry::Unknown;
        };
        if addons.len() > MAX_ENTRIES {
            return ExtensionEntry::Unknown;
        }
        let mut matching = addons
            .iter()
            .filter(|addon| addon["id"].as_str() == Some(id));
        let Some(addon) = matching.next() else {
            return if addons.iter().all(|entry| {
                entry
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty())
            }) {
                ExtensionEntry::NotListed
            } else {
                ExtensionEntry::Unknown
            };
        };
        if matching.next().is_some() {
            return ExtensionEntry::Unknown;
        }
        return match addon.get("active").and_then(Value::as_bool) {
            Some(true) => ExtensionEntry::Enabled,
            Some(false) => ExtensionEntry::Disabled,
            None => ExtensionEntry::Unknown,
        };
    }
    let Some(settings) = value
        .get("extensions")
        .and_then(|v| v.get("settings"))
        .and_then(Value::as_object)
    else {
        return ExtensionEntry::Unknown;
    };
    match settings.get(id) {
        None => ExtensionEntry::NotListed,
        Some(entry) => chromium_entry(entry),
    }
}

fn chromium_entry(entry: &Value) -> ExtensionEntry {
    let legacy = match entry.get("state") {
        Some(state) => match state.as_u64() {
            Some(0) => return ExtensionEntry::Disabled,
            Some(1) => true,
            _ => return ExtensionEntry::Unknown,
        },
        None => false,
    };
    for key in [
        "blacklist_state",
        "omaha_blocklist_state",
        "extension_telemetry_service_blocklist_state",
    ] {
        match entry.get(key).map(Value::as_u64) {
            None | Some(Some(0)) => {}
            Some(Some(_)) => return ExtensionEntry::Disabled,
            Some(None) => return ExtensionEntry::Unknown,
        }
    }
    match entry.get("disable_reasons") {
        Some(Value::Array(reasons))
            if reasons.len() <= MAX_ENTRIES
                && reasons.iter().all(|value| {
                    value
                        .as_u64()
                        .is_some_and(|reason| reason > 0 && reason <= i32::MAX as u64)
                }) =>
        {
            let installed = entry
                .get("location")
                .and_then(Value::as_u64)
                .is_some_and(|v| v > 0);
            match (reasons.is_empty(), legacy || installed) {
                (false, _) => ExtensionEntry::Disabled,
                (true, true) => ExtensionEntry::Enabled,
                (true, false) => ExtensionEntry::Unknown,
            }
        }
        Some(_) => ExtensionEntry::Unknown,
        None if legacy => ExtensionEntry::Enabled,
        None => ExtensionEntry::Unknown,
    }
}

fn profile_name(browser: BrowserFamily, name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return false;
    }
    if browser == BrowserFamily::Firefox {
        return !name.starts_with('.');
    }
    name == "Default"
        || name
            .strip_prefix("Profile ")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Inspect standard directories without following profile or metadata links.
pub fn inspect_known_roots(roots: &[BrowserRoot]) -> BrowserInventory {
    let mut result = BrowserInventory::default();
    for root in roots {
        if let Err(error) = std::fs::symlink_metadata(&root.path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                result.incomplete = true;
            }
            continue;
        }
        if is_link(&root.path) {
            result.incomplete = true;
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&root.path) else {
            result.incomplete = true;
            continue;
        };
        for (index, entry) in entries.enumerate() {
            if index >= MAX_ENTRIES || result.profiles.len() >= MAX_PROFILES {
                result.incomplete = true;
                break;
            }
            let Ok(entry) = entry else {
                result.incomplete = true;
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if !profile_name(root.browser, &name) || is_link(&path) || !path.is_dir() {
                continue;
            }
            let (file, id) = if root.browser == BrowserFamily::Firefox {
                ("extensions.json", FIREFOX_EXTENSION_ID)
            } else {
                ("Secure Preferences", CHROMIUM_DEVELOPMENT_EXTENSION_ID)
            };
            let extension = read_metadata(&path.join(file))
                .map(|bytes| parse_entry(&bytes, root.browser, id))
                .unwrap_or(ExtensionEntry::Unknown);
            result.profiles.push(BrowserProfile {
                browser: root.browser,
                profile: name,
                extension,
            });
        }
    }
    result.profiles.sort_by(|a, b| {
        format!("{:?}", a.browser)
            .cmp(&format!("{:?}", b.browser))
            .then_with(|| a.profile.cmp(&b.profile))
    });
    result
}

/// Exercise the production metadata parser with bounded arbitrary bytes.
#[cfg(feature = "fuzzing")]
pub fn fuzz_extension_metadata(bytes: &[u8]) {
    let _ = parse_entry(bytes, BrowserFamily::Firefox, FIREFOX_EXTENSION_ID);
    let _ = parse_entry(bytes, BrowserFamily::Chromium, "test-extension-id");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_chromium_development_extension_is_reported() {
        let root = tempfile::tempdir().expect("tempdir");
        let profile = root.path().join("Default");
        std::fs::create_dir(&profile).expect("profile");
        let metadata = format!(
            r#"{{"extensions":{{"settings":{{"{CHROMIUM_DEVELOPMENT_EXTENSION_ID}":{{"state":1}}}}}}}}"#
        );
        std::fs::write(profile.join("Secure Preferences"), metadata).expect("metadata");
        let result = inspect_known_roots(&[BrowserRoot {
            browser: BrowserFamily::Chrome,
            path: root.path().to_owned(),
        }]);
        assert_eq!(result.profiles[0].extension, ExtensionEntry::Enabled);
    }

    #[test]
    fn corrupt_or_incomplete_metadata_never_confirms_absence() {
        assert_eq!(
            parse_entry(
                br#"{"addons":[null]}"#,
                BrowserFamily::Firefox,
                FIREFOX_EXTENSION_ID
            ),
            ExtensionEntry::Unknown
        );
        for bytes in [b"not json".as_slice(), b"{}", b"{\"addons\":null}"] {
            assert_eq!(
                parse_entry(bytes, BrowserFamily::Firefox, FIREFOX_EXTENSION_ID),
                ExtensionEntry::Unknown
            );
        }
        assert_eq!(
            parse_entry(b"{}", BrowserFamily::Chrome, "id"),
            ExtensionEntry::Unknown
        );
    }

    #[test]
    fn firefox_entry_distinguishes_disabled_from_not_listed() {
        let data = br#"{"addons":[{"id":"browser-extension@netrulerouter.local","active":false}]}"#;
        assert_eq!(
            parse_entry(data, BrowserFamily::Firefox, FIREFOX_EXTENSION_ID),
            ExtensionEntry::Disabled
        );
        assert_eq!(
            parse_entry(data, BrowserFamily::Firefox, "another"),
            ExtensionEntry::NotListed
        );
    }

    #[test]
    fn chromium_without_a_known_id_is_unknown() {
        let data = br#"{"extensions":{"settings":{"id":{"state":1}}}}"#;
        assert_eq!(
            parse_entry(data, BrowserFamily::Chrome, ""),
            ExtensionEntry::Unknown
        );
        assert_eq!(
            parse_entry(data, BrowserFamily::Chrome, "id"),
            ExtensionEntry::Enabled
        );
    }

    #[test]
    fn current_chromium_profiles_use_disable_reasons() {
        for browser in [BrowserFamily::Chrome, BrowserFamily::Edge] {
            for (record, expected) in [
                (
                    r#"{"disable_reasons":[],"location":4}"#,
                    ExtensionEntry::Enabled,
                ),
                (
                    r#"{"disable_reasons":[1],"location":4}"#,
                    ExtensionEntry::Disabled,
                ),
                (
                    r#"{"disable_reasons":["1"],"location":4}"#,
                    ExtensionEntry::Unknown,
                ),
                (
                    r#"{"disable_reasons":[],"state":0}"#,
                    ExtensionEntry::Disabled,
                ),
                (r#"{"location":4}"#, ExtensionEntry::Unknown),
            ] {
                let bytes = format!(r#"{{"extensions":{{"settings":{{"id":{record}}}}}}}"#);
                assert_eq!(parse_entry(bytes.as_bytes(), browser, "id"), expected);
            }
        }
    }

    #[test]
    fn absent_metadata_keeps_the_profile_unknown() {
        let root = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(root.path().join("Default")).expect("profile");
        let result = inspect_known_roots(&[BrowserRoot {
            browser: BrowserFamily::Chrome,
            path: root.path().to_owned(),
        }]);
        assert_eq!(result.profiles.len(), 1);
        assert_eq!(result.profiles[0].extension, ExtensionEntry::Unknown);
    }
}
