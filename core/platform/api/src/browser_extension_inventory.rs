//! Read-only inventory of extension entries in the current user's browser profiles.
//!
//! Browser preference files are local, mutable evidence. They cannot establish
//! that a running browser loaded the extension or applied a setting.

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_METADATA: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;
const MAX_PROFILES: usize = 64;
const BUNDLED_EXTENSION_PACKAGE: &str =
    include_str!("../../../../apps/browser-extension/package.json");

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
    Yandex,
    Opera,
}

/// Installation source of a standard profile root. A profile name is scoped
/// to that source and browser family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserInstallation {
    #[default]
    Unknown,
    Native,
    Snap,
    Flatpak,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionEntry {
    Enabled,
    Disabled,
    NotListed,
    Unknown,
}

/// Comparison with the NetRuleRouter bundle, independent of browser store availability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionVersionStatus {
    Matches,
    Older,
    Newer,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserProfile {
    pub browser: BrowserFamily,
    #[serde(default)]
    pub installation: BrowserInstallation,
    pub profile: String,
    pub extension: ExtensionEntry,
    #[serde(default)]
    pub extension_version: Option<String>,
    #[serde(default)]
    pub extension_version_status: ExtensionVersionStatus,
}

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct BrowserInventory {
    pub profiles: Vec<BrowserProfile>,
    /// Standard launcher locations found on disk, independently of profile existence.
    #[serde(default)]
    pub installations: Vec<DetectedBrowser>,
    /// Some roots or entries could not be inspected within the limits.
    pub incomplete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedBrowser {
    pub browser: BrowserFamily,
    pub installation: BrowserInstallation,
}

/// A platform-supplied standard launcher location. Paths are never returned to the UI.
pub struct BrowserLauncher {
    pub browser: BrowserFamily,
    pub installation: BrowserInstallation,
    pub path: PathBuf,
}

/// Look for standard launchers without executing them or requiring a browser profile.
pub fn detect_installations(launchers: &[BrowserLauncher]) -> (Vec<DetectedBrowser>, bool) {
    let mut found = Vec::new();
    let mut incomplete = false;
    for launcher in launchers {
        let browser = DetectedBrowser {
            browser: launcher.browser,
            installation: launcher.installation,
        };
        if !launcher.path.is_absolute() {
            incomplete = true;
            continue;
        }
        match std::fs::metadata(&launcher.path) {
            Ok(metadata) if metadata.is_file() && !found.contains(&browser) => found.push(browser),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => incomplete = true,
        }
    }
    (found, incomplete)
}

/// A browser's standard profile directory, supplied by the OS implementation.
pub struct BrowserRoot {
    pub browser: BrowserFamily,
    pub installation: BrowserInstallation,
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

// A plain Value silently keeps the last value for duplicate object keys.
// Browser metadata with ambiguous keys cannot establish an installed version.
struct UniqueMetadata(Value);

impl<'de> Deserialize<'de> for UniqueMetadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MetadataVisitor;

        impl<'de> Visitor<'de> for MetadataVisitor {
            type Value = UniqueMetadata;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON metadata with unique object keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = serde_json::Map::new();
                while let Some((key, UniqueMetadata(value))) = map.next_entry()? {
                    if fields.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate browser metadata key"));
                    }
                }
                Ok(UniqueMetadata(Value::Object(fields)))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueMetadata(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(UniqueMetadata(Value::Array(items)))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueMetadata(Value::Null))
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueMetadata(value.into()))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueMetadata(value.into()))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueMetadata(value.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(UniqueMetadata(value.into()))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueMetadata(value.into()))
            }
        }

        deserializer.deserialize_any(MetadataVisitor)
    }
}

fn version_components(version: &str) -> Option<[u16; 4]> {
    if version.len() > 23 {
        return None;
    }
    let mut components = [0; 4];
    for (index, part) in version.split('.').enumerate() {
        let component = components.get_mut(index)?;
        if part.is_empty()
            || part.len() > 5
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        *component = part.parse().ok()?;
    }
    components
        .iter()
        .any(|&component| component != 0)
        .then_some(components)
}

fn bundled_extension_version() -> Option<[u16; 4]> {
    let package: Value = serde_json::from_str(BUNDLED_EXTENSION_PACKAGE).ok()?;
    version_components(package.get("version")?.as_str()?)
}

fn compare_versions(installed: [u16; 4], reference: Option<[u16; 4]>) -> ExtensionVersionStatus {
    use std::cmp::Ordering;
    match reference.map(|reference| installed.cmp(&reference)) {
        Some(Ordering::Equal) => ExtensionVersionStatus::Matches,
        Some(Ordering::Less) => ExtensionVersionStatus::Older,
        Some(Ordering::Greater) => ExtensionVersionStatus::Newer,
        None => ExtensionVersionStatus::Unknown,
    }
}

type VersionObservation = (String, [u16; 4]);

fn observe_version(
    extension: ExtensionEntry,
    value: Option<&Value>,
) -> (ExtensionEntry, Option<VersionObservation>) {
    let version = value
        .and_then(Value::as_str)
        .filter(|_| {
            matches!(
                extension,
                ExtensionEntry::Enabled | ExtensionEntry::Disabled
            )
        })
        .and_then(|version| {
            let components = version_components(version)?;
            Some((version.to_owned(), components))
        });
    (extension, version)
}

fn parse_metadata(
    bytes: &[u8],
    browser: BrowserFamily,
    id: &str,
) -> (ExtensionEntry, Option<VersionObservation>) {
    let unknown = (ExtensionEntry::Unknown, None);
    // Opera discovery currently establishes only the launcher location.
    if browser == BrowserFamily::Opera || bytes.len() as u64 > MAX_METADATA || id.is_empty() {
        return unknown;
    }
    let Ok(UniqueMetadata(value)) = serde_json::from_slice(bytes) else {
        return unknown;
    };
    if browser == BrowserFamily::Firefox {
        let Some(addons) = value.get("addons").and_then(Value::as_array) else {
            return unknown;
        };
        if addons.len() > MAX_ENTRIES {
            return unknown;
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
                (ExtensionEntry::NotListed, None)
            } else {
                unknown
            };
        };
        if matching.next().is_some() {
            return unknown;
        }
        let extension = match addon.get("active").and_then(Value::as_bool) {
            Some(true) => ExtensionEntry::Enabled,
            Some(false) => ExtensionEntry::Disabled,
            None => ExtensionEntry::Unknown,
        };
        return observe_version(extension, addon.get("version"));
    }
    let Some(settings) = value
        .get("extensions")
        .and_then(|v| v.get("settings"))
        .and_then(Value::as_object)
    else {
        return unknown;
    };
    match settings.get(id) {
        None => (ExtensionEntry::NotListed, None),
        Some(entry) => observe_version(
            chromium_entry(entry),
            entry
                .get("manifest")
                .and_then(|manifest| manifest.get("version")),
        ),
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

fn firefox_profile_evidence(path: &Path) -> bool {
    [
        "extensions.json",
        "prefs.js",
        "places.sqlite",
        "times.json",
        "compatibility.ini",
    ]
    .iter()
    .any(|name| {
        let file = path.join(name);
        !is_link(&file) && file.is_file()
    })
}

/// Inspect standard directories without following profile or metadata links.
pub fn inspect_known_roots(roots: &[BrowserRoot]) -> BrowserInventory {
    let mut result = BrowserInventory::default();
    let reference_version = bundled_extension_version();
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
            if root.browser == BrowserFamily::Firefox && !firefox_profile_evidence(&path) {
                // Firefox keeps these support directories beside its profiles.
                // Other unrecognized directories may be inaccessible or new profiles.
                if !matches!(
                    name.as_str(),
                    "Crash Reports" | "Pending Pings" | "Profile Groups"
                ) {
                    result.incomplete = true;
                }
                continue;
            }
            let (file, id) = if root.browser == BrowserFamily::Firefox {
                ("extensions.json", FIREFOX_EXTENSION_ID)
            } else {
                ("Secure Preferences", CHROMIUM_DEVELOPMENT_EXTENSION_ID)
            };
            let (extension, version) = read_metadata(&path.join(file))
                .map(|bytes| parse_metadata(&bytes, root.browser, id))
                .unwrap_or((ExtensionEntry::Unknown, None));
            let (extension_version, extension_version_status) = version.map_or(
                (None, ExtensionVersionStatus::Unknown),
                |(text, numbers)| (Some(text), compare_versions(numbers, reference_version)),
            );
            result.profiles.push(BrowserProfile {
                browser: root.browser,
                installation: root.installation,
                profile: name,
                extension,
                extension_version,
                extension_version_status,
            });
        }
    }
    result.profiles.sort_by(|a, b| {
        format!("{:?}", a.browser)
            .cmp(&format!("{:?}", b.browser))
            .then_with(|| a.profile.cmp(&b.profile))
            .then_with(|| a.installation.cmp(&b.installation))
    });
    result
}

/// Exercise the production metadata parser with bounded arbitrary bytes.
#[cfg(feature = "fuzzing")]
pub fn fuzz_extension_metadata(bytes: &[u8]) {
    let _ = parse_metadata(bytes, BrowserFamily::Firefox, FIREFOX_EXTENSION_ID);
    let _ = parse_metadata(
        bytes,
        BrowserFamily::Chromium,
        CHROMIUM_DEVELOPMENT_EXTENSION_ID,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_entry(bytes: &[u8], browser: BrowserFamily, id: &str) -> ExtensionEntry {
        parse_metadata(bytes, browser, id).0
    }

    #[test]
    fn installed_browser_without_a_profile_is_still_reported_once() {
        let root = tempfile::tempdir().expect("launcher fixture");
        let launcher = root.path().join("browser.exe");
        std::fs::write(&launcher, "fixture").expect("launcher");
        let candidates = [
            BrowserLauncher {
                browser: BrowserFamily::Chrome,
                installation: BrowserInstallation::Native,
                path: launcher.clone(),
            },
            BrowserLauncher {
                browser: BrowserFamily::Chrome,
                installation: BrowserInstallation::Native,
                path: launcher,
            },
            BrowserLauncher {
                browser: BrowserFamily::Edge,
                installation: BrowserInstallation::Native,
                path: root.path().join("missing.exe"),
            },
        ];
        assert_eq!(
            detect_installations(&candidates),
            (
                vec![DetectedBrowser {
                    browser: BrowserFamily::Chrome,
                    installation: BrowserInstallation::Native
                }],
                false
            )
        );
    }

    #[test]
    fn uninspectable_launcher_locations_do_not_claim_complete_discovery() {
        let candidates = [BrowserLauncher {
            browser: BrowserFamily::Chrome,
            installation: BrowserInstallation::Native,
            path: "relative/browser".into(),
        }];
        assert_eq!(detect_installations(&candidates), (vec![], true));
    }

    #[test]
    fn detected_opera_does_not_imply_extension_support() {
        let metadata = br#"{"extensions":{"settings":{"id":{"state":1}}}}"#;
        assert_eq!(
            parse_entry(metadata, BrowserFamily::Opera, "id"),
            ExtensionEntry::Unknown
        );
    }

    #[test]
    fn firefox_support_directories_are_not_reported_as_profiles() {
        let root = tempfile::tempdir().expect("Firefox root");
        for directory in [
            "Crash Reports",
            "Pending Pings",
            "Profile Groups",
            "abcd.default-release",
        ] {
            std::fs::create_dir(root.path().join(directory)).expect("Firefox directory");
        }
        std::fs::write(root.path().join("abcd.default-release/prefs.js"), "")
            .expect("profile preferences");
        let inventory = inspect_known_roots(&[BrowserRoot {
            browser: BrowserFamily::Firefox,
            installation: BrowserInstallation::Snap,
            path: root.path().to_owned(),
        }]);
        assert_eq!(inventory.profiles.len(), 1);
        assert_eq!(inventory.profiles[0].profile, "abcd.default-release");
        assert_eq!(inventory.profiles[0].extension, ExtensionEntry::Unknown);
        assert!(!inventory.incomplete);
    }

    #[test]
    fn yandex_profiles_use_chromium_extension_metadata() {
        let browser: BrowserFamily =
            serde_json::from_str("\"yandex\"").expect("Yandex browser family");
        let metadata = format!(
            r#"{{"extensions":{{"settings":{{"{CHROMIUM_DEVELOPMENT_EXTENSION_ID}":{{"state":1}}}}}}}}"#
        );
        assert!(profile_name(browser, "Profile 1"));
        assert_eq!(
            parse_entry(
                metadata.as_bytes(),
                browser,
                CHROMIUM_DEVELOPMENT_EXTENSION_ID
            ),
            ExtensionEntry::Enabled
        );
    }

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
            installation: BrowserInstallation::Native,
            path: root.path().to_owned(),
        }]);
        assert_eq!(result.profiles[0].extension, ExtensionEntry::Enabled);
    }

    fn inventory_row(browser: BrowserFamily, metadata: &str) -> Value {
        let root = tempfile::tempdir().expect("profile fixture");
        let (profile, file) = if browser == BrowserFamily::Firefox {
            ("abcd.default-release", "extensions.json")
        } else {
            ("Default", "Secure Preferences")
        };
        let directory = root.path().join(profile);
        std::fs::create_dir(&directory).expect("profile directory");
        std::fs::write(directory.join(file), metadata).expect("metadata");
        let inventory = inspect_known_roots(&[BrowserRoot {
            browser,
            installation: BrowserInstallation::Native,
            path: root.path().to_owned(),
        }]);
        serde_json::to_value(&inventory.profiles[0]).expect("inventory row")
    }

    #[test]
    fn chromium_reports_version_only_from_known_extension_manifest_metadata() {
        let row = inventory_row(
            BrowserFamily::Edge,
            &r#"{"extensions":{"settings":{"unrelated":{"manifest":{"version":"9.9"}},"KNOWN":{"location":4,"disable_reasons":[1],"path":"/must-not-open","manifest":{"version":"1.2.3.4"}}}}}"#
                .replace("KNOWN", CHROMIUM_DEVELOPMENT_EXTENSION_ID),
        );
        assert_eq!(row["extension"], "disabled");
        assert_eq!(row["extension_version"], "1.2.3.4");
    }

    #[test]
    fn firefox_reports_only_the_known_addon_version() {
        let row = inventory_row(
            BrowserFamily::Firefox,
            &format!(
                r#"{{"addons":[{{"id":"another","active":true,"version":"9.9"}},{{"id":"{FIREFOX_EXTENSION_ID}","active":true,"version":"0.1.0"}}]}}"#,
            ),
        );
        assert_eq!(row["extension"], "enabled");
        assert_eq!(row["extension_version"], "0.1.0");
    }

    #[test]
    fn version_conflicts_never_choose_the_last_record() {
        let firefox = inventory_row(
            BrowserFamily::Firefox,
            &format!(
                r#"{{"addons":[{{"id":"{FIREFOX_EXTENSION_ID}","active":false,"version":"1.2"}},{{"id":"{FIREFOX_EXTENSION_ID}","active":true,"version":"2.3"}}]}}"#,
            ),
        );
        assert_eq!(firefox["extension"], "unknown");
        assert!(firefox["extension_version"].is_null());

        let chrome = inventory_row(
            BrowserFamily::Chrome,
            &r#"{"extensions":{"settings":{"KNOWN":{"state":1,"manifest":{"version":"1.2"}},"KNOWN":{"state":1,"manifest":{"version":"2.3"}}}}}"#
                .replace("KNOWN", CHROMIUM_DEVELOPMENT_EXTENSION_ID),
        );
        assert_eq!(chrome["extension"], "unknown");
        assert!(chrome["extension_version"].is_null());
    }

    #[test]
    fn missing_invalid_and_unrelated_versions_leave_installation_status_intact() {
        for invalid in [
            "null",
            "123",
            r#""""#,
            r#"" 1.2""#,
            r#""1..2""#,
            r#""1.2-beta""#,
            r#""１.２""#,
            r#""1.2.3.4.5""#,
            r#""65536.0""#,
            r#""0.0.0.0""#,
            r#""01.2""#,
        ] {
            let row = inventory_row(
                BrowserFamily::Chromium,
                &r#"{"extensions":{"settings":{"KNOWN":{"state":1,"version":"9.9","path":"/must-not-open","manifest":{"version":INVALID}}}}}"#
                    .replace("KNOWN", CHROMIUM_DEVELOPMENT_EXTENSION_ID)
                    .replace("INVALID", invalid),
            );
            assert_eq!(row["extension"], "enabled", "{invalid}");
            assert!(row["extension_version"].is_null(), "{invalid}");
        }
        let missing = inventory_row(
            BrowserFamily::Firefox,
            &format!(r#"{{"addons":[{{"id":"{FIREFOX_EXTENSION_ID}","active":false}}]}}"#),
        );
        assert_eq!(missing["extension"], "disabled");
        assert!(missing["extension_version"].is_null());

        let unrelated = inventory_row(
            BrowserFamily::Chrome,
            r#"{"extensions":{"settings":{"another":{"state":1,"manifest":{"version":"1.2"}}}}}"#,
        );
        assert_eq!(unrelated["extension"], "not-listed");
        assert!(unrelated["extension_version"].is_null());
    }

    #[test]
    fn installed_version_status_compares_numbers_against_the_bundle() {
        let package: Value = serde_json::from_str(include_str!(
            "../../../../apps/browser-extension/package.json"
        ))
        .expect("bundle metadata");
        let version = package["version"].as_str().expect("bundle version");
        let padded = format!("{version}.0");
        for (installed, status) in [
            (padded.as_str(), "matches"),
            ("0.0.1", "older"),
            ("0.1.0", "older"),
            ("0.10.0", "newer"),
            ("invalid", "unknown"),
        ] {
            let metadata = serde_json::json!({
                "addons": [{"id": FIREFOX_EXTENSION_ID, "active": false, "version": installed}]
            });
            let row = inventory_row(BrowserFamily::Firefox, &metadata.to_string());
            assert_eq!(row["extension"], "disabled");
            assert_eq!(row["extension_version_status"], status, "{installed}");
        }
        assert_eq!(
            compare_versions(
                version_components("1.10").expect("installed version"),
                version_components("1.9"),
            ),
            ExtensionVersionStatus::Newer,
        );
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
    fn firefox_profiles_with_the_same_name_in_two_installations_remain_distinguishable() {
        let native = tempfile::tempdir().expect("native installation root");
        let snap = tempfile::tempdir().expect("Snap installation root");
        for (root, active) in [(native.path(), true), (snap.path(), false)] {
            let profile = root.join("abcd.default-release");
            std::fs::create_dir(&profile).expect("Firefox profile");
            std::fs::write(
                profile.join("extensions.json"),
                format!(r#"{{"addons":[{{"id":"{FIREFOX_EXTENSION_ID}","active":{active}}}]}}"#),
            )
            .expect("extension metadata");
        }
        let result = inspect_known_roots(&[
            BrowserRoot {
                browser: BrowserFamily::Firefox,
                installation: BrowserInstallation::Snap,
                path: snap.path().to_owned(),
            },
            BrowserRoot {
                browser: BrowserFamily::Firefox,
                installation: BrowserInstallation::Native,
                path: native.path().to_owned(),
            },
        ]);
        let wire = serde_json::to_value(result).expect("inventory serializes");
        let profiles = wire["profiles"].as_array().expect("profile list");
        assert_eq!(profiles.len(), 2);
        for profile in profiles {
            assert_eq!(profile["browser"], "firefox");
            assert_eq!(profile["profile"], "abcd.default-release");
        }
        assert_eq!(profiles[0]["installation"], "native");
        assert_eq!(profiles[0]["extension"], "enabled");
        assert_eq!(profiles[1]["installation"], "snap");
        assert_eq!(profiles[1]["extension"], "disabled");

        let legacy: BrowserProfile = serde_json::from_value(serde_json::json!({
            "browser": "firefox",
            "profile": "abcd.default-release",
            "extension": "enabled",
        }))
        .expect("older inventory row");
        assert_eq!(legacy.installation, BrowserInstallation::Unknown);
        assert!(legacy.extension_version.is_none());
        assert_eq!(
            legacy.extension_version_status,
            ExtensionVersionStatus::Unknown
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
            installation: BrowserInstallation::Native,
            path: root.path().to_owned(),
        }]);
        assert_eq!(result.profiles.len(), 1);
        assert_eq!(result.profiles[0].extension, ExtensionEntry::Unknown);
    }
}
