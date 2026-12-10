//! The user's own settings that every client reads without the service: the
//! rule-set folder, the bound rules files, the chosen set, the import default
//! and the recorded service intents.
//!
//! One JSON file per OS user, so the terminal client sees what the window
//! chose, and the user keeps a copy of their choices when the service's
//! database cannot be read. Writes are per-key merges under a lock file: two
//! clients changing different keys never erase each other, and a key this
//! build does not know survives the rewrite.
//!
//! A file that is there but cannot be read is never overwritten: the caller
//! gets [`UserSettingsError::Damaged`] and decides what to tell the user.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

pub const USER_SETTINGS_FILE_NAME: &str = "user-settings.json";

/// Byte limit for one-line values in the desktop UI preferences file. Both
/// clients use it to keep overlap confirmations within the same bounds.
pub const MAX_STORED_UI_STRING_BYTES: usize = 16 * 1024;

/// Intent namespaces: the machine-wide stability settings, the user's route
/// policy (wire keys of `route.policy.update`, adapter bindings included) and
/// the user's notice mutes (the `block-notices.mutes.list` array).
pub const INTENT_STABILITY: &str = "stability";
pub const INTENT_ROUTE_POLICY: &str = "route-policy";
pub const INTENT_NOTICE_MUTES: &str = "notice-mutes";

/// The format this build writes. A newer number in the file is kept on
/// rewrite, together with the keys that came with it.
pub const USER_SETTINGS_FORMAT: u64 = 1;

/// Connection names must fit the desktop's one-line preference format.
pub fn valid_route_label(value: &str) -> bool {
    !value.contains(['\r', '\n'])
}

/// Far above any real file; a bigger one is not ours and is not read whole.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// A write holds the lock for milliseconds; waiting longer means a writer is
/// stuck, and the caller reports that rather than hanging a UI.
const LOCK_WAIT: Duration = Duration::from_secs(2);
const LOCK_RETRY: Duration = Duration::from_millis(15);

const KEY_FORMAT: &str = "format";
const KEY_RULES_FOLDER: &str = "rules-folder";
const KEY_RULES_FILES: &str = "rules-files";
const KEY_SELECTED_SET: &str = "selected-set";
const KEY_SERVICE_INTENT: &str = "service-intent";
const KEY_ACCEPTED_EULA: &str = "accepted-eula";
const KEY_MERGE_POLICY: &str = "merge-policy";
const KEY_IMPORT_ONLY_ACTIVE: &str = "import-only-active";
const KEY_AUTO_LOAD_RULES_ON_LAUNCH: &str = "auto-load-rules-on-launch";
const KEY_ROUTE_PRIMARY_LABEL: &str = "route-primary-label";
const KEY_ROUTE_SECONDARY_LABEL: &str = "route-secondary-label";
/// Desktop window/tray notice switches, shared with other clients.
pub const DESKTOP_NOTICE_KEYS: [&str; 4] = [
    "desktop-show-notifications",
    "desktop-notify-suggestions",
    "desktop-notify-block-notices",
    "desktop-notify-rule-duplicates",
];
/// Shared address privacy and the independently observed pre-migration values.
pub const NOTICE_PRIVACY_SHARED: &str = "hide-block-addresses-shared";
pub const NOTICE_PRIVACY_DESKTOP: &str = "hide-block-addresses-desktop-observed";
pub const NOTICE_PRIVACY_TUI: &str = "hide-block-addresses-tui-observed";
pub const NOTICE_PRIVACY_KEYS: [&str; 3] = [
    NOTICE_PRIVACY_SHARED,
    NOTICE_PRIVACY_DESKTOP,
    NOTICE_PRIVACY_TUI,
];
const KEY_WINDOW_PARKED: &str = "window-parked";
const KEY_RULE_SET_OFFER_ANSWERED: &str = "rule-set-offer-answered";
const KEY_PRIMARY: &str = "primary";
const KEY_SECONDARY: &str = "secondary";
const KEY_WRITTEN: &str = "written";

/// Files whose last written version is remembered: the two bound ones and a
/// few the user moved away from, so going back does not ask needlessly.
const MAX_WRITTEN: usize = 8;

/// The largest rules file whose content is compared; the clients read rules
/// files up to this size.
pub const MAX_RULES_FILE_BYTES: u64 = 1024 * 1024;

static WRITE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Far above the tick of any file clock.
const STAMP_SETTLE: Duration = Duration::from_secs(2);
static STAMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The user's bound rules files: where their rules are written. `""` is none.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RulesFiles {
    pub primary: String,
    pub secondary: String,
    /// What the program itself last wrote to each rules file: portable path
    /// to the SHA-256 (lower-case hex) of the bytes. A file that no longer
    /// matches was edited by hand since.
    pub written: BTreeMap<String, String>,
    /// Keys a newer build added here, written back unchanged.
    pub other: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserSettings {
    /// The format the file declared.
    pub format: u64,
    /// The folder the user keeps their rule sets in; `""` is none.
    pub rules_folder: String,
    pub rules_files: RulesFiles,
    /// `<source>:<label>` of the chosen rule set (`user:` or `bundled:`).
    pub selected_set: String,
    /// What the user decided the service-owned settings should be.
    pub service_intent: Map<String, Value>,
    /// The agreement revision this user accepted in either client;
    /// `eula::EULA_NOT_ACCEPTED` (0) when none.
    pub accepted_eula: u32,
    /// Who wins a rule the bound files and the service both hold but differ
    /// on: a merge-policy slug, `""` for none chosen (ask per rule).
    pub merge_policy: String,
    /// What the window holds for a service that was not running, as the
    /// window parked it (`route-policy`, `stability`, `binding`, the time it
    /// was parked). Only the window writes it; the terminal client shows it.
    pub window_parked: Map<String, Value>,
    /// The user answered the offer of a rule set made while they had no
    /// rules, in either client; a full reset clears it.
    pub rule_set_offer_answered: bool,
    /// Top-level keys this build does not know, written back unchanged.
    pub other: Map<String, Value>,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            format: USER_SETTINGS_FORMAT,
            rules_folder: String::new(),
            rules_files: RulesFiles::default(),
            selected_set: String::new(),
            service_intent: Map::new(),
            accepted_eula: crate::eula::EULA_NOT_ACCEPTED,
            merge_policy: String::new(),
            window_parked: Map::new(),
            rule_set_offer_answered: false,
            other: Map::new(),
        }
    }
}

/// SHA-256 of zero bytes: an empty rules file, which holds nothing to lose.
pub const EMPTY_FILE_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A path as the file stores it: `/` separators, so two clients spell one
/// folder alike (Windows accepts `/`), and no trailing separator except on a
/// root (`/`, `C:/`). `\` is a separator only on Windows; elsewhere it is a
/// legal character of a file name and is kept.
pub fn portable_path(path: &str) -> String {
    portable_path_on(path, cfg!(windows))
}

fn portable_path_on(path: &str, backslash_separates: bool) -> String {
    let path = if backslash_separates {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return if path.is_empty() {
            path
        } else {
            "/".to_string()
        };
    }
    if trimmed.len() == 2 && trimmed.ends_with(':') && path.len() > 2 {
        return format!("{trimmed}/");
    }
    trimmed.to_string()
}

impl UserSettings {
    /// Written by a build newer than this one: known keys are read, the rest
    /// is carried.
    pub fn is_newer_format(&self) -> bool {
        self.format > USER_SETTINGS_FORMAT
    }

    pub fn set_rules_folder(&mut self, folder: &str) {
        self.rules_folder = portable_path(folder);
    }

    pub fn set_primary_file(&mut self, path: &str) {
        self.rules_files.primary = portable_path(path);
    }

    pub fn set_secondary_file(&mut self, path: &str) {
        self.rules_files.secondary = portable_path(path);
    }

    /// The program wrote `path`, and its bytes now hash to `sha256`. Past the
    /// cap, records of files no longer bound are dropped first.
    pub fn record_rules_file_written(&mut self, path: &str, sha256: &str) {
        let path = portable_path(path);
        let written = &mut self.rules_files.written;
        written.insert(path.clone(), sha256.to_ascii_lowercase());
        let keep = [
            path,
            self.rules_files.primary.clone(),
            self.rules_files.secondary.clone(),
        ];
        while written.len() > MAX_WRITTEN {
            let Some(stale) = written.keys().find(|key| !keep.contains(*key)).cloned() else {
                break;
            };
            written.remove(&stale);
        }
    }

    /// Whether `path` holds text the program did not put there: its bytes
    /// (`on_disk`, their SHA-256; `None` when the file is absent) differ from
    /// the version on record, or there is no record and the file is not empty.
    /// The user's rules are never overwritten unasked, so a file the program
    /// never wrote, or wrote without recording it, counts as the user's. An
    /// absent or empty file has nothing to lose.
    pub fn rules_file_hand_edited(&self, path: &str, on_disk: Option<&str>) -> bool {
        let Some(on_disk) = on_disk else {
            return false;
        };
        match self.rules_files.written.get(&portable_path(path)) {
            Some(recorded) => !recorded.eq_ignore_ascii_case(on_disk),
            None => !on_disk.eq_ignore_ascii_case(EMPTY_FILE_SHA256),
        }
    }

    /// Takes into `self` — the file as it is now — every known key `mine`
    /// changed relative to `base`, the version `mine` started from. A key
    /// `mine` left alone keeps whatever another client wrote meanwhile.
    /// Returns whether anything changed.
    pub fn adopt_changes(&mut self, base: &UserSettings, mine: &UserSettings) -> bool {
        fn adopt<T: PartialEq + Clone>(slot: &mut T, base: &T, mine: &T, changed: &mut bool) {
            if mine != base && *slot != *mine {
                *slot = mine.clone();
                *changed = true;
            }
        }
        let mut changed = false;
        adopt(
            &mut self.rules_folder,
            &base.rules_folder,
            &mine.rules_folder,
            &mut changed,
        );
        adopt(
            &mut self.rules_files.primary,
            &base.rules_files.primary,
            &mine.rules_files.primary,
            &mut changed,
        );
        adopt(
            &mut self.rules_files.secondary,
            &base.rules_files.secondary,
            &mine.rules_files.secondary,
            &mut changed,
        );
        adopt(
            &mut self.selected_set,
            &base.selected_set,
            &mine.selected_set,
            &mut changed,
        );
        adopt(
            &mut self.merge_policy,
            &base.merge_policy,
            &mine.merge_policy,
            &mut changed,
        );
        if mine.import_only_active() != base.import_only_active()
            && self.import_only_active() != mine.import_only_active()
        {
            match mine.import_only_active() {
                Some(value) => self.set_import_only_active(value),
                None => {
                    self.other.remove(KEY_IMPORT_ONLY_ACTIVE);
                }
            }
            changed = true;
        }
        if mine.auto_load_rules_on_launch() != base.auto_load_rules_on_launch()
            && self.auto_load_rules_on_launch() != mine.auto_load_rules_on_launch()
        {
            match mine.auto_load_rules_on_launch() {
                Some(value) => self.set_auto_load_rules_on_launch(value),
                None => {
                    self.other.remove(KEY_AUTO_LOAD_RULES_ON_LAUNCH);
                }
            }
            changed = true;
        }
        for key in [KEY_ROUTE_PRIMARY_LABEL, KEY_ROUTE_SECONDARY_LABEL]
            .into_iter()
            .chain(DESKTOP_NOTICE_KEYS)
            .chain(NOTICE_PRIVACY_KEYS)
        {
            if mine.other.get(key) != base.other.get(key)
                && self.other.get(key) != mine.other.get(key)
            {
                match mine.other.get(key) {
                    Some(value) => {
                        self.other.insert(key.to_owned(), value.clone());
                    }
                    None => {
                        self.other.remove(key);
                    }
                }
                changed = true;
            }
        }
        adopt(
            &mut self.window_parked,
            &base.window_parked,
            &mine.window_parked,
            &mut changed,
        );
        adopt(
            &mut self.rule_set_offer_answered,
            &base.rule_set_offer_answered,
            &mine.rule_set_offer_answered,
            &mut changed,
        );
        changed |= adopt_map(
            &mut self.service_intent,
            &base.service_intent,
            &mine.service_intent,
            2,
        );
        // Acceptance only moves forward: a client that never saw the newer
        // agreement must not take it back.
        if mine.accepted_eula != base.accepted_eula && mine.accepted_eula > self.accepted_eula {
            self.accepted_eula = mine.accepted_eula;
            changed = true;
        }
        changed
    }

    /// The recorded intent of one namespace (`stability`, `route-policy`,
    /// `notice-mutes`).
    pub fn intent(&self, namespace: &str) -> Option<&Value> {
        self.service_intent.get(namespace)
    }

    /// Desktop notice value, absent until migrated from the window preferences.
    pub fn desktop_notice(&self, key: &str) -> Option<bool> {
        DESKTOP_NOTICE_KEYS
            .contains(&key)
            .then(|| self.other.get(key).and_then(Value::as_bool))
            .flatten()
    }

    /// Update one desktop notice preference while preserving all other fields.
    pub fn set_desktop_notice(&mut self, key: &str, enabled: bool) -> bool {
        if !DESKTOP_NOTICE_KEYS.contains(&key) {
            return false;
        }
        self.other.insert(key.to_owned(), Value::Bool(enabled));
        true
    }

    /// The shared choice is absent until explicitly chosen by the user.
    pub fn notice_privacy(&self, key: &str) -> Option<bool> {
        NOTICE_PRIVACY_KEYS
            .contains(&key)
            .then(|| self.other.get(key).and_then(Value::as_bool))
            .flatten()
    }

    /// Retain both observed choices independently; only an explicit edit sets the shared key.
    pub fn set_notice_privacy(&mut self, key: &str, hide: bool) -> bool {
        if !NOTICE_PRIVACY_KEYS.contains(&key) {
            return false;
        }
        self.other.insert(key.to_owned(), Value::Bool(hide));
        true
    }

    /// The user's import default, or none when an older settings file has not
    /// yet been migrated from the desktop preferences.
    pub fn import_only_active(&self) -> Option<bool> {
        self.other
            .get(KEY_IMPORT_ONLY_ACTIVE)
            .and_then(Value::as_bool)
    }

    /// Set only the import default; unrelated and future keys are preserved.
    pub fn set_import_only_active(&mut self, value: bool) {
        self.other
            .insert(KEY_IMPORT_ONLY_ACTIVE.to_owned(), Value::Bool(value));
    }

    /// Whether the graphical interface loads linked rules at startup, if migrated.
    pub fn auto_load_rules_on_launch(&self) -> Option<bool> {
        self.other
            .get(KEY_AUTO_LOAD_RULES_ON_LAUNCH)
            .and_then(Value::as_bool)
    }

    /// Change the graphical interface startup preference without changing other keys.
    pub fn set_auto_load_rules_on_launch(&mut self, value: bool) {
        self.other
            .insert(KEY_AUTO_LOAD_RULES_ON_LAUNCH.to_owned(), Value::Bool(value));
    }

    /// User-chosen names; absent means a legacy file, empty means use the
    /// current interface language's default for that connection.
    pub fn route_primary_label(&self) -> Option<&str> {
        self.other
            .get(KEY_ROUTE_PRIMARY_LABEL)
            .and_then(Value::as_str)
    }

    pub fn route_secondary_label(&self) -> Option<&str> {
        self.other
            .get(KEY_ROUTE_SECONDARY_LABEL)
            .and_then(Value::as_str)
    }

    pub fn set_route_primary_label(&mut self, value: &str) -> bool {
        if !valid_route_label(value) {
            return false;
        }
        self.other.insert(
            KEY_ROUTE_PRIMARY_LABEL.to_owned(),
            Value::String(value.to_owned()),
        );
        true
    }

    pub fn set_route_secondary_label(&mut self, value: &str) -> bool {
        if !valid_route_label(value) {
            return false;
        }
        self.other.insert(
            KEY_ROUTE_SECONDARY_LABEL.to_owned(),
            Value::String(value.to_owned()),
        );
        true
    }

    /// Merges `values` into object namespace `namespace`; a `null` value drops
    /// its key, and a namespace left empty is dropped. Other namespaces and the
    /// other keys of this one are left as they are.
    pub fn merge_intent(&mut self, namespace: &str, values: &Map<String, Value>) {
        let mut object = match self.service_intent.remove(namespace) {
            Some(Value::Object(object)) => object,
            _ => Map::new(),
        };
        for (key, value) in values {
            if value.is_null() {
                object.remove(key);
            } else {
                object.insert(key.clone(), value.clone());
            }
        }
        if !object.is_empty() {
            self.service_intent
                .insert(namespace.to_owned(), Value::Object(object));
        }
    }

    /// Replaces namespace `namespace` whole; `null` drops it.
    pub fn set_intent(&mut self, namespace: &str, value: Value) {
        if value.is_null() {
            self.service_intent.remove(namespace);
        } else {
            self.service_intent.insert(namespace.to_owned(), value);
        }
    }
}

/// A three-way merge of maps: every key `mine` changed against `base` is taken
/// into `slot`, a key `mine` dropped is dropped, and the rest of `slot` — what
/// another client wrote — stays. Values that are objects on all sides are
/// merged the same way down to `depth` levels, so two clients recording
/// different keys of one intent namespace do not erase each other.
fn adopt_map(
    slot: &mut Map<String, Value>,
    base: &Map<String, Value>,
    mine: &Map<String, Value>,
    depth: u32,
) -> bool {
    let mut changed = false;
    let keys: BTreeSet<String> = base.keys().chain(mine.keys()).cloned().collect();
    for key in keys {
        let (before, after) = (base.get(&key), mine.get(&key));
        if before == after {
            continue;
        }
        if let (Some(Value::Object(before)), Some(Value::Object(after))) = (before, after) {
            if depth > 1 {
                if let Some(Value::Object(current)) = slot.get_mut(&key) {
                    changed |= adopt_map(current, before, after, depth - 1);
                    continue;
                }
            }
        }
        match after {
            None => changed |= slot.remove(&key).is_some(),
            Some(after) => {
                if slot.get(&key) != Some(after) {
                    slot.insert(key, after.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Reads the file's text. A known key of the wrong type makes the whole file
/// unreadable rather than silently dropping the value: what the caller cannot
/// read it must not overwrite.
pub fn parse_user_settings(text: &str) -> Result<UserSettings, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut object = match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(object)) => object,
        Ok(_) => return Err("the top level is not a JSON object".to_string()),
        Err(error) => return Err(error.to_string()),
    };
    if object
        .get(KEY_IMPORT_ONLY_ACTIVE)
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(wrong_type(KEY_IMPORT_ONLY_ACTIVE, "a boolean"));
    }
    if object
        .get(KEY_AUTO_LOAD_RULES_ON_LAUNCH)
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(wrong_type(KEY_AUTO_LOAD_RULES_ON_LAUNCH, "a boolean"));
    }
    for key in DESKTOP_NOTICE_KEYS.into_iter().chain(NOTICE_PRIVACY_KEYS) {
        if object.get(key).is_some_and(|v| !v.is_boolean()) {
            return Err(wrong_type(key, "a boolean"));
        }
    }
    for key in [KEY_ROUTE_PRIMARY_LABEL, KEY_ROUTE_SECONDARY_LABEL] {
        if let Some(value) = object.get(key) {
            if !value.as_str().is_some_and(valid_route_label) {
                return Err(wrong_type(key, "a single-line string"));
            }
        }
    }
    let format = match object.remove(KEY_FORMAT) {
        None | Some(Value::Null) => USER_SETTINGS_FORMAT,
        Some(value) => value
            .as_u64()
            .filter(|format| *format >= 1)
            .ok_or_else(|| wrong_type(KEY_FORMAT, "a positive whole number"))?,
    };
    let rules_folder = take_string(&mut object, KEY_RULES_FOLDER)?;
    let selected_set = take_string(&mut object, KEY_SELECTED_SET)?;
    let merge_policy = take_string(&mut object, KEY_MERGE_POLICY)?;
    let rules_files = match object.remove(KEY_RULES_FILES) {
        None | Some(Value::Null) => RulesFiles::default(),
        Some(Value::Object(mut files)) => {
            let nested = |error: String| format!("{KEY_RULES_FILES}: {error}");
            RulesFiles {
                primary: take_string(&mut files, KEY_PRIMARY).map_err(nested)?,
                secondary: take_string(&mut files, KEY_SECONDARY).map_err(nested)?,
                written: take_written(&mut files).map_err(nested)?,
                other: files,
            }
        }
        Some(_) => return Err(wrong_type(KEY_RULES_FILES, "an object")),
    };
    let service_intent = match object.remove(KEY_SERVICE_INTENT) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(intent)) => intent,
        Some(_) => return Err(wrong_type(KEY_SERVICE_INTENT, "an object")),
    };
    let window_parked = match object.remove(KEY_WINDOW_PARKED) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(parked)) => parked,
        Some(_) => return Err(wrong_type(KEY_WINDOW_PARKED, "an object")),
    };
    // Unlike the keys above, a wrong type here loses nothing worth keeping:
    // the offer is simply made again.
    let rule_set_offer_answered = matches!(
        object.remove(KEY_RULE_SET_OFFER_ANSWERED),
        Some(Value::Bool(true))
    );
    let accepted_eula = match object.remove(KEY_ACCEPTED_EULA) {
        None | Some(Value::Null) => crate::eula::EULA_NOT_ACCEPTED,
        Some(value) => value
            .as_u64()
            .and_then(|version| u32::try_from(version).ok())
            .ok_or_else(|| wrong_type(KEY_ACCEPTED_EULA, "a whole number"))?,
    };
    Ok(UserSettings {
        format,
        rules_folder,
        rules_files,
        selected_set,
        service_intent,
        accepted_eula,
        merge_policy,
        window_parked,
        rule_set_offer_answered,
        other: object,
    })
}

/// The file's text: pretty-printed for a human editor, known keys first.
pub fn format_user_settings(settings: &UserSettings) -> serde_json::Result<String> {
    let mut object = Map::new();
    object.insert(
        KEY_FORMAT.to_string(),
        Value::from(settings.format.max(USER_SETTINGS_FORMAT)),
    );
    object.insert(
        KEY_RULES_FOLDER.to_string(),
        Value::String(settings.rules_folder.clone()),
    );
    let mut files = Map::new();
    files.insert(
        KEY_PRIMARY.to_string(),
        Value::String(settings.rules_files.primary.clone()),
    );
    files.insert(
        KEY_SECONDARY.to_string(),
        Value::String(settings.rules_files.secondary.clone()),
    );
    if !settings.rules_files.written.is_empty() {
        let written = settings
            .rules_files
            .written
            .iter()
            .map(|(path, sha256)| (path.clone(), Value::String(sha256.clone())))
            .collect();
        files.insert(KEY_WRITTEN.to_string(), Value::Object(written));
    }
    for (key, value) in &settings.rules_files.other {
        files.entry(key.clone()).or_insert_with(|| value.clone());
    }
    object.insert(KEY_RULES_FILES.to_string(), Value::Object(files));
    object.insert(
        KEY_SELECTED_SET.to_string(),
        Value::String(settings.selected_set.clone()),
    );
    object.insert(
        KEY_SERVICE_INTENT.to_string(),
        Value::Object(settings.service_intent.clone()),
    );
    if settings.accepted_eula != crate::eula::EULA_NOT_ACCEPTED {
        object.insert(
            KEY_ACCEPTED_EULA.to_string(),
            Value::from(settings.accepted_eula),
        );
    }
    if !settings.merge_policy.is_empty() {
        object.insert(
            KEY_MERGE_POLICY.to_string(),
            Value::String(settings.merge_policy.clone()),
        );
    }
    if !settings.window_parked.is_empty() {
        object.insert(
            KEY_WINDOW_PARKED.to_string(),
            Value::Object(settings.window_parked.clone()),
        );
    }
    if settings.rule_set_offer_answered {
        object.insert(KEY_RULE_SET_OFFER_ANSWERED.to_string(), Value::Bool(true));
    }
    // A known key wins over a same-named entry a caller put among the others.
    for (key, value) in &settings.other {
        object.entry(key.clone()).or_insert_with(|| value.clone());
    }
    let mut text = serde_json::to_string_pretty(&Value::Object(object))?;
    text.push('\n');
    Ok(text)
}

fn take_string(object: &mut Map<String, Value>, key: &str) -> Result<String, String> {
    match object.remove(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(wrong_type(key, "a string")),
    }
}

/// `written`: an object of path to hash text. Anything else is a damaged
/// file, as for every known key.
fn take_written(object: &mut Map<String, Value>) -> Result<BTreeMap<String, String>, String> {
    match object.remove(KEY_WRITTEN) {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(entries)) => entries
            .into_iter()
            .map(|(path, sha256)| match sha256 {
                Value::String(sha256) => Ok((path, sha256)),
                _ => Err(wrong_type(KEY_WRITTEN, "an object of strings")),
            })
            .collect(),
        Some(_) => Err(wrong_type(KEY_WRITTEN, "an object")),
    }
}

/// The bytes of a rules file, to compare with what the program wrote there:
/// `None` when it is absent. A file over [`MAX_RULES_FILE_BYTES`] is an error;
/// the program never writes one that large.
pub fn read_rules_file_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RULES_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RULES_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "larger than a rules file can be",
        ));
    }
    Ok(Some(bytes))
}

fn wrong_type(key: &str, expected: &str) -> String {
    format!("`{key}` is not {expected}")
}

/// What a power cut between rename and data flush leaves: empty or zeroes.
fn is_husk(text: &str) -> bool {
    text.trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .is_empty()
}

#[derive(Debug)]
pub enum UserSettingsError {
    /// No per-user directory exists or could be created.
    NoRoot,
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// The file is there but is not settings this build can read. It is left
    /// as it is.
    Damaged {
        path: PathBuf,
        reason: String,
    },
    /// Another client held the lock for longer than a write takes.
    Busy {
        path: PathBuf,
    },
}

impl UserSettingsError {
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::NoRoot => None,
            Self::Io { path, .. } | Self::Damaged { path, .. } | Self::Busy { path } => Some(path),
        }
    }
}

impl fmt::Display for UserSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRoot => f.write_str("no per-user settings directory is available"),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Damaged { path, reason } => {
                write!(f, "{} cannot be read: {reason}", path.display())
            }
            Self::Busy { path } => write!(f, "{} is held by another writer", path.display()),
        }
    }
}

impl std::error::Error for UserSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// What [`UserSettingsStore::load_or_seed`] found.
#[derive(Clone, Debug, PartialEq)]
pub struct SeedOutcome {
    pub settings: UserSettings,
    /// The file was absent and was written from the seed.
    pub seeded: bool,
}

enum FileState {
    Absent,
    Husk,
    Settings(Box<UserSettings>),
}

pub struct UserSettingsStore {
    path: PathBuf,
}

impl UserSettingsStore {
    /// The file in the per-user root: the first root that already holds one,
    /// else the first that can be created — so two clients whose first choice
    /// differed for a moment still meet at the same file.
    pub fn open() -> Result<Self, UserSettingsError> {
        let roots = crate::user_paths::user_app_roots();
        if let Some(root) = roots
            .iter()
            .find(|root| root.join(USER_SETTINGS_FILE_NAME).is_file())
        {
            return Ok(Self::at(root.join(USER_SETTINGS_FILE_NAME)));
        }
        let mut last_error = UserSettingsError::NoRoot;
        for root in roots {
            if let Err(error) = fs::create_dir_all(&root) {
                last_error = UserSettingsError::Io {
                    path: root,
                    source: error,
                };
                continue;
            }
            return Ok(Self::at(root.join(USER_SETTINGS_FILE_NAME)));
        }
        Err(last_error)
    }

    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Size and modification time of the file, which a rewrite moves; `""`
    /// when there is none. Two rewrites of one size inside one tick of the
    /// file clock share both, so a file younger than [`STAMP_SETTLE`] gets a
    /// stamp no later call repeats, and is read again until it settles.
    pub fn stamp(&self) -> String {
        let Ok(meta) = fs::metadata(&self.path) else {
            return String::new();
        };
        let modified = meta.modified().ok();
        let nanos = modified
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_nanos());
        let settled = modified
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|age| age >= STAMP_SETTLE);
        if settled {
            format!("{}:{nanos}", meta.len())
        } else {
            let fresh = STAMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            format!("{}:{nanos}:{fresh}", meta.len())
        }
    }

    /// `None` when there is no file yet.
    pub fn load(&self) -> Result<Option<UserSettings>, UserSettingsError> {
        match self.read_file(&self.path)? {
            FileState::Settings(settings) => Ok(Some(*settings)),
            FileState::Absent => Ok(None),
            // A deliberately deleted file is not brought back from the backup;
            // only a gutted one is.
            FileState::Husk => match self.read_file(&self.backup_path()) {
                Ok(FileState::Settings(settings)) => Ok(Some(*settings)),
                _ => Ok(None),
            },
        }
    }

    /// The file, or — when there is none yet — `seed()` written as the first
    /// one. Checked again under the lock, so a client that wrote the file a
    /// moment earlier is never overwritten by a seed.
    pub fn load_or_seed<F>(&self, seed: F) -> Result<SeedOutcome, UserSettingsError>
    where
        F: FnOnce() -> UserSettings,
    {
        if let Some(settings) = self.load()? {
            return Ok(SeedOutcome {
                settings,
                seeded: false,
            });
        }
        let _lock = self.lock()?;
        if let Some(settings) = self.load()? {
            return Ok(SeedOutcome {
                settings,
                seeded: false,
            });
        }
        let settings = seed();
        self.write(&settings)?;
        Ok(SeedOutcome {
            settings,
            seeded: true,
        })
    }

    /// Re-reads the file under the lock, applies `change`, and writes the
    /// result only if it differs. `change` should touch only the keys its
    /// caller means to set; the rest is what other clients wrote. Returns the
    /// settings as they now stand.
    pub fn update<F>(&self, change: F) -> Result<UserSettings, UserSettingsError>
    where
        F: FnOnce(&mut UserSettings),
    {
        let _lock = self.lock()?;
        let current = self.load()?.unwrap_or_default();
        let mut next = current.clone();
        change(&mut next);
        if next != current {
            self.write(&next)?;
        }
        Ok(next)
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(OsString::from)
            .unwrap_or_default();
        name.push(suffix);
        self.path.with_file_name(name)
    }

    fn backup_path(&self) -> PathBuf {
        self.sibling(".bak")
    }

    fn read_file(&self, path: &Path) -> Result<FileState, UserSettingsError> {
        let io_error = |source: io::Error| UserSettingsError::Io {
            path: path.to_path_buf(),
            source,
        };
        let size = match fs::metadata(path) {
            Ok(meta) => meta.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(FileState::Absent),
            Err(error) => return Err(io_error(error)),
        };
        if size > MAX_FILE_BYTES {
            return Err(UserSettingsError::Damaged {
                path: path.to_path_buf(),
                reason: format!("larger than {MAX_FILE_BYTES} bytes"),
            });
        }
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(FileState::Absent),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(UserSettingsError::Damaged {
                    path: path.to_path_buf(),
                    reason: "not UTF-8 text".to_string(),
                });
            }
            Err(error) => return Err(io_error(error)),
        };
        if is_husk(&text) {
            return Ok(FileState::Husk);
        }
        parse_user_settings(&text)
            .map(|settings| FileState::Settings(Box::new(settings)))
            .map_err(|reason| UserSettingsError::Damaged {
                path: path.to_path_buf(),
                reason,
            })
    }

    /// An OS lock on `<file>.lock`. The OS releases it when its holder exits
    /// or dies, so a lock is never judged stale by age (a clock step makes
    /// that guess wrong both ways), never taken over from a live holder, and
    /// the file is never deleted from under one.
    fn lock(&self) -> Result<LockGuard, UserSettingsError> {
        let path = self.sibling(".lock");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| UserSettingsError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let started = Instant::now();
        loop {
            let denied = match open_lock_file(&path) {
                Ok(file) => match file.try_lock() {
                    Ok(()) => return Ok(LockGuard::holding(file)),
                    Err(fs::TryLockError::WouldBlock) => None,
                    Err(fs::TryLockError::Error(source)) => {
                        return Err(UserSettingsError::Io { path, source })
                    }
                },
                // Windows answers "access denied" while another process
                // deletes the file, so that is waited out too.
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Some(error),
                Err(source) => return Err(UserSettingsError::Io { path, source }),
            };
            if started.elapsed() >= LOCK_WAIT {
                return Err(match denied {
                    Some(source) => UserSettingsError::Io { path, source },
                    None => UserSettingsError::Busy { path },
                });
            }
            std::thread::sleep(LOCK_RETRY);
        }
    }

    /// Stages the new text beside the file, refreshes the backup from the
    /// outgoing file, and renames the staged file into place. The file itself
    /// is never absent in between, so a reader without the lock sees the old
    /// or the new settings, never "no settings".
    fn write(&self, settings: &UserSettings) -> Result<(), UserSettingsError> {
        let text = format_user_settings(settings).map_err(|error| UserSettingsError::Io {
            path: self.path.clone(),
            source: io::Error::other(error),
        })?;
        let staged = self.sibling(&format!(
            ".{}-{}.tmp",
            std::process::id(),
            WRITE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        write_synced(&staged, text.as_bytes()).map_err(|source| UserSettingsError::Io {
            path: staged.clone(),
            source,
        })?;
        self.refresh_backup();
        fs::rename(&staged, &self.path).map_err(|source| {
            let _ = fs::remove_file(&staged);
            UserSettingsError::Io {
                path: self.path.clone(),
                source,
            }
        })
    }

    /// Best effort, and only from a file that reads as settings: a gutted
    /// file must never replace a good backup.
    fn refresh_backup(&self) {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return;
        };
        if is_husk(&text) || parse_user_settings(&text).is_err() {
            return;
        }
        let staged = self.sibling(".bak.tmp");
        if write_synced(&staged, text.as_bytes()).is_err()
            || fs::rename(&staged, self.backup_path()).is_err()
        {
            let _ = fs::remove_file(&staged);
        }
    }
}

/// Holds the OS lock; dropping it releases the lock and leaves the file.
struct LockGuard {
    file: fs::File,
}

impl LockGuard {
    fn holding(mut file: fs::File) -> Self {
        // The holder's pid, for whoever looks; rewriting it also dates the
        // file now, which a client that judges the lock by its age respects.
        let _ = file
            .set_len(0)
            .and_then(|()| write!(file, "{}", std::process::id()));
        Self { file }
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn open_lock_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates `path` fresh (owner-only on Unix: it names the user's folders and
/// files) and flushes it, removing it again on any failure.
fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(path).and_then(|mut file| {
        file.write_all(bytes)?;
        // A rename survives a process kill but not a power cut: the journal
        // can commit it before the data blocks.
        file.sync_all()
    });
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::SystemTime;

    fn sample() -> UserSettings {
        UserSettings {
            rules_folder: "/home/user/rule-sets".to_string(),
            rules_files: RulesFiles {
                primary: "/home/user/rule-sets/home/rules_primary.txt".to_string(),
                secondary: "/home/user/rule-sets/home/rules_secondary.txt".to_string(),
                written: BTreeMap::from([(
                    "/home/user/rule-sets/home/rules_primary.txt".to_string(),
                    "ab".repeat(32),
                )]),
                other: Map::new(),
            },
            selected_set: "user:home".to_string(),
            merge_policy: "file-wins".to_string(),
            window_parked: json!({"route-policy": {"mode": "prefer-secondary"}, "parked-at-ms": 1})
                .as_object()
                .cloned()
                .unwrap_or_default(),
            service_intent: json!({"stability": {"verbose-logging": true}})
                .as_object()
                .cloned()
                .unwrap_or_default(),
            ..UserSettings::default()
        }
    }

    fn store_in(dir: &tempfile::TempDir) -> UserSettingsStore {
        UserSettingsStore::at(dir.path().join(USER_SETTINGS_FILE_NAME))
    }

    fn rewritten(settings: &UserSettings) -> Value {
        let text = format_user_settings(settings).expect("format");
        serde_json::from_str(&text).expect("json")
    }

    /// The terminal client writes this file too; its write must not drop the
    /// work the window parked for a stopped service.
    #[test]
    fn a_write_of_another_field_keeps_what_the_window_parked() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        store.update(|s| *s = sample()).expect("seed");
        store
            .update(|s| s.selected_set = "user:trip".to_string())
            .expect("write");
        let on_disk = store.load().expect("load").expect("file");
        assert_eq!(on_disk.window_parked, sample().window_parked);
    }

    #[test]
    fn a_round_trip_keeps_every_field() {
        let settings = sample();
        let text = format_user_settings(&settings).expect("format");
        assert_eq!(parse_user_settings(&text), Ok(settings));
    }

    #[test]
    fn the_accepted_agreement_round_trips_and_is_absent_until_accepted() {
        let none = rewritten(&UserSettings::default());
        assert!(none.get("accepted-eula").is_none());
        let accepted = UserSettings {
            accepted_eula: 2,
            ..UserSettings::default()
        };
        let text = format_user_settings(&accepted).expect("format");
        assert_eq!(parse_user_settings(&text).expect("parse").accepted_eula, 2);
        assert!(parse_user_settings(r#"{"accepted-eula":"yes"}"#).is_err());
        assert!(parse_user_settings(r#"{"accepted-eula":-1}"#).is_err());
    }

    /// The offer of a rule set to a user with no rules is answered once for
    /// both clients; a value no client writes reads as "not answered", so it
    /// neither damages the file nor silences the offer.
    #[test]
    fn the_rule_set_offer_answer_round_trips_and_garbage_reads_as_unanswered() {
        let answered = UserSettings {
            rule_set_offer_answered: true,
            ..UserSettings::default()
        };
        let text = format_user_settings(&answered).expect("format");
        assert!(
            parse_user_settings(&text)
                .expect("parse")
                .rule_set_offer_answered
        );
        assert!(rewritten(&UserSettings::default())
            .get("rule-set-offer-answered")
            .is_none());
        for garbage in [
            r#""yes""#,
            "1",
            "null",
            "[true]",
            "{}",
            "false",
            r#""true""#,
        ] {
            let text =
                format!(r#"{{"selected-set":"user:home","rule-set-offer-answered":{garbage}}}"#);
            let read = parse_user_settings(&text)
                .unwrap_or_else(|e| panic!("{garbage}: the file became unreadable: {e}"));
            assert!(!read.rule_set_offer_answered, "{garbage}");
            assert_eq!(read.selected_set, "user:home", "{garbage}");
        }
    }

    /// One client answers, another resets: each reaches the file, and a
    /// client that carried the old value does not undo either.
    #[test]
    fn the_rule_set_offer_answer_and_its_reset_both_reach_the_file() {
        let unanswered = UserSettings::default();
        let answered = UserSettings {
            rule_set_offer_answered: true,
            ..UserSettings::default()
        };
        let mut file = unanswered.clone();
        assert!(file.adopt_changes(&unanswered, &answered));
        assert!(file.rule_set_offer_answered);
        assert!(!file.adopt_changes(&unanswered, &unanswered));
        assert!(file.rule_set_offer_answered);
        assert!(file.adopt_changes(&answered, &unanswered));
        assert!(!file.rule_set_offer_answered);
    }

    #[test]
    fn acceptance_adopted_from_a_client_never_lowers_a_newer_one() {
        let base = UserSettings::default();
        let mut file = UserSettings {
            accepted_eula: 3,
            ..UserSettings::default()
        };
        let stale = UserSettings {
            accepted_eula: 1,
            ..UserSettings::default()
        };
        assert!(!file.adopt_changes(&base, &stale));
        assert_eq!(file.accepted_eula, 3);
        let newer = UserSettings {
            accepted_eula: 4,
            ..UserSettings::default()
        };
        assert!(file.adopt_changes(&base, &newer));
        assert_eq!(file.accepted_eula, 4);
    }

    #[test]
    fn the_file_is_the_documented_shape() {
        let text = format_user_settings(&sample()).expect("format");
        let value: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(value["format"], json!(1));
        assert_eq!(value["rules-folder"], json!("/home/user/rule-sets"));
        assert_eq!(
            value["rules-files"]["primary"],
            json!("/home/user/rule-sets/home/rules_primary.txt")
        );
        assert_eq!(value["selected-set"], json!("user:home"));
        assert_eq!(value["merge-policy"], json!("file-wins"));
        assert!(rewritten(&UserSettings::default())
            .get("merge-policy")
            .is_none());
        assert_eq!(
            value["service-intent"]["stability"]["verbose-logging"],
            json!(true)
        );
    }

    #[test]
    fn windows_paths_are_stored_with_forward_slashes() {
        for (given, stored) in [
            ("C:\\Users\\u\\Sets\\", "C:/Users/u/Sets"),
            ("/", "/"),
            ("C:\\", "C:/"),
            ("C:", "C:"),
            ("", ""),
            (
                "D:/Sets/home/rules_primary.txt",
                "D:/Sets/home/rules_primary.txt",
            ),
            ("\\\\server\\share\\sets", "//server/share/sets"),
        ] {
            assert_eq!(portable_path_on(given, true), stored, "{given}");
        }
    }

    #[test]
    fn a_backslash_is_part_of_a_name_where_it_is_not_a_separator() {
        for (given, stored) in [
            ("/home/u/sets/", "/home/u/sets"),
            ("/home/u/a\\b/rules.txt", "/home/u/a\\b/rules.txt"),
            ("/home/u/trailing\\", "/home/u/trailing\\"),
            ("/", "/"),
            ("", ""),
        ] {
            assert_eq!(portable_path_on(given, false), stored, "{given}");
        }
    }

    #[test]
    fn setters_store_this_platforms_spelling() {
        let mut settings = UserSettings::default();
        settings.set_rules_folder("/home/u/Sets/");
        settings.set_secondary_file("/home/u/Sets/a\\b/rules_secondary.txt");
        assert_eq!(settings.rules_folder, "/home/u/Sets");
        let expected = if cfg!(windows) {
            "/home/u/Sets/a/b/rules_secondary.txt"
        } else {
            "/home/u/Sets/a\\b/rules_secondary.txt"
        };
        assert_eq!(settings.rules_files.secondary, expected);
    }

    #[test]
    fn missing_keys_read_as_empty() {
        assert_eq!(parse_user_settings("{}"), Ok(UserSettings::default()));
        let parsed = parse_user_settings(r#"{"format": 1, "rules-folder": null}"#);
        assert_eq!(parsed, Ok(UserSettings::default()));
    }

    #[test]
    fn unknown_keys_survive_a_rewrite() {
        let text = r#"{
            "format": 1,
            "rules-folder": "/r",
            "theme-of-tomorrow": {"a": [1, 2]},
            "rules-files": {"primary": "/r/p.txt", "tertiary": "/r/t.txt"}
        }"#;
        let mut settings = parse_user_settings(text).expect("parse");
        settings.rules_folder = "/elsewhere".to_string();
        let written = rewritten(&settings);
        assert_eq!(written["theme-of-tomorrow"], json!({"a": [1, 2]}));
        assert_eq!(written["rules-files"]["tertiary"], json!("/r/t.txt"));
        assert_eq!(written["rules-folder"], json!("/elsewhere"));
    }

    #[test]
    fn a_newer_format_reads_what_is_known_and_keeps_its_number() {
        let text = r#"{"format": 3, "selected-set": "bundled:ru_basic", "new-key": 7}"#;
        let settings = parse_user_settings(text).expect("parse");
        assert!(settings.is_newer_format());
        assert_eq!(settings.selected_set, "bundled:ru_basic");
        let written = rewritten(&settings);
        assert_eq!(written["format"], json!(3));
        assert_eq!(written["new-key"], json!(7));
    }

    #[test]
    fn damaged_text_is_an_error_not_defaults() {
        for text in [
            "{not json",
            "[]",
            r#"{"rules-folder": 5}"#,
            r#"{"rules-files": "x"}"#,
            r#"{"rules-files": {"primary": 1}}"#,
            r#"{"service-intent": "{}"}"#,
            r#"{"format": "one"}"#,
            r#"{"format": 0}"#,
        ] {
            assert!(parse_user_settings(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_byte_order_mark_is_tolerated() {
        let text = "\u{feff}{\"selected-set\": \"user:a\"}";
        let parsed = parse_user_settings(text).expect("parse");
        assert_eq!(parsed.selected_set, "user:a");
    }

    #[test]
    fn adopting_changes_keeps_the_keys_another_writer_set() {
        let base = UserSettings::default();
        // The terminal set the folder; the window, starting from `base`,
        // changed only the selected set.
        let mut on_disk = UserSettings {
            rules_folder: "/terminal".to_string(),
            ..base.clone()
        };
        let mine = UserSettings {
            selected_set: "user:window".to_string(),
            ..base.clone()
        };
        assert!(on_disk.adopt_changes(&base, &mine));
        assert_eq!(on_disk.rules_folder, "/terminal");
        assert_eq!(on_disk.selected_set, "user:window");
        assert!(!on_disk.adopt_changes(&base, &mine), "already adopted");
        assert!(!on_disk.clone().adopt_changes(&base, &base));
    }

    #[test]
    fn intent_namespaces_merge_key_by_key() {
        let base = UserSettings {
            service_intent: json!({
                "stability": { "verbose-logging": true, "fake-ip-enabled": true },
                "route-policy": { "mode": "prefer-primary" }
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
            ..UserSettings::default()
        };
        // The terminal recorded another route-policy key and a mute list.
        let mut on_disk = base.clone();
        on_disk.merge_intent(
            INTENT_ROUTE_POLICY,
            json!({ "leak-protection": "everything" })
                .as_object()
                .expect("object"),
        );
        on_disk.set_intent(INTENT_NOTICE_MUTES, json!([{ "scope": { "kind": "all" } }]));
        // The window changed one stability key and dropped another.
        let mut mine = base.clone();
        mine.merge_intent(
            INTENT_STABILITY,
            json!({ "verbose-logging": false, "fake-ip-enabled": null })
                .as_object()
                .expect("object"),
        );

        assert!(on_disk.adopt_changes(&base, &mine));
        assert_eq!(
            Value::Object(on_disk.service_intent.clone()),
            json!({
                "stability": { "verbose-logging": false },
                "route-policy": { "mode": "prefer-primary", "leak-protection": "everything" },
                "notice-mutes": [{ "scope": { "kind": "all" } }]
            })
        );
        assert!(!on_disk.adopt_changes(&base, &mine), "already adopted");
    }

    #[test]
    fn a_namespace_emptied_by_a_merge_is_dropped() {
        let mut settings = UserSettings::default();
        settings.merge_intent(
            INTENT_ROUTE_POLICY,
            json!({ "mode": "x" }).as_object().expect("o"),
        );
        settings.merge_intent(
            INTENT_ROUTE_POLICY,
            json!({ "mode": null }).as_object().expect("o"),
        );
        assert!(settings.intent(INTENT_ROUTE_POLICY).is_none());
        settings.set_intent(INTENT_NOTICE_MUTES, json!([]));
        settings.set_intent(INTENT_NOTICE_MUTES, Value::Null);
        assert!(settings.service_intent.is_empty());
    }

    #[test]
    fn a_rules_file_changed_since_the_program_wrote_it_was_edited_by_hand() {
        let mut settings = sample();
        let sep = std::path::MAIN_SEPARATOR;
        let path = &format!("C:{sep}Sets{sep}home{sep}rules_primary.txt");
        assert!(
            settings.rules_file_hand_edited(path, Some("00")),
            "never written by the program: the text there is the user's"
        );
        assert!(
            !settings.rules_file_hand_edited(path, Some(EMPTY_FILE_SHA256)),
            "an empty file has nothing to lose"
        );
        settings.record_rules_file_written(path, "AB12");
        let spelled = "C:/Sets/home/rules_primary.txt";
        assert!(!settings.rules_file_hand_edited(spelled, Some("ab12")));
        assert!(settings.rules_file_hand_edited(path, Some("cd34")));
        assert!(
            !settings.rules_file_hand_edited(path, None),
            "an absent file has nothing to lose"
        );
    }

    #[test]
    fn the_written_record_round_trips_and_stays_bounded() {
        let mut settings = sample();
        for i in 0..20 {
            settings.record_rules_file_written(&format!("/old/{i}.txt"), "11");
        }
        let secondary = settings.rules_files.secondary.clone();
        settings.record_rules_file_written(&secondary, "22");
        assert_eq!(settings.rules_files.written.len(), MAX_WRITTEN);
        for bound in [
            settings.rules_files.primary.clone(),
            settings.rules_files.secondary.clone(),
        ] {
            assert!(settings.rules_files.written.contains_key(&bound), "{bound}");
        }
        let text = format_user_settings(&settings).expect("format");
        assert_eq!(parse_user_settings(&text), Ok(settings));
        for damaged in [
            r#"{"rules-files": {"written": {"/a": 1}}}"#,
            r#"{"rules-files": {"written": []}}"#,
        ] {
            assert!(parse_user_settings(damaged).is_err(), "{damaged}");
        }
    }

    #[test]
    fn a_rules_file_too_large_to_be_ours_is_not_read() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("rules_primary.txt");
        assert_eq!(read_rules_file_bytes(&path).expect("absent"), None);
        fs::write(&path, b"x").expect("write");
        let read = read_rules_file_bytes(&path).expect("read");
        assert_eq!(read, Some(b"x".to_vec()));
        let too_large = usize::try_from(MAX_RULES_FILE_BYTES).expect("fits") + 1;
        fs::write(&path, vec![b'x'; too_large]).expect("write");
        assert!(read_rules_file_bytes(&path).is_err());
    }

    #[test]
    fn an_absent_file_loads_as_none() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert_eq!(store_in(&dir).load().expect("load"), None);
    }

    #[test]
    fn update_writes_and_load_reads_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let written = store
            .update(|s| s.rules_folder = "/r".to_string())
            .expect("update");
        assert_eq!(written.rules_folder, "/r");
        assert_eq!(store.load().expect("load"), Some(written));
        drop(store.lock().expect("the lock is released"));
    }

    #[test]
    fn two_writers_on_different_keys_both_land() {
        let dir = tempfile::tempdir().expect("temp dir");
        let window = store_in(&dir);
        let terminal = store_in(&dir);
        window
            .update(|s| s.selected_set = "user:a".to_string())
            .expect("window");
        terminal
            .update(|s| s.rules_folder = "/r".to_string())
            .expect("terminal");
        let settings = window.load().expect("load").expect("present");
        assert_eq!(settings.selected_set, "user:a");
        assert_eq!(settings.rules_folder, "/r");
    }

    #[test]
    fn an_update_that_changes_nothing_writes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        store.update(|_| {}).expect("update");
        assert!(!store.path().exists());
    }

    #[test]
    fn a_damaged_file_is_reported_and_left_alone() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        fs::write(store.path(), "{\"rules-folder\": ").expect("seed");
        assert!(matches!(
            store.load(),
            Err(UserSettingsError::Damaged { .. })
        ));
        assert!(matches!(
            store.update(|s| s.rules_folder = "/r".to_string()),
            Err(UserSettingsError::Damaged { .. })
        ));
        assert!(matches!(
            store.load_or_seed(UserSettings::default),
            Err(UserSettingsError::Damaged { .. })
        ));
        assert_eq!(
            fs::read_to_string(store.path()).expect("read"),
            "{\"rules-folder\": "
        );
    }

    #[test]
    fn a_gutted_file_falls_back_to_the_backup() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        store
            .update(|s| s.rules_folder = "/first".to_string())
            .expect("first");
        store
            .update(|s| s.rules_folder = "/second".to_string())
            .expect("second");
        fs::write(store.path(), "\0\0\0").expect("gut");
        let recovered = store.load().expect("load").expect("from backup");
        assert_eq!(recovered.rules_folder, "/first");
    }

    #[test]
    fn a_seed_is_written_only_when_there_is_no_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let first = store.load_or_seed(sample).expect("seed");
        assert!(first.seeded);
        assert_eq!(first.settings, sample());
        let second = store.load_or_seed(UserSettings::default).expect("existing");
        assert!(!second.seeded);
        assert_eq!(second.settings, sample());
    }

    fn date_file(path: &Path, when: SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(when))
            .expect("date lock file");
    }

    #[test]
    fn a_lock_file_left_by_a_dead_writer_does_not_block_whatever_its_date() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let lock = store.sibling(".lock");
        let day = Duration::from_secs(86_400);
        // Just written, long ago, and after a clock step back: in the future.
        for when in [
            SystemTime::now(),
            SystemTime::now() - day,
            SystemTime::now() + day,
        ] {
            fs::write(&lock, "999999").expect("plant lock");
            date_file(&lock, when);
            store
                .update(|s| s.selected_set.push('a'))
                .expect("update through a lock nobody holds");
        }
        assert_eq!(
            store.load().expect("load").expect("present").selected_set,
            "aaa"
        );
    }

    #[test]
    fn a_held_lock_is_never_taken_over_however_old_it_looks() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let held = store.lock().expect("first holder");
        date_file(
            &store.sibling(".lock"),
            SystemTime::now() - Duration::from_secs(86_400),
        );
        assert!(matches!(
            store.update(|s| s.selected_set = "user:b".to_string()),
            Err(UserSettingsError::Busy { .. })
        ));
        assert!(store.sibling(".lock").exists(), "the holder's file stays");
        drop(held);
        store
            .update(|s| s.selected_set = "user:b".to_string())
            .expect("free once released");
    }

    #[test]
    fn a_writer_that_gave_up_leaves_the_holders_lock_in_place() {
        let dir = tempfile::tempdir().expect("temp dir");
        let holder = store_in(&dir);
        let held = holder.lock().expect("holder");
        let (first, second) = (store_in(&dir), store_in(&dir));
        for rival in [&first, &second] {
            assert!(matches!(
                rival.update(|s| s.selected_set = "user:c".to_string()),
                Err(UserSettingsError::Busy { .. })
            ));
        }
        drop(held);
        second
            .update(|s| s.selected_set = "user:c".to_string())
            .expect("free once released");
    }

    #[test]
    fn a_live_lock_reports_busy() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let _held = store.lock().expect("first holder");
        assert!(matches!(
            store.update(|s| s.selected_set = "user:a".to_string()),
            Err(UserSettingsError::Busy { .. })
        ));
    }

    /// The open clients re-read the file only when its stamp moves. Two
    /// rewrites of one size inside one tick of the file clock look alike, so
    /// a fresh file never repeats its stamp; a settled one keeps it.
    #[test]
    fn a_rewrite_moves_the_stamp_and_a_settled_file_keeps_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        assert_eq!(store.stamp(), "", "no file, no stamp");

        store
            .update(|s| s.selected_set = "user:a".to_string())
            .expect("first");
        let first = store.stamp();
        store
            .update(|s| s.selected_set = "user:b".to_string())
            .expect("same size, moments later");
        assert_ne!(store.stamp(), first);

        let hour_ago = SystemTime::now() - Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(store.path())
            .and_then(|file| file.set_modified(hour_ago))
            .expect("date the file back");
        assert_eq!(store.stamp(), store.stamp(), "nothing changed");
    }
}
