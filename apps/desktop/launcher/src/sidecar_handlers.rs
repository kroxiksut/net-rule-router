//! Launcher-side handlers for `sidecar.*` RPC operations.
//!
//! These operations are **not** forwarded to the Windows service —
//! they read and write a GUI-only per-user SQLite database that
//! holds rule comments, foreign-OS passthrough sections, and the
//! "Work without service" pending-apply snapshot. See the
//! [`nrr-storage-sidecar`] crate docs for the rationale.
//!
//! The dispatcher in `rpc_dispatcher.rs` matches request operations
//! by the `sidecar.` prefix and routes them through
//! [`handle_sidecar_request`] instead of the IPC client. A failed
//! sidecar op never aborts the GUI; it surfaces as a structured
//! RPC error response so QML callbacks can degrade gracefully
//! (comments don't appear this session, but the rule table still
//! renders).
//!
//! ## Operation catalogue
//!
//! | Slug                          | Description                                                    |
//! |-------------------------------|----------------------------------------------------------------|
//! | `sidecar.comment.read-all`    | Bulk read every stored comment (one RPC for the snapshot bind) |
//! | `sidecar.comment.write`       | Write/replace one comment (empty string deletes)               |
//! | `sidecar.comment.checkpoint`  | Reserve the order of a deferred edit                           |
//! | `sidecar.comment.commit`     | Save edits conditionally at that checkpoint                    |
//! | `sidecar.comment.gc`          | Drop comments not in the supplied active-signature list        |
//! | `sidecar.passthrough.read`    | Read all passthrough sections for a route                      |
//! | `sidecar.passthrough.write`   | Atomically replace the route's passthrough sections            |
//! | `sidecar.pending-apply.read`  | Read the parked pending-apply snapshot, honouring TTL          |
//! | `sidecar.pending-apply.write` | Park a fresh pending-apply snapshot                            |
//! | `sidecar.pending-apply.clear` | Drop the parked snapshot                                       |
//! | `sidecar.external-ip.read-all`  | Bulk read every cached last-known external IP                |
//! | `sidecar.external-ip.write-all` | Upsert last-known external IPs for one or more adapters      |
//! | `sidecar.reset`               | Full reset — wipe all comments/passthrough/pending-apply       |
//!
//! Slug shape mirrors the IpcOperationName convention
//! (`<domain>.<resource>.<verb>`) so QML developers don't have to
//! remember a different pattern when looking up bridge calls.

use std::sync::{Arc, Mutex};

use nrr_shared::preset_parser::{app_section_os_label, other_os_app_rules};
use serde_json::{json, Value};

use nrr_storage_sidecar::{
    rule_metadata::{sanitize_comment, CommentCheckpoint, CommentEdit},
    RuleSignature, SidecarDb, SidecarError,
};

/// Shared handle to the launcher's singleton `SidecarDb`. Wrapped in
/// `Arc<Mutex<Option<...>>>` because:
///
/// * `Arc` — the same handle is cloned into each dispatcher worker.
/// * `Mutex` — `SidecarDb` is not `Sync` (it owns a `RefCell`), so
///   only one worker at a time can touch it.
/// * `Option` — the singleton is created lazily on the first
///   `sidecar.*` request so we never open the file on a session that
///   never needed metadata (e.g. an early launch failure before the
///   GUI fully boots).
pub type SidecarHandle = Arc<Mutex<Option<SidecarDb>>>;

/// Create an empty, uninitialised `SidecarHandle`. The actual
/// [`SidecarDb::open_default`] call happens inside [`handle_sidecar_request`]
/// on first use.
pub fn new_handle() -> SidecarHandle {
    Arc::new(Mutex::new(None))
}

/// Outcome of one `sidecar.*` request. `Ok(Value)` is returned to QML
/// as the response payload; `Err(SidecarError)` is converted into the
/// structured RPC error envelope by the dispatcher.
pub type SidecarHandlerResult = Result<Value, SidecarError>;

/// Handle one request whose operation slug starts with `sidecar.`.
/// The dispatcher already verified the prefix; we match on the suffix
/// to dispatch and call the appropriate DAO method.
///
/// Errors are folded into [`SidecarError`] and bubble up to the
/// dispatcher, which serialises them as RPC error responses.
pub fn handle_sidecar_request(
    handle: &SidecarHandle,
    operation: &str,
    payload: &Value,
) -> SidecarHandlerResult {
    let mut guard = handle.lock().unwrap_or_else(|e| e.into_inner());
    // The other launcher (GUI or tray) may have rebuilt the file under this
    // connection; on Unix it would keep serving the unlinked inode until
    // restart, and every write here would vanish.
    let reopen_at = guard
        .as_ref()
        .filter(|db| db.file_replaced())
        .map(|db| db.path().to_path_buf());
    if reopen_at.is_some() {
        *guard = None;
    }
    let db = match guard.as_mut() {
        Some(db) => db,
        None => {
            let path = match reopen_at {
                Some(path) => path,
                None => nrr_storage_sidecar::profile::resolve_path()?,
            };
            match SidecarDb::open(&path) {
                Ok(db) => guard.insert(db),
                // Reset is the documented way out of a sidecar that will not
                // open, so it must not fail on that same open.
                Err(open_error) if operation == RESET_OPERATION => {
                    return rebuild_unopenable_sidecar(&mut guard, &path, open_error);
                }
                Err(open_error) => return Err(open_error),
            }
        }
    };
    dispatch(db, operation, payload)
}

/// The operation that must survive a database it cannot open.
const RESET_OPERATION: &str = "sidecar.reset";

/// Throw away a sidecar that will not open and put a fresh one in its place.
///
/// Only an explicit `sidecar.reset` gets here: a non-empty user database is
/// never auto-truncated. The `-wal` / `-shm` companions go too, or the fresh
/// file inherits the broken one's journal. A launcher still holding the old
/// file notices through [`SidecarDb::file_replaced`] and reopens.
fn rebuild_unopenable_sidecar(
    guard: &mut Option<SidecarDb>,
    path: &std::path::Path,
    open_error: SidecarError,
) -> SidecarHandlerResult {
    for companion in ["", "-wal", "-shm"] {
        let mut victim = path.as_os_str().to_os_string();
        victim.push(companion);
        match std::fs::remove_file(std::path::PathBuf::from(victim)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // Report the failure the user is looking at, not one about a file
            // they never heard of.
            Err(_) => return Err(open_error),
        }
    }
    *guard = Some(SidecarDb::open(path)?);
    Ok(json!({ "reset": true, "rebuilt": true }))
}

fn dispatch(db: &SidecarDb, operation: &str, payload: &Value) -> SidecarHandlerResult {
    match operation {
        "sidecar.comment.read-all" => handle_comment_read_all(db),
        "sidecar.comment.write" => handle_comment_write(db, payload),
        "sidecar.comment.checkpoint" => handle_comment_checkpoint(db, payload),
        "sidecar.comment.commit" => handle_comment_commit(db, payload),
        "sidecar.comment.gc" => handle_comment_gc(db, payload),
        "sidecar.passthrough.read" => handle_passthrough_read(db, payload),
        "sidecar.passthrough.write" => handle_passthrough_write(db, payload),
        "sidecar.pending-apply.read" => handle_pending_apply_read(db),
        "sidecar.pending-apply.write" => handle_pending_apply_write(db, payload),
        "sidecar.pending-apply.clear" => handle_pending_apply_clear(db),
        "sidecar.external-ip.read-all" => handle_external_ip_read_all(db),
        "sidecar.external-ip.write-all" => handle_external_ip_write_all(db, payload),
        RESET_OPERATION => handle_reset(db),
        other => Err(SidecarError::UnsupportedOperation {
            operation: other.to_string(),
        }),
    }
}

// ── comment.* ──────────────────────────────────────────────────────────

fn handle_comment_read_all(db: &SidecarDb) -> SidecarHandlerResult {
    let comments = db.read_all_comments()?;
    // BTreeMap → JSON object preserves the deterministic ordering
    // we get from the DAO, which keeps integration test fixtures
    // stable. The GUI looks rows up by key so order is informational.
    let mut obj = serde_json::Map::with_capacity(comments.len());
    for (sig, comment) in comments {
        obj.insert(sig, Value::String(comment));
    }
    Ok(json!({ "comments": Value::Object(obj) }))
}

fn handle_comment_write(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let sig = read_signature(payload)?;
    let comment = payload.get("comment").and_then(Value::as_str).unwrap_or("");
    let sanitised = sanitize_comment(comment);
    db.write_comment(&sig, &sanitised)?;
    Ok(json!({ "comment": sanitised }))
}

fn handle_comment_checkpoint(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let include_comments = payload.get("include-comments").and_then(Value::as_bool) == Some(true);
    let (checkpoint, comments) = db.begin_comment_edit(include_comments)?;
    Ok(json!({
        "checkpoint": {"generation": checkpoint.generation, "sequence": checkpoint.sequence.to_string()},
        "comments": comments,
    }))
}

fn handle_comment_commit(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let mark = &payload["checkpoint"];
    let generation = mark["generation"]
        .as_str()
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| missing("checkpoint.generation"))?;
    let sequence = mark["sequence"]
        .as_str()
        .filter(|s| s.len() <= 19)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| missing("checkpoint.sequence"))?;
    let checkpoint = CommentCheckpoint {
        generation: generation.to_owned(),
        sequence,
    };
    // Both routes can each come from a file, with room for generated rules.
    // The launcher bounds the full request envelope before parsing it.
    let entries = payload["entries"]
        .as_array()
        .filter(|entries| entries.len() <= 24_000)
        .ok_or_else(|| missing("entries (up to 24000 edits)"))?;
    let edits = entries
        .iter()
        .map(|entry| {
            let signature = read_signature(entry)?;
            let comment = sanitize_comment(
                entry["comment"]
                    .as_str()
                    .ok_or_else(|| missing("comment"))?,
            );
            let source = entry.get("source").map(read_signature).transpose()?;
            Ok(CommentEdit {
                signature,
                comment,
                source,
            })
        })
        .collect::<Result<Vec<_>, SidecarError>>()?;
    let result = db.commit_comment_edit(&checkpoint, &edits)?;
    Ok(json!({"changed": result.changed, "conflicts": result.conflicts}))
}

fn handle_comment_gc(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let arr = payload
        .get("active-signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| missing("active-signatures (array of {type,value,route})"))?;
    let mut sigs: Vec<RuleSignature> = Vec::with_capacity(arr.len());
    for entry in arr {
        sigs.push(read_signature(entry)?);
    }
    let removed = db.gc_orphans(&sigs)?;
    Ok(json!({ "removed": removed }))
}

// ── passthrough.* ──────────────────────────────────────────────────────

fn handle_passthrough_read(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let route = payload
        .get("route")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("route"))?;
    let sections = db.read_passthrough(route)?;
    let other_os_rules = other_os_rules_of(&sections);
    Ok(json!({ "sections": sections, "other-os-rules": other_os_rules }))
}

/// Another OS's programs in the sections, for the table to show read only;
/// the sections themselves are what a write carries.
fn other_os_rules_of(sections: &std::collections::BTreeMap<String, String>) -> Vec<Value> {
    let mut rules = Vec::new();
    for (name, raw_text) in sections {
        let Some(os) = app_section_os_label(name) else {
            continue;
        };
        for rule in other_os_app_rules(name, raw_text) {
            rules.push(json!({
                "os": os,
                "enabled": rule.enabled,
                "value": rule.stored_value(),
                "comment": rule.comment,
                "blocked": rule.blocked,
            }));
        }
    }
    rules
}

fn handle_passthrough_write(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let route = payload
        .get("route")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("route"))?;
    let raw_sections = payload
        .get("sections")
        .and_then(Value::as_object)
        .ok_or_else(|| missing("sections (object: name → raw text)"))?;
    let mut map = std::collections::BTreeMap::new();
    for (name, value) in raw_sections {
        let text = value.as_str().ok_or_else(|| SidecarError::InvalidPayload {
            reason: format!("sections.{name} must be a string"),
        })?;
        map.insert(name.clone(), text.to_string());
    }
    let dropped = db.write_passthrough(route, &map)?;
    Ok(json!({ "saved": map.len() - dropped.len(), "dropped": dropped }))
}

// ── pending-apply.* ────────────────────────────────────────────────────

fn handle_pending_apply_read(db: &SidecarDb) -> SidecarHandlerResult {
    let entry = db.read_pending_apply()?;
    let value = entry.map(|e| {
        json!({
            "summary-json":   e.summary_json,
            "content-hash":   e.content_hash,
            "modified-at-ms": e.modified_at_ms,
            "expires-at-ms":  e.expires_at_ms,
        })
    });
    Ok(json!({ "entry": value }))
}

fn handle_pending_apply_write(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let summary_json = payload
        .get("summary-json")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("summary-json"))?;
    let content_hash = payload
        .get("content-hash")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("content-hash"))?;
    db.write_pending_apply(summary_json, content_hash)?;
    Ok(json!({}))
}

fn handle_pending_apply_clear(db: &SidecarDb) -> SidecarHandlerResult {
    db.clear_pending_apply()?;
    Ok(json!({}))
}

// ── external-ip.* ──────────────────────────────────────────────────────

fn handle_external_ip_read_all(db: &SidecarDb) -> SidecarHandlerResult {
    let cache = db.read_all_external_ip_cache()?;
    let mut obj = serde_json::Map::with_capacity(cache.len());
    for (key, entry) in cache {
        obj.insert(
            key,
            json!({
                "external-ip":     entry.external_ip,
                "observed-at-ms":  entry.observed_at_ms,
            }),
        );
    }
    Ok(json!({ "entries": Value::Object(obj) }))
}

fn handle_external_ip_write_all(db: &SidecarDb, payload: &Value) -> SidecarHandlerResult {
    let arr = payload
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| missing("entries (array of {key, external-ip, observed-at-ms})"))?;
    let mut rows = Vec::with_capacity(arr.len());
    for entry in arr {
        let key = entry
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| missing("entries[].key"))?;
        let ip = entry
            .get("external-ip")
            .and_then(Value::as_str)
            .ok_or_else(|| missing("entries[].external-ip"))?;
        let observed_at_ms = entry
            .get("observed-at-ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| missing("entries[].observed-at-ms"))?;
        rows.push((key.to_string(), ip.to_string(), observed_at_ms));
    }
    db.write_external_ip_cache_entries(&rows)?;
    Ok(json!({ "saved": rows.len() }))
}

// ── reset ──────────────────────────────────────────────────────────────

/// Full-reset: wipe every GUI-local data row (comments, passthrough,
/// pending-apply) so the sidecar returns to its post-install empty shape.
/// Schema/migration state is preserved.
fn handle_reset(db: &SidecarDb) -> SidecarHandlerResult {
    db.reset_all()?;
    Ok(json!({ "reset": true }))
}

// ── helpers ────────────────────────────────────────────────────────────

fn read_signature(payload: &Value) -> Result<RuleSignature, SidecarError> {
    let rule_type = payload
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("type"))?;
    let value = payload
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("value"))?;
    let route = payload
        .get("route")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("route"))?;
    RuleSignature::build(rule_type, value, route).ok_or_else(|| SidecarError::InvalidPayload {
        reason: "rule signature components must be non-empty and free of `|`".to_string(),
    })
}

fn missing(field: &str) -> SidecarError {
    SidecarError::InvalidPayload {
        reason: format!("missing required payload field: {field}"),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fresh_handle(env_path: &std::path::Path) -> SidecarHandle {
        // Opened eagerly so the handler never resolves the real per-user path.
        let db = SidecarDb::open(env_path).expect("open sidecar");
        Arc::new(Mutex::new(Some(db)))
    }

    /// The crate documents "reset application data" as THE answer to a sidecar
    /// that will not open. It was not an answer: the open happened before
    /// dispatch, so `sidecar.reset` failed with the same error as every other
    /// request and the user had no way out short of deleting the file by hand.
    ///
    /// Serialised on the env override (`NRR_SIDECAR_PATH` is process-global),
    /// so this test owns it for its duration.
    #[test]
    fn a_sidecar_that_cannot_be_opened_is_rebuilt_by_an_explicit_reset() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let path = tmp.path().join("broken.db");
        // Not a database at all: SQLite refuses it at open.
        std::fs::write(&path, b"this is not a sqlite file, not even close")
            .unwrap_or_else(|e| panic!("write: {e}"));

        let previous = std::env::var_os(nrr_storage_sidecar::profile::NRR_SIDECAR_PATH_ENV);
        std::env::set_var(nrr_storage_sidecar::profile::NRR_SIDECAR_PATH_ENV, &path);

        let handle = new_handle();
        // Any other request still reports the failure — nothing is thrown away
        // behind the user's back.
        let read = handle_sidecar_request(&handle, "sidecar.comment.read-all", &json!({}));
        assert!(read.is_err(), "a broken sidecar must not read as empty");

        let reset = handle_sidecar_request(&handle, "sidecar.reset", &json!({}))
            .unwrap_or_else(|e| panic!("reset must succeed on a broken sidecar: {e}"));
        assert_eq!(reset["reset"], json!(true));
        assert_eq!(reset["rebuilt"], json!(true));

        // And the handle now serves a working database.
        let after = handle_sidecar_request(&handle, "sidecar.comment.read-all", &json!({}))
            .unwrap_or_else(|e| panic!("post-reset read: {e}"));
        assert_eq!(
            after["comments"],
            json!({}),
            "a rebuilt sidecar starts empty"
        );

        match previous {
            Some(value) => {
                std::env::set_var(nrr_storage_sidecar::profile::NRR_SIDECAR_PATH_ENV, value)
            }
            None => std::env::remove_var(nrr_storage_sidecar::profile::NRR_SIDECAR_PATH_ENV),
        }
    }

    #[test]
    fn comment_read_write_roundtrip() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let write = handle_sidecar_request(
            &handle,
            "sidecar.comment.write",
            &json!({ "type": "zone", "value": "ru", "route": "primary", "comment": "Россия" }),
        )
        .expect("write");
        assert_eq!(write["comment"], "Россия");

        let all = handle_sidecar_request(&handle, "sidecar.comment.read-all", &json!({}))
            .expect("read-all");
        assert_eq!(all["comments"]["zone|ru|primary"], "Россия");
    }

    #[test]
    fn comment_read_all_returns_map() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        for (rule_type, value, route, comment) in [
            ("zone", "ru", "primary", "Россия"),
            ("domain", "ab.test", "secondary", "Соцсеть"),
        ] {
            handle_sidecar_request(
                &handle,
                "sidecar.comment.write",
                &json!({ "type": rule_type, "value": value, "route": route, "comment": comment }),
            )
            .expect("write");
        }
        let all = handle_sidecar_request(&handle, "sidecar.comment.read-all", &json!({}))
            .expect("read-all");
        let map = all["comments"].as_object().expect("comments object");
        assert_eq!(map.len(), 2);
        assert_eq!(map["zone|ru|primary"], "Россия");
        assert_eq!(map["domain|ab.test|secondary"], "Соцсеть");
    }

    #[test]
    fn comment_read_all_empty_on_fresh() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let all = handle_sidecar_request(&handle, "sidecar.comment.read-all", &json!({}))
            .expect("read-all");
        let map = all["comments"].as_object().expect("comments object");
        assert!(map.is_empty());
    }

    #[test]
    fn passthrough_read_write_roundtrip() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let _ = handle_sidecar_request(
            &handle,
            "sidecar.passthrough.write",
            &json!({
                "route": "primary",
                "sections": { "Linux": "firefox\n", "MacOS": "Safari\n" }
            }),
        )
        .expect("write");

        let read = handle_sidecar_request(
            &handle,
            "sidecar.passthrough.read",
            &json!({ "route": "primary" }),
        )
        .expect("read");
        assert_eq!(read["sections"]["Linux"], "firefox\n");
        assert_eq!(read["sections"]["MacOS"], "Safari\n");
    }

    /// The table shows another OS's programs from what the read returns; a
    /// section of a newer build or the running OS's own names none.
    #[test]
    fn passthrough_read_lists_another_os_programs() {
        let foreign = if cfg!(target_os = "linux") {
            "MacOS"
        } else {
            "Linux"
        };
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let _ = handle_sidecar_request(
            &handle,
            "sidecar.passthrough.write",
            &json!({
                "route": "secondary",
                "sections": {
                    foreign: "firefox +children  # browser\n# thunderbird\n",
                    "Ports": "443\n",
                }
            }),
        )
        .expect("write");

        let read = handle_sidecar_request(
            &handle,
            "sidecar.passthrough.read",
            &json!({ "route": "secondary" }),
        )
        .expect("read");
        let os = if foreign == "MacOS" { "macOS" } else { "Linux" };
        assert_eq!(
            read["other-os-rules"],
            json!([
                { "os": os, "enabled": true, "value": "firefox +children",
                  "comment": "browser", "blocked": false },
                { "os": os, "enabled": false, "value": "thunderbird",
                  "comment": "", "blocked": false },
            ])
        );
    }

    /// The count must be what was stored: an oversized section is refused, and
    /// reporting it as saved hides that the next export will lack it.
    #[test]
    fn passthrough_write_reports_refused_sections() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let long_name = "n".repeat(129);
        let mut sections = serde_json::Map::new();
        sections.insert(
            "Linux".into(),
            json!(
                "firefox
"
            ),
        );
        sections.insert(
            long_name.clone(),
            json!(
                "x
"
            ),
        );
        let write = handle_sidecar_request(
            &handle,
            "sidecar.passthrough.write",
            &json!({ "route": "primary", "sections": Value::Object(sections) }),
        )
        .expect("write");
        assert_eq!(write["saved"], 1);
        assert_eq!(write["dropped"], json!([long_name]));
    }

    #[test]
    fn pending_apply_lifecycle() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let empty = handle_sidecar_request(&handle, "sidecar.pending-apply.read", &json!({}))
            .expect("read");
        assert!(empty["entry"].is_null());

        let _ = handle_sidecar_request(
            &handle,
            "sidecar.pending-apply.write",
            &json!({
                "summary-json": "{}",
                "content-hash": "deadbeef",
            }),
        )
        .expect("write");

        let filled = handle_sidecar_request(&handle, "sidecar.pending-apply.read", &json!({}))
            .expect("read");
        assert_eq!(filled["entry"]["content-hash"], "deadbeef");

        let _ = handle_sidecar_request(&handle, "sidecar.pending-apply.clear", &json!({}))
            .expect("clear");
        let after_clear = handle_sidecar_request(&handle, "sidecar.pending-apply.read", &json!({}))
            .expect("read");
        assert!(after_clear["entry"].is_null());
    }

    #[test]
    fn unknown_operation_errors_cleanly() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let err = handle_sidecar_request(&handle, "sidecar.bogus.op", &json!({}));
        assert!(
            matches!(err, Err(SidecarError::UnsupportedOperation { ref operation }) if operation == "sidecar.bogus.op"),
            "unknown ops must error out as unsupported, got {err:?}"
        );
    }

    /// A malformed request is the caller's fault, not a path the launcher
    /// failed to resolve; the log line must say which.
    #[test]
    fn a_malformed_payload_is_reported_as_such() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        for (operation, payload) in [
            (
                "sidecar.comment.write",
                json!({ "type": "zone", "route": "primary" }),
            ),
            (
                "sidecar.comment.write",
                json!({ "type": "zone", "value": "a|b", "route": "primary" }),
            ),
            (
                "sidecar.passthrough.write",
                json!({ "route": "primary", "sections": { "Linux": 7 } }),
            ),
        ] {
            let err = handle_sidecar_request(&handle, operation, &payload);
            assert!(
                matches!(err, Err(SidecarError::InvalidPayload { .. })),
                "{operation} {payload}: got {err:?}"
            );
        }
    }

    /// Unix lets the other launcher unlink and rebuild the file under this
    /// connection. Serving the orphaned inode would drop every later write.
    #[cfg(unix)]
    #[test]
    fn a_sidecar_rebuilt_by_the_other_launcher_is_reopened() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let path = tmp.path().join("sidecar.db");
        let tray = fresh_handle(&path);
        handle_sidecar_request(
            &tray,
            "sidecar.comment.write",
            &json!({ "type": "zone", "value": "old", "route": "primary", "comment": "old" }),
        )
        .expect("write before rebuild");

        for companion in ["", "-wal", "-shm"] {
            let mut victim = path.clone().into_os_string();
            victim.push(companion);
            match std::fs::remove_file(std::path::PathBuf::from(victim)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("remove: {e}"),
                _ => {}
            }
        }
        let gui = fresh_handle(&path);
        handle_sidecar_request(
            &gui,
            "sidecar.comment.write",
            &json!({ "type": "zone", "value": "new", "route": "primary", "comment": "new" }),
        )
        .expect("write after rebuild");

        let seen = handle_sidecar_request(&tray, "sidecar.comment.read-all", &json!({}))
            .expect("read after rebuild");
        assert_eq!(seen["comments"], json!({ "zone|new|primary": "new" }));
    }

    #[test]
    fn a_delayed_comment_batch_yields_to_an_edit_and_create_then_clear() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let path = tmp.path().join("sidecar.db");
        let importer = fresh_handle(&path);
        let editor = fresh_handle(&path);
        let edited =
            json!({"type":"domain", "value":"edited.example", "route":"primary", "comment":""});
        let cleared = json!({"type":"domain", "value":"cleared.example", "route":"primary", "comment":"stale"});
        let independent = json!({"type":"domain", "value":"new.example", "route":"primary", "comment":"from file"});
        let checkpoint =
            handle_sidecar_request(&importer, "sidecar.comment.checkpoint", &json!({}))
                .ok()
                .map(|payload| payload["checkpoint"].clone());
        for (domain, comment) in [
            ("edited.example", "newer"),
            ("cleared.example", "created"),
            ("cleared.example", ""),
        ] {
            handle_sidecar_request(
                &editor,
                "sidecar.comment.write",
                &json!({"type":"domain", "value":domain, "route":"primary", "comment":comment}),
            )
            .expect("editor saves from the other launcher");
        }
        let entries = [edited, cleared, independent];
        if let Some(checkpoint) = checkpoint {
            let result = handle_sidecar_request(
                &importer,
                "sidecar.comment.commit",
                &json!({"checkpoint":checkpoint, "entries":entries}),
            )
            .expect("conditional import batch");
            assert_eq!(result["conflicts"], 2);
        } else {
            // The pre-checkpoint import emitted ordinary writes after its read.
            for entry in &entries {
                handle_sidecar_request(&importer, "sidecar.comment.write", entry)
                    .expect("old import write");
            }
        }
        let actual = handle_sidecar_request(&editor, "sidecar.comment.read-all", &json!({}))
            .expect("read both launchers' writes");
        assert_eq!(
            actual["comments"],
            json!({
                "domain|edited.example|primary": "newer", "domain|new.example|primary": "from file"
            })
        );
    }

    #[test]
    fn a_full_reset_invalidates_even_a_checkpoint_taken_in_an_empty_store() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let path = tmp.path().join("sidecar.db");
        let importer = fresh_handle(&path);
        let resetter = fresh_handle(&path);
        let checkpoint =
            handle_sidecar_request(&importer, "sidecar.comment.checkpoint", &json!({}))
                .expect("checkpoint")["checkpoint"]
                .clone();
        handle_sidecar_request(&resetter, RESET_OPERATION, &json!({})).expect("full reset");
        let result = handle_sidecar_request(&importer, "sidecar.comment.commit",
            &json!({"checkpoint":checkpoint, "entries":[
                {"type":"domain", "value":"late.example", "route":"primary", "comment":"before reset"}
            ]})).expect("conditional import batch");
        assert_eq!(result["conflicts"], 1);
        assert!(
            handle_sidecar_request(&resetter, "sidecar.comment.read-all", &json!({}))
                .expect("comments after reset")["comments"]
                .as_object()
                .is_some_and(|o| o.is_empty())
        );
    }

    #[test]
    fn external_ip_write_all_then_read_all_roundtrip() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let write = handle_sidecar_request(
            &handle,
            "sidecar.external-ip.write-all",
            &json!({
                "entries": [
                    { "key": "adapter-a", "external-ip": "203.0.113.10", "observed-at-ms": 1000 },
                    { "key": "adapter-b", "external-ip": "198.51.100.7", "observed-at-ms": 2000 },
                ]
            }),
        )
        .expect("write-all");
        assert_eq!(write["saved"], 2);

        let read = handle_sidecar_request(&handle, "sidecar.external-ip.read-all", &json!({}))
            .expect("read-all");
        let entries = read["entries"].as_object().expect("entries object");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries["adapter-a"]["external-ip"], "203.0.113.10");
        assert_eq!(entries["adapter-a"]["observed-at-ms"], 1000);
        assert_eq!(entries["adapter-b"]["external-ip"], "198.51.100.7");
    }

    #[test]
    fn external_ip_read_all_empty_on_fresh() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let read = handle_sidecar_request(&handle, "sidecar.external-ip.read-all", &json!({}))
            .expect("read-all");
        assert!(read["entries"]
            .as_object()
            .expect("entries object")
            .is_empty());
    }

    #[test]
    fn external_ip_write_all_rejects_missing_field() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        let err = handle_sidecar_request(
            &handle,
            "sidecar.external-ip.write-all",
            &json!({ "entries": [ { "key": "adapter-a" } ] }),
        );
        assert!(err.is_err(), "missing external-ip must error out");
    }

    #[test]
    fn comment_gc_drops_orphans() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let handle = fresh_handle(&tmp.path().join("sidecar.db"));
        for v in ["ru", "рф", "su"] {
            let _ = handle_sidecar_request(
                &handle,
                "sidecar.comment.write",
                &json!({ "type": "zone", "value": v, "route": "primary", "comment": v }),
            )
            .expect("write");
        }
        let res = handle_sidecar_request(
            &handle,
            "sidecar.comment.gc",
            &json!({
                "active-signatures": [
                    { "type": "zone", "value": "ru", "route": "primary" }
                ]
            }),
        )
        .expect("gc");
        assert_eq!(res["removed"], 2);
    }

    #[test]
    fn both_parks_expire_on_the_same_window() {
        // The rules park (sidecar) and the routing-intent park (preferences)
        // record the same thing — work the service has not seen. Two windows
        // meant one lapsed while the other applied a month later. This crate is
        // the only one that can see both declarations.
        assert_eq!(
            nrr_storage_sidecar::PENDING_APPLY_TTL_SECONDS,
            nrr_shared::PARKED_INTENT_TTL_SECONDS
        );
    }
}
