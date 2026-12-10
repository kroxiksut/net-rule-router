//! `rule_metadata` table — user-typed rule comments.
//!
//! Comments are GUI/file decoration only; the routing engine and the
//! service-side audit log are deliberately blind to them. They live in
//! the per-user sidecar so they can be displayed alongside snapshot
//! rules without crossing the IPC boundary.
//!
//! The table is sparse — rules without a comment have no row. This
//! keeps `gc_orphans` cheap on machines with many rules and few
//! comments and avoids surprising the user with an empty-string
//! comment when they never wrote one.

use std::collections::{BTreeMap, HashSet};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::db::SidecarDb;
use crate::error::SidecarResult;
use nrr_sqlite_support::unix_now_ms;

/// Stable identifier for a rule, used as the primary key in
/// `rule_metadata`. Constructed by lowercasing the match value and
/// joining type/value/route with `|` so two rules with the same
/// routing intent collide on a single comment entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuleSignature(pub String);

/// A comment operation's position in this database generation. The sequence
/// is sent as a decimal string so QML never rounds an SQLite integer.
#[derive(Debug, PartialEq, Eq)]
pub struct CommentCheckpoint {
    pub generation: String,
    pub sequence: i64,
}

pub struct CommentEdit {
    pub signature: RuleSignature,
    pub comment: String,
    /// The source of a copied comment must still match the captured snapshot.
    pub source: Option<RuleSignature>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommentCommit {
    pub changed: usize,
    pub conflicts: usize,
}

// Bound deleted-key history by the number of ordered operations. A marker
// older than the retained history is rejected, even if its key has no row.
const COMMENT_HISTORY: i64 = 65_536;

fn comment_checkpoint(conn: &Connection) -> SidecarResult<CommentCheckpoint> {
    Ok(conn.query_row(
        "SELECT generation, sequence FROM comment_clock WHERE id = 1",
        [],
        |r| {
            Ok(CommentCheckpoint {
                generation: r.get(0)?,
                sequence: r.get(1)?,
            })
        },
    )?)
}

fn record_comment_version(conn: &Connection, signature: &str, sequence: i64) -> SidecarResult<()> {
    conn.execute(
        "INSERT INTO comment_versions (rule_signature, sequence, edited_sequence) VALUES (?1, ?2, ?2)
         ON CONFLICT(rule_signature) DO UPDATE SET sequence = ?2, edited_sequence = ?2",
        params![signature, sequence],
    )?;
    Ok(())
}

fn prune_comment_history(conn: &Connection) -> SidecarResult<()> {
    conn.execute(
        "DELETE FROM comment_versions
         WHERE sequence < (SELECT sequence FROM comment_clock WHERE id = 1) - ?1
           AND NOT EXISTS (
               SELECT 1 FROM rule_metadata WHERE rule_metadata.rule_signature = comment_versions.rule_signature
           )",
        [COMMENT_HISTORY],
    )?;
    Ok(())
}

fn store_comment(
    conn: &Connection,
    signature: &RuleSignature,
    comment: &str,
) -> SidecarResult<usize> {
    if comment.is_empty() {
        return Ok(conn.execute(
            "DELETE FROM rule_metadata WHERE rule_signature = ?1",
            [signature.as_str()],
        )?);
    }
    // On conflict preserve the time the comment was first written.
    Ok(conn.execute(
        "INSERT INTO rule_metadata (rule_signature, comment, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?3)
         ON CONFLICT(rule_signature) DO UPDATE SET
             comment = excluded.comment, updated_at = excluded.updated_at",
        params![signature.as_str(), comment, unix_now_ms()],
    )?)
}

impl RuleSignature {
    /// Build a signature from the three rule identity axes, or `None` when a
    /// component cannot carry one.
    ///
    /// The match value is lowercased (case-insensitive for FQDNs and app
    /// filenames; IPv4 octets are unaffected). A component holding the `|`
    /// delimiter is refused rather than joined: canonical values never contain
    /// it, but the components arrive from an RPC payload, and a value with a
    /// pipe in it would land on — and overwrite — another rule's comment. An
    /// empty component is refused for the same reason.
    pub fn build(rule_type: &str, match_value: &str, target_route: &str) -> Option<Self> {
        if [rule_type, match_value, target_route]
            .iter()
            .any(|part| part.is_empty() || part.contains('|'))
        {
            return None;
        }
        let mut s =
            String::with_capacity(rule_type.len() + match_value.len() + target_route.len() + 2);
        s.push_str(rule_type);
        s.push('|');
        for ch in match_value.chars() {
            for lower in ch.to_lowercase() {
                s.push(lower);
            }
        }
        s.push('|');
        s.push_str(target_route);
        Some(Self(s))
    }

    /// Borrow the underlying string for SQL parameter binding.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Maximum comment length the sidecar accepts. Matches the canonical
/// txt one-line-per-rule format which has no hard limit but degrades
/// in usability past a screen-width of text.
pub const COMMENT_MAX_LEN: usize = 1024;

/// Strip characters that would break the one-line txt round-trip, or make the
/// line read as something other than what it says, and trim trailing
/// whitespace. Preserves Unicode (Cyrillic / CJK / IDN comments) and the tab
/// character (used for column alignment in some user-authored presets).
///
/// Comments arrive from IMPORTED presets as well as from the user's own typing,
/// so this runs on text somebody else wrote.
pub fn sanitize_comment(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(COMMENT_MAX_LEN));
    for ch in input.chars() {
        match ch {
            // Newline variants collapse to a single space so we never
            // ship a comment that breaks the one-line preset format.
            '\r' | '\n' => out.push(' '),
            // Beyond ASCII, Unicode has its own line terminators: NEL (U+0085),
            // LINE SEPARATOR (U+2028) and PARAGRAPH SEPARATOR (U+2029). Editors
            // and terminals break lines on them, so leaving them in put the
            // one-line guarantee in the hands of whoever wrote the preset.
            '\u{0085}' | '\u{2028}' | '\u{2029}' => out.push(' '),
            // Tab survives — it's useful for alignment inside comments.
            '\t' => out.push('\t'),
            // Every other ASCII control byte is stripped silently.
            c if (c as u32) < 0x20 => continue,
            // Bidirectional overrides and isolates. They do not break the line;
            // they make it DISPLAY differently from what it contains, so a
            // comment shipped in a preset can read as one thing in the rules
            // list and be another in the file. Nothing legitimate needs them in
            // a one-line note, and dropping them leaves the text itself intact.
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => continue,
            c => out.push(c),
        }
    }
    // Trim trailing whitespace and cap at the documented max length.
    let trimmed = out.trim_end().to_string();
    if trimmed.chars().count() <= COMMENT_MAX_LEN {
        trimmed
    } else {
        trimmed.chars().take(COMMENT_MAX_LEN).collect()
    }
}

impl SidecarDb {
    /// Read the comment for `signature`. `Ok(None)` when the rule has
    /// no recorded comment (which is the default — the table is sparse).
    pub fn read_comment(&self, signature: &RuleSignature) -> SidecarResult<Option<String>> {
        let conn = self.conn();
        let value: Option<String> = conn
            .query_row(
                "SELECT comment FROM rule_metadata WHERE rule_signature = ?1",
                params![signature.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        // A stored empty string is treated as "no comment" — the GUI
        // never persists empty comments (they're meaningless), but a
        // legacy/edge import could; treating them as absent keeps
        // gc_orphans honest and avoids rendering empty hint rows.
        Ok(value.filter(|s| !s.is_empty()))
    }

    /// Persist `comment` for `signature`, replacing any previous value.
    /// The caller is expected to have sanitised the comment with
    /// [`sanitize_comment`] beforehand.
    ///
    /// Writing an empty string **deletes** the row — the table stays
    /// sparse and the GUI doesn't have to special-case "comment cleared"
    /// vs "comment never set" downstream.
    pub fn write_comment(&self, signature: &RuleSignature, comment: &str) -> SidecarResult<()> {
        let mut conn = self.conn_mut();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if store_comment(&tx, signature, comment)? == 0 {
            // An explicit clear still defeats an older pending import even if
            // the editor cleared an already sparse row. No SQL trigger fires.
            tx.execute(
                "UPDATE comment_clock SET sequence = sequence + 1 WHERE id = 1",
                [],
            )?;
            record_comment_version(&tx, signature.as_str(), comment_checkpoint(&tx)?.sequence)?;
        }
        prune_comment_history(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Reserve an operation's order before it waits on parsing or the service.
    /// A caller copying comments can capture their source in the same snapshot.
    pub fn begin_comment_edit(
        &self,
        include_comments: bool,
    ) -> SidecarResult<(CommentCheckpoint, BTreeMap<String, String>)> {
        let mut conn = self.conn_mut();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE comment_clock SET sequence = sequence + 1 WHERE id = 1",
            [],
        )?;
        let checkpoint = comment_checkpoint(&tx)?;
        let comments = if include_comments {
            read_all_comments(&tx)?
        } else {
            BTreeMap::new()
        };
        prune_comment_history(&tx)?;
        tx.commit()?;
        Ok((checkpoint, comments))
    }

    /// Apply the edits whose source and destination have not been touched by
    /// a later operation. A rejected key cannot discard unrelated edits.
    pub fn commit_comment_edit(
        &self,
        checkpoint: &CommentCheckpoint,
        edits: &[CommentEdit],
    ) -> SidecarResult<CommentCommit> {
        let mut conn = self.conn_mut();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = comment_checkpoint(&tx)?;
        if checkpoint.generation != current.generation
            || checkpoint.sequence <= 0
            || checkpoint.sequence > current.sequence
            || checkpoint.sequence < current.sequence - COMMENT_HISTORY
        {
            return Ok(CommentCommit {
                changed: 0,
                conflicts: edits.len(),
            });
        }
        let mut result = CommentCommit::default();
        {
            let mut version = tx.prepare_cached(
                "SELECT sequence, edited_sequence FROM comment_versions WHERE rule_signature = ?1",
            )?;
            let mut latest = |signature: &RuleSignature, column: usize| -> rusqlite::Result<i64> {
                Ok(version
                    .query_row([signature.as_str()], |row| row.get(column))
                    .optional()?
                    .unwrap_or(0))
            };
            for edit in edits {
                let target = latest(&edit.signature, 0)?;
                let source = edit
                    .source
                    .as_ref()
                    .map(|signature| latest(signature, 1))
                    .transpose()?
                    .unwrap_or(0);
                if target > checkpoint.sequence || source > checkpoint.sequence {
                    result.conflicts += 1;
                    continue;
                }
                let previous: Option<String> = tx
                    .query_row(
                        "SELECT comment FROM rule_metadata WHERE rule_signature = ?1",
                        [edit.signature.as_str()],
                        |row| row.get(0),
                    )
                    .optional()?;
                if previous.as_deref().unwrap_or("") != edit.comment {
                    store_comment(&tx, &edit.signature, &edit.comment)?;
                    result.changed += 1;
                }
                // Even an equal value records the newer intent. For a
                // deferred operation its order is when it started, not when
                // the above row trigger ran.
                record_comment_version(&tx, edit.signature.as_str(), checkpoint.sequence)?;
            }
        }
        prune_comment_history(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    /// +4 — bulk read every stored comment as a
    /// `signature → text` map. The GUI calls this once after the
    /// snapshot bind and overlays the comments onto `rulesModel`
    /// rows; one RPC round-trip instead of N. Empty-string comments
    /// are filtered out (treated as absent, same as
    /// [`Self::read_comment`]).
    ///
    /// Returns a `BTreeMap` for deterministic iteration order — keeps
    /// integration test output stable; the GUI looks rows up by key.
    pub fn read_all_comments(&self) -> SidecarResult<BTreeMap<String, String>> {
        read_all_comments(&self.conn())
    }

    /// Remove the comment row for `signature`. No-op when the row was
    /// already absent.
    pub fn delete_comment(&self, signature: &RuleSignature) -> SidecarResult<()> {
        self.write_comment(signature, "")
    }

    /// Delete every comment whose signature is not in
    /// `active_signatures`. Returns the number of rows removed.
    ///
    /// An EMPTY `active_signatures` therefore deletes everything, and that is
    /// the intended primitive: "the user removed all their rules, clear the
    /// comments too". It is only ever correct with the user standing behind it.
    /// A caller that might be holding a rules list which is merely NOT LOADED
    /// YET must not call this — the GUI's automatic sweep stands down on an
    /// empty model for exactly that reason, and its cold-start call once wiped
    /// a live comment.
    ///
    /// The sweep is bounded by the number of rows actually in `rule_metadata`
    /// (almost always small) so we scan the table fully rather than building a
    /// parameterised `NOT IN (...)` query which has a SQLite parameter-count
    /// cap of 32766.
    pub fn gc_orphans(&self, active_signatures: &[RuleSignature]) -> SidecarResult<usize> {
        let active: HashSet<&str> = active_signatures.iter().map(|s| s.as_str()).collect();
        let mut conn = self.conn_mut();
        // Transaction requires &mut Connection; conn must remain `mut`.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Collect the orphan signatures inside a scope so the
        // statement is dropped before the transaction is committed.
        let mut to_delete = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT rule_signature, COALESCE(edited_sequence, 0)
                 FROM rule_metadata LEFT JOIN comment_versions USING (rule_signature)",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let sig: String = row.get(0)?;
                if !active.contains(sig.as_str()) {
                    to_delete.push((sig, row.get::<_, i64>(1)?));
                }
            }
        }
        let removed = to_delete.len();
        if !to_delete.is_empty() {
            let mut delete_stmt =
                tx.prepare("DELETE FROM rule_metadata WHERE rule_signature = ?1")?;
            let mut restore_source_edit = tx.prepare(
                "UPDATE comment_versions SET edited_sequence = ?2 WHERE rule_signature = ?1",
            )?;
            for (sig, edited_sequence) in &to_delete {
                delete_stmt.execute(params![sig])?;
                // Sweeping the old route after a move fences a stale writer
                // to that key. Only an intervening edit fences the copy.
                restore_source_edit.execute(params![sig, edited_sequence])?;
            }
        }
        prune_comment_history(&tx)?;
        tx.commit()?;
        Ok(removed)
    }
}

fn read_all_comments(conn: &Connection) -> SidecarResult<BTreeMap<String, String>> {
    let mut stmt =
        conn.prepare("SELECT rule_signature, comment FROM rule_metadata WHERE comment != ''")?;
    let comments = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(comments.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SidecarDb;

    fn open_sidecar(tmp: &tempfile::TempDir) -> SidecarResult<SidecarDb> {
        let path = tmp.path().join("sidecar.db");
        SidecarDb::open(&path)
    }

    #[test]
    fn signature_lowercases_match_value_only() {
        let sig =
            RuleSignature::build("zone", "Пример.РФ", "primary").expect("a signature with no pipe");
        assert_eq!(sig.as_str(), "zone|пример.рф|primary");
    }

    #[test]
    fn sanitize_replaces_newlines_with_space() {
        let out = sanitize_comment("line one\r\nline two");
        assert_eq!(out, "line one  line two");
    }

    #[test]
    fn sanitize_strips_control_chars_but_keeps_tab() {
        let out = sanitize_comment("a\x01b\tc\x1fd");
        assert_eq!(out, "ab\tcd");
    }

    /// ASCII is not the only way to end a line. A comment travels here from an
    /// IMPORTED preset — text somebody else wrote — and NEL / LINE SEPARATOR /
    /// PARAGRAPH SEPARATOR break a line in editors and terminals just as `\n`
    /// does, which put the one-line guarantee in the preset author's hands.
    #[test]
    fn sanitize_flattens_unicode_line_terminators() {
        let out = sanitize_comment("one\u{0085}two\u{2028}three\u{2029}four");
        assert_eq!(out, "one two three four");
    }

    /// Bidi controls do not break the line — they make it DISPLAY as something
    /// other than it contains, so a comment can read one way in the rules list
    /// and be another in the file. Dropping them leaves the text itself intact.
    #[test]
    fn sanitize_drops_bidi_overrides_and_keeps_the_text() {
        let out = sanitize_comment("safe\u{202E}txt.exe\u{202C} note");
        assert_eq!(out, "safetxt.exe note");
        // Ordinary right-to-left text is untouched — only the control
        // characters go, never the letters.
        assert_eq!(sanitize_comment("مرحبا note"), "مرحبا note");
    }

    #[test]
    fn sanitize_caps_length() {
        let input = "x".repeat(COMMENT_MAX_LEN + 100);
        let out = sanitize_comment(&input);
        assert_eq!(out.chars().count(), COMMENT_MAX_LEN);
    }

    #[test]
    fn sanitize_trims_trailing_whitespace() {
        assert_eq!(sanitize_comment("hello   "), "hello");
        assert_eq!(sanitize_comment("hello\n   "), "hello");
    }

    #[test]
    fn missing_comment_reads_as_none() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let sig = RuleSignature::build("zone", "ru", "primary").expect("a signature with no pipe");
        assert!(db.read_comment(&sig)?.is_none());
        Ok(())
    }

    #[test]
    fn write_then_read_roundtrip() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let sig = RuleSignature::build("zone", "рф", "primary").expect("a signature with no pipe");
        db.write_comment(&sig, "Россия — зона .рф (xn--p1ai)")?;
        let got = db.read_comment(&sig)?;
        assert_eq!(got.as_deref(), Some("Россия — зона .рф (xn--p1ai)"));
        Ok(())
    }

    #[test]
    fn write_overwrites_previous() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let sig = RuleSignature::build("domain", "example.com", "primary")
            .expect("a signature with no pipe");
        db.write_comment(&sig, "first")?;
        db.write_comment(&sig, "second")?;
        assert_eq!(db.read_comment(&sig)?.as_deref(), Some("second"));
        Ok(())
    }

    #[test]
    fn writing_empty_string_deletes_row() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let sig = RuleSignature::build("domain", "example.com", "primary")
            .expect("a signature with no pipe");
        db.write_comment(&sig, "x")?;
        db.write_comment(&sig, "")?;
        assert!(db.read_comment(&sig)?.is_none());
        Ok(())
    }

    #[test]
    fn explicit_delete_is_idempotent() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let sig = RuleSignature::build("domain", "example.com", "primary")
            .expect("a signature with no pipe");
        // Delete with no row present.
        db.delete_comment(&sig)?;
        // Write then delete then delete again.
        db.write_comment(&sig, "x")?;
        db.delete_comment(&sig)?;
        db.delete_comment(&sig)?;
        assert!(db.read_comment(&sig)?.is_none());
        Ok(())
    }

    #[test]
    fn a_component_carrying_the_delimiter_is_refused() {
        // The components arrive from an RPC payload. A value with a pipe in it
        // would spell a DIFFERENT rule's signature and overwrite that rule's
        // comment, so it is refused rather than joined.
        assert!(RuleSignature::build("domain", "a|b", "primary").is_none());
        assert!(RuleSignature::build("dom|ain", "example.com", "primary").is_none());
        assert!(RuleSignature::build("domain", "example.com", "pri|mary").is_none());
        assert!(RuleSignature::build("", "example.com", "primary").is_none());
        assert!(RuleSignature::build("domain", "", "primary").is_none());
        assert!(RuleSignature::build("domain", "example.com", "primary").is_some());
    }

    #[test]
    fn read_all_returns_every_non_empty_row() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let s1 = RuleSignature::build("zone", "ru", "primary").expect("a signature with no pipe");
        let s2 = RuleSignature::build("domain", "ab.test", "secondary")
            .expect("a signature with no pipe");
        let s3 = RuleSignature::build("zone", "su", "primary").expect("a signature with no pipe");
        db.write_comment(&s1, "ru-comment")?;
        db.write_comment(&s2, "vk-comment")?;
        // s3 written then cleared — should not surface in read_all.
        db.write_comment(&s3, "doomed")?;
        db.write_comment(&s3, "")?;
        let all = db.read_all_comments()?;
        assert_eq!(all.len(), 2);
        assert_eq!(all.get(s1.as_str()).map(String::as_str), Some("ru-comment"));
        assert_eq!(all.get(s2.as_str()).map(String::as_str), Some("vk-comment"));
        assert!(!all.contains_key(s3.as_str()));
        Ok(())
    }

    #[test]
    fn read_all_is_empty_on_fresh_db() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        assert!(db.read_all_comments()?.is_empty());
        Ok(())
    }

    #[test]
    fn gc_orphans_removes_only_unlisted() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let s1 = RuleSignature::build("zone", "ru", "primary").expect("a signature with no pipe");
        let s2 = RuleSignature::build("zone", "рф", "primary").expect("a signature with no pipe");
        let s3 =
            RuleSignature::build("domain", "ab.test", "primary").expect("a signature with no pipe");
        db.write_comment(&s1, "ru")?;
        db.write_comment(&s2, "rf")?;
        db.write_comment(&s3, "vk")?;
        // Keep s1 and s3, drop s2.
        let removed = db.gc_orphans(&[s1.clone(), s3.clone()])?;
        assert_eq!(removed, 1);
        assert!(db.read_comment(&s1)?.is_some());
        assert!(db.read_comment(&s2)?.is_none());
        assert!(db.read_comment(&s3)?.is_some());
        Ok(())
    }

    #[test]
    fn gc_orphans_with_empty_keep_set_clears_all() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let s1 = RuleSignature::build("zone", "ru", "primary").expect("a signature with no pipe");
        let s2 = RuleSignature::build("zone", "рф", "primary").expect("a signature with no pipe");
        db.write_comment(&s1, "a")?;
        db.write_comment(&s2, "b")?;
        let removed = db.gc_orphans(&[])?;
        assert_eq!(removed, 2);
        assert!(db.read_comment(&s1)?.is_none());
        assert!(db.read_comment(&s2)?.is_none());
        Ok(())
    }

    #[test]
    fn gc_orphans_with_no_orphans_returns_zero() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let s1 = RuleSignature::build("zone", "ru", "primary").expect("a signature with no pipe");
        db.write_comment(&s1, "a")?;
        let removed = db.gc_orphans(&[s1])?;
        assert_eq!(removed, 0);
        Ok(())
    }

    #[test]
    fn writing_unicode_persists_through_reopen() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("sidecar.db");
        let sig = RuleSignature::build("zone", "рф", "primary").expect("a signature with no pipe");
        {
            let db = SidecarDb::open(&path)?;
            db.write_comment(&sig, "中国 / 中國 / РФ")?;
        }
        let db = SidecarDb::open(&path)?;
        assert_eq!(db.read_comment(&sig)?.as_deref(), Some("中国 / 中國 / РФ"));
        Ok(())
    }

    #[test]
    fn empty_table_read_returns_none() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let db = open_sidecar(&tmp)?;
        let sig = RuleSignature::build("domain", "absent.example", "secondary")
            .expect("a signature with no pipe");
        assert!(db.read_comment(&sig)?.is_none());
        Ok(())
    }

    #[test]
    fn a_route_move_copies_across_orphan_cleanup_but_not_across_a_user_clear() -> SidecarResult<()>
    {
        let tmp = tempfile::tempdir()?;
        let tray = open_sidecar(&tmp)?;
        let gui = open_sidecar(&tmp)?;
        let key = |value, route| RuleSignature::build("domain", value, route).expect("signature");
        let source = key("same.example", "primary");
        let destination = key("same.example", "secondary");
        let other_source = key("edited.example", "primary");
        let other_destination = key("edited.example", "secondary");
        for signature in [&source, &other_source] {
            gui.write_comment(signature, "original")?;
        }
        let (checkpoint, captured) = tray.begin_comment_edit(true)?;
        gui.write_comment(&other_source, "")?;
        gui.gc_orphans(&[destination.clone(), other_destination.clone()])?;
        let edits = [
            CommentEdit {
                signature: destination.clone(),
                comment: captured[source.as_str()].clone(),
                source: Some(source.clone()),
            },
            CommentEdit {
                signature: other_destination.clone(),
                comment: captured[other_source.as_str()].clone(),
                source: Some(other_source),
            },
            CommentEdit {
                signature: source.clone(),
                comment: "stale".into(),
                source: None,
            },
        ];
        let outcome = tray.commit_comment_edit(&checkpoint, &edits)?;
        assert_eq!(
            outcome,
            CommentCommit {
                changed: 1,
                conflicts: 2
            }
        );
        assert_eq!(gui.read_comment(&destination)?.as_deref(), Some("original"));
        assert_eq!(gui.read_comment(&source)?, None);
        assert_eq!(gui.read_comment(&other_destination)?, None);
        Ok(())
    }

    #[test]
    fn restoring_the_same_text_is_still_a_newer_intent() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let importer = open_sidecar(&tmp)?;
        let editor = open_sidecar(&tmp)?;
        let key = RuleSignature::build("domain", "edited.example", "primary").expect("signature");
        editor.write_comment(&key, "original")?;
        let (old, _) = importer.begin_comment_edit(false)?;
        let (new, _) = editor.begin_comment_edit(false)?;
        editor.write_comment(&key, "temporary")?;
        editor.write_comment(&key, "original")?;
        let stale = [CommentEdit {
            signature: key.clone(),
            comment: "stale".into(),
            source: None,
        }];
        assert_eq!(importer.commit_comment_edit(&old, &stale)?.conflicts, 1);
        assert_eq!(editor.commit_comment_edit(&new, &stale)?.conflicts, 1);
        assert_eq!(editor.read_comment(&key)?.as_deref(), Some("original"));
        Ok(())
    }

    #[test]
    fn later_checkpoint_wins_even_if_it_finishes_last() -> SidecarResult<()> {
        let tmp = tempfile::tempdir()?;
        let older = open_sidecar(&tmp)?;
        let newer = open_sidecar(&tmp)?;
        let key = RuleSignature::build("domain", "edited.example", "primary").expect("signature");
        let (old, _) = older.begin_comment_edit(false)?;
        let (new, _) = newer.begin_comment_edit(false)?;
        let edit = |text: &str| {
            [CommentEdit {
                signature: key.clone(),
                comment: text.into(),
                source: None,
            }]
        };
        assert_eq!(older.commit_comment_edit(&old, &edit("old"))?.changed, 1);
        assert_eq!(newer.commit_comment_edit(&new, &edit("new"))?.changed, 1);
        assert_eq!(older.commit_comment_edit(&old, &edit("old"))?.conflicts, 1);
        assert_eq!(older.read_comment(&key)?.as_deref(), Some("new"));
        Ok(())
    }
}
