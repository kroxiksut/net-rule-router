//! Bounded, lossless review of all active rule books for the administrative client.

use nrr_shared::ipc_payloads::{CtlActiveRules, CtlActiveRulesIdentity};
use nrr_shared::rules_json::{CanonicalRulesJsonV1, RULES_JSON_SCHEMA_VERSION};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

const MAX_PRINCIPALS: usize = 256;
const MAX_RULE_BYTES: usize = 1024 * 1024;

/// Return no review if any active book cannot be read and represented in full.
pub(crate) fn read_ctl_active_rules(conn: &Connection) -> Option<CtlActiveRules> {
    let mut statement = conn
        .prepare(
            "SELECT principal, revision_id, content_hash,
                    CASE WHEN length(CAST(rules_json AS BLOB)) <= ?1 THEN rules_json ELSE NULL END
             FROM revisions WHERE status = 'active' ORDER BY principal LIMIT ?2",
        )
        .ok()?;
    let rows = statement
        .query_map(
            rusqlite::params![MAX_RULE_BYTES as i64, (MAX_PRINCIPALS + 1) as i64],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .ok()?;
    let mut result = CtlActiveRules::new();
    let mut bytes = 0usize;
    for row in rows {
        let (principal, revision, hash, raw) = row.ok()?;
        let raw = raw?;
        bytes = bytes.checked_add(raw.len())?;
        if result.len() >= MAX_PRINCIPALS
            || principal.len() > 512
            || revision.len() > 128
            || hash.len() > 128
            || bytes > MAX_RULE_BYTES
        {
            return None;
        }
        let actual_hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
        if !actual_hash.eq_ignore_ascii_case(&hash) {
            return None;
        }
        let original: serde_json::Value = serde_json::from_str(&raw).ok()?;
        let rules: CanonicalRulesJsonV1 = serde_json::from_str(&raw).ok()?;
        if rules.schema_version == 0
            || rules.schema_version > RULES_JSON_SCHEMA_VERSION
            || rules
                .primary
                .iter()
                .chain(&rules.secondary)
                .any(|rule| rule.is_unrecognized())
            || serde_json::to_value(&rules).ok().as_ref() != Some(&original)
        {
            return None;
        }
        if result
            .insert(
                principal,
                CtlActiveRulesIdentity {
                    revision,
                    hash,
                    rules,
                },
            )
            .is_some()
        {
            return None;
        }
    }
    Some(result)
}
