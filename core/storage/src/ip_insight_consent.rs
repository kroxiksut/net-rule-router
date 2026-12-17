//! Per-user choices of explicitly supported IP insight sources.
//! This storage does not authorize or perform network requests.
use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{StorageError, StorageResult};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceConsent {
    pub revision: Option<String>,
    pub allowed: bool,
}

pub struct SourceConsentRepository<'a> {
    conn: &'a Connection,
}

fn validate<'a>(principal: &'a UserPrincipal, provider: &str) -> StorageResult<&'a str> {
    if principal.is_baseline() || principal.as_stored().is_empty() || provider != "ip2location.io" {
        return Err(StorageError::Internal(
            "invalid consent subject or source".into(),
        ));
    }
    Ok(principal.as_stored())
}

impl<'a> SourceConsentRepository<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn load(&self, principal: &UserPrincipal, provider: &str) -> StorageResult<SourceConsent> {
        let sid = validate(principal, provider)?;
        let row: Option<(String, i64)> = self.conn.query_row(
            "SELECT revision, allowed FROM ip_insight_source_consents WHERE sid = ?1 AND provider = ?2",
            params![sid, provider], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(|_| StorageError::Internal("consent read failed".into()))?;
        match row {
            None => Ok(SourceConsent {
                revision: None,
                allowed: false,
            }),
            Some((revision, allowed))
                if valid_revision(&revision) && (allowed == 0 || allowed == 1) =>
            {
                Ok(SourceConsent {
                    revision: Some(revision),
                    allowed: allowed == 1,
                })
            }
            _ => Err(StorageError::Internal("invalid stored consent".into())),
        }
    }

    /// Create only a denied choice. Return false when a choice already exists;
    /// a stale editor must reload instead of adopting another client's revision.
    pub fn prepare(
        &self,
        principal: &UserPrincipal,
        provider: &str,
        revision: &str,
    ) -> StorageResult<bool> {
        let sid = validate(principal, provider)?;
        if !valid_revision(revision) {
            return Err(StorageError::Internal("invalid consent revision".into()));
        }
        let changed = self.conn.execute("INSERT OR IGNORE INTO ip_insight_source_consents (sid, provider, revision, allowed) VALUES (?1, ?2, ?3, 0)", params![sid, provider, revision]).map_err(|_| StorageError::Internal("consent preparation failed".into()))?;
        Ok(changed == 1)
    }

    /// Atomic CAS. Revocations are retained as tombstones so old revisions
    /// cannot authorize a later choice after a revoke/regrant cycle.
    pub fn replace(
        &self,
        principal: &UserPrincipal,
        provider: &str,
        expected: &str,
        next: &str,
        allowed: bool,
    ) -> StorageResult<bool> {
        let sid = validate(principal, provider)?;
        if !valid_revision(next) || !valid_revision(expected) || expected == next {
            return Err(StorageError::Internal("invalid consent revision".into()));
        }
        let changed = self.conn.execute("UPDATE ip_insight_source_consents SET revision = ?1, allowed = ?2 WHERE sid = ?3 AND provider = ?4 AND revision = ?5", params![next, allowed, sid, provider, expected]).map_err(|_| StorageError::Internal("consent write failed".into()))?;
        Ok(changed == 1)
    }
}

fn valid_revision(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
