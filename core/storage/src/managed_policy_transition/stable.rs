//! A reference for comparing installed policy after a restart. No live
//! authority, guard handle or DNS grant is persisted here.
use super::{
    invalid, sql_error, ManagedPolicyRepository, ManagedPolicySnapshot, ManagedPolicyTransition,
    ManagedPolicyTransitionPhase, ManagedPolicyTransitionRepository, ManagedTransitionManifest,
    ManagedTransitionSubject, MAX_MANIFEST_BYTES,
};
use crate::error::StorageResult;
use rusqlite::{params, types::ValueRef, Connection, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

/// Reuse the bounded journal codec. Identical sides represent a single
/// comparison target and retain no retired user's alternative plan.
pub(super) fn projection(
    manifest: &ManagedTransitionManifest,
    committed: bool,
) -> StorageResult<ManagedTransitionManifest> {
    let subjects = manifest
        .subjects()
        .iter()
        .map(|subject| {
            let target = if committed {
                &subject.proposed_plan
            } else {
                &subject.previous_plan
            };
            ManagedTransitionSubject {
                principal: subject.principal.clone(),
                previous_plan: target.clone(),
                proposed_plan: target.clone(),
            }
        })
        .collect();
    ManagedTransitionManifest::new(manifest.format().to_owned(), subjects)
}

// Integrity and correlation only. The checksum cannot authenticate an OS
// observation or confer permission to release an enforcement barrier.
fn digest(snapshot: &ManagedPolicySnapshot, bytes: &[u8]) -> StorageResult<[u8; 32]> {
    let owner = snapshot
        .effective_owner()
        .ok_or_else(|| invalid("no active managed owner"))?;
    let owner = owner.as_stored().as_bytes();
    let mut hash = Sha256::new();
    hash.update(b"NRR-managed-restart-plan-v1");
    hash.update(snapshot.revision().to_be_bytes());
    hash.update((owner.len() as u64).to_be_bytes());
    hash.update(owner);
    hash.update(bytes);
    Ok(hash.finalize().into())
}

impl ManagedPolicyTransition {
    /// Old pending journals predate the size check at preparation. Recheck
    /// the target while the hold is still in force, before native release.
    pub fn validate_restart_capacity(&self) -> StorageResult<()> {
        let (target, committed) = match self.phase {
            ManagedPolicyTransitionPhase::Committed => (&self.proposed, true),
            ManagedPolicyTransitionPhase::Restored => (&self.previous, false),
            _ => return Err(invalid("managed restart target is not reconciled")),
        };
        if target.enabled() {
            self.require_guard_binding()?.require_platform_context()?;
            let manifest = self
                .manifest
                .as_ref()
                .ok_or_else(|| invalid("missing managed manifest"))?;
            projection(manifest, committed)?;
        }
        Ok(())
    }
}

pub(super) fn persist(conn: &Connection, attempt: &ManagedPolicyTransition) -> StorageResult<()> {
    let committed = attempt.phase == ManagedPolicyTransitionPhase::Committed;
    let target = if committed {
        &attempt.proposed
    } else {
        &attempt.previous
    };
    let (bytes, checksum) =
        if target.enabled() && attempt.require_guard_binding()?.platform_context.is_some() {
            let manifest = attempt
                .manifest
                .as_ref()
                .ok_or_else(|| invalid("missing managed manifest"))?;
            let bytes = projection(manifest, committed)?.encode();
            let checksum = digest(target, &bytes)?;
            (Some(bytes), Some(checksum))
        } else {
            (None, None)
        };
    if conn.execute(
        "UPDATE managed_policy_configuration SET stable_manifest = ?1, stable_hash = ?2 WHERE id = 1",
        params![bytes, checksum.as_ref().map(|value| value.as_slice())],
    ).map_err(sql_error)? != 1 {
        return Err(invalid("managed restart plan could not be recorded"));
    }
    Ok(())
}

impl ManagedPolicyTransitionRepository<'_> {
    /// Pin the exact enabled generation while a short, synchronous restore runs.
    /// The callback must not re-enter this connection or start another writer.
    pub fn with_stable_restart_pin<T>(
        &self,
        expected: &ManagedPolicySnapshot,
        manifest: &ManagedTransitionManifest,
        restore: impl FnOnce() -> T,
    ) -> StorageResult<T> {
        if !expected.enabled() {
            return Err(invalid("managed restart target does not match"));
        }
        let tx = self.begin_write()?;
        if Self::read_stable_manifest(&tx, expected)?.as_ref() != Some(manifest) {
            return Err(invalid("managed restart target does not match"));
        }
        let result = restore();
        if tx.is_autocommit()
            || Self::read_stable_manifest(&tx, expected)?.as_ref() != Some(manifest)
        {
            return Err(invalid("managed restart target changed during restore"));
        }
        // The pin never persists writes, including accidental writes by the callback.
        tx.rollback().map_err(sql_error)?;
        Ok(result)
    }

    /// Return the comparison target for this exact stable pointer. A legacy
    /// installation can lack a plan. Never synthesize one from current settings.
    pub fn stable_manifest(
        &self,
        expected: &ManagedPolicySnapshot,
    ) -> StorageResult<Option<ManagedTransitionManifest>> {
        let tx = Transaction::new_unchecked(self.conn, TransactionBehavior::Deferred)
            .map_err(sql_error)?;
        let manifest = Self::read_stable_manifest(&tx, expected)?;
        tx.commit().map_err(sql_error)?;
        Ok(manifest)
    }

    fn read_stable_manifest(
        conn: &Connection,
        expected: &ManagedPolicySnapshot,
    ) -> StorageResult<Option<ManagedTransitionManifest>> {
        if Self::read(conn)?.is_some() || ManagedPolicyRepository::new(conn).get()? != *expected {
            return Err(invalid(
                "managed policy is no longer stable at the requested revision",
            ));
        }
        let mut stmt = conn.prepare(
            "SELECT stable_manifest, stable_hash FROM managed_policy_configuration WHERE id = 1"
        ).map_err(sql_error)?;
        let mut rows = stmt.query([]).map_err(sql_error)?;
        let row = rows
            .next()
            .map_err(sql_error)?
            .ok_or_else(|| invalid("missing managed configuration"))?;
        match (
            row.get_ref(0).map_err(sql_error)?,
            row.get_ref(1).map_err(sql_error)?,
        ) {
            (ValueRef::Null, ValueRef::Null) => Ok(None),
            (ValueRef::Blob(bytes), ValueRef::Blob(checksum))
                if bytes.len() <= MAX_MANIFEST_BYTES
                    && checksum.len() == 32
                    && digest(expected, bytes)?.as_slice() == checksum =>
            {
                let manifest = ManagedTransitionManifest::decode(bytes)?;
                if manifest
                    .subjects()
                    .iter()
                    .any(|subject| subject.previous_plan != subject.proposed_plan)
                {
                    return Err(invalid("ambiguous managed restart plan"));
                }
                Ok(Some(manifest))
            }
            _ => Err(invalid("invalid or stale managed restart plan")),
        }
    }
}
