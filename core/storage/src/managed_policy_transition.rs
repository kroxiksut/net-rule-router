//! Durable state of a managed policy transition. The service must hold its
//! protection guard and verify the actual platform at each reported phase.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::error::{StorageError, StorageResult};
use crate::managed_policy::ManagedPolicyRepository;

mod manifest;
mod stable;
pub use manifest::{
    ManagedTransitionManifest, ManagedTransitionSubject, MAX_MANIFEST_BYTES, MAX_SUBJECTS,
};

/// Exercise the production decoder from the separate fuzz workspace.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_managed_transition_manifest(bytes: &[u8]) {
    let _ = ManagedTransitionManifest::decode(bytes);
    let _ = ManagedGuardBinding::decode(bytes);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedPolicyTransitionPhase {
    Prepared,
    Guarded,
    Applying,
    Verified,
    Committed,
    Restored,
}

impl ManagedPolicyTransitionPhase {
    fn slug(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Guarded => "guarded",
            Self::Applying => "applying",
            Self::Verified => "verified",
            Self::Committed => "committed",
            Self::Restored => "restored",
        }
    }

    fn parse(value: &str) -> StorageResult<Self> {
        match value {
            "prepared" => Ok(Self::Prepared),
            "guarded" => Ok(Self::Guarded),
            "applying" => Ok(Self::Applying),
            "verified" => Ok(Self::Verified),
            "committed" => Ok(Self::Committed),
            "restored" => Ok(Self::Restored),
            _ => Err(invalid("unknown transition phase")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedPolicyTransition {
    pub id: i64,
    pub administrator: UserPrincipal,
    pub previous: ManagedPolicySnapshot,
    pub proposed: ManagedPolicySnapshot,
    /// Absent only for a transition written before manifest support. Such an
    /// attempt cannot be replayed automatically.
    pub manifest: Option<ManagedTransitionManifest>,
    guard_binding: Option<ManagedGuardBinding>,
    pub phase: ManagedPolicyTransitionPhase,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl ManagedPolicyTransition {
    /// Obtain the durable identity before any platform operation. Legacy
    /// pending attempts have no such identity and require manual recovery.
    pub fn require_guard_binding(&self) -> StorageResult<&ManagedGuardBinding> {
        self.guard_binding
            .as_ref()
            .ok_or_else(|| invalid("transition has no durable guard binding"))
    }
}

/// Persisted identity for correlating a guard to its attempt. This value is
/// neither secret nor evidence of platform ownership or permission to release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedGuardBinding {
    nonce: [u8; 32],
    platform_context: Option<[u8; 32]>,
}

impl ManagedGuardBinding {
    pub const VERSION: u8 = 2;
    const LEGACY_VERSION: u8 = 1;

    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    /// A versioned platform fingerprint captured before the attempt was
    /// journaled. It is correlation evidence, never authority to release.
    pub fn require_platform_context(&self) -> StorageResult<&[u8; 32]> {
        self.platform_context
            .as_ref()
            .ok_or_else(|| invalid("legacy guard has no platform context"))
    }

    fn generate(platform_context: Option<[u8; 32]>) -> StorageResult<Self> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| invalid(&format!("OS guard identity generation failed: {error}")))?;
        Self::from_parts(nonce, platform_context)
    }

    fn from_parts(nonce: [u8; 32], platform_context: Option<[u8; 32]>) -> StorageResult<Self> {
        if nonce == [0; 32] || platform_context == Some([0; 32]) {
            return Err(invalid("invalid zero guard identity or context"));
        }
        Ok(Self {
            nonce,
            platform_context,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(65);
        bytes.push(if self.platform_context.is_some() {
            Self::VERSION
        } else {
            Self::LEGACY_VERSION
        });
        bytes.extend_from_slice(self.nonce());
        if let Some(context) = self.platform_context {
            bytes.extend_from_slice(&context);
        }
        bytes
    }

    // Schema v95 constrains guard_binding to 33 bytes. The context is stored
    // separately, while encode() binds both parts into the manifest digest.
    fn encode_identity(&self) -> [u8; 33] {
        let mut bytes = [Self::LEGACY_VERSION; 33];
        bytes[1..].copy_from_slice(self.nonce());
        bytes
    }

    fn decode(bytes: &[u8]) -> StorageResult<Self> {
        let (version, payload) = bytes
            .split_first()
            .ok_or_else(|| invalid("empty guard binding"))?;
        if *version != Self::LEGACY_VERSION || payload.len() != 32 {
            return Err(invalid("unknown guard binding version or length"));
        }
        Self::from_parts(
            payload
                .try_into()
                .map_err(|_| invalid("invalid guard identity length"))?,
            None,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeginManagedPolicyTransition {
    Prepared(Box<ManagedPolicyTransition>),
    Busy,
    StalePolicy,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagedPolicyRecoveryState {
    Stable(ManagedPolicySnapshot),
    RestorePrevious(ManagedPolicyTransition),
    ReconcileCommitted(ManagedPolicyTransition),
}

pub struct ManagedPolicyTransitionRepository<'c> {
    conn: &'c Connection,
}

impl<'c> ManagedPolicyTransitionRepository<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self { conn }
    }

    /// The caller must hold this IMMEDIATE transaction through the very last
    /// cleanup operation, including a worker that outlives its timeout.
    /// A disabled draft is independent. A pending attempt or even a leftover
    /// restart plan prevents destructive cleanup.
    pub fn independent_for_cleanup(tx: &Transaction<'_>) -> StorageResult<bool> {
        let current = ManagedPolicyRepository::new(tx).get()?;
        if current.enabled() {
            return Ok(false);
        }
        let pending: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM managed_policy_transition)",
                [],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        Ok(!pending && Self::no_restart_data(tx)?)
    }

    fn no_restart_data(tx: &Transaction<'_>) -> StorageResult<bool> {
        tx.query_row(
            "SELECT stable_manifest IS NULL AND stable_hash IS NULL
             FROM managed_policy_configuration WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .map_err(sql_error)
    }

    /// Begin an audited change authorized by the service. Until publication,
    /// the ordinary configuration repository keeps serving the previous mode.
    pub fn prepare(
        &self,
        administrator: &UserPrincipal,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        manifest: &ManagedTransitionManifest,
        now_ms: i64,
    ) -> StorageResult<BeginManagedPolicyTransition> {
        self.prepare_with_binding(administrator, expected, next, manifest, None, now_ms)
    }

    /// Prepare a transition bound to the platform context captured before
    /// journaling. New service transitions must use this entry point.
    pub fn prepare_bound(
        &self,
        administrator: &UserPrincipal,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        manifest: &ManagedTransitionManifest,
        platform_context: [u8; 32],
        now_ms: i64,
    ) -> StorageResult<BeginManagedPolicyTransition> {
        if platform_context == [0; 32] {
            return Err(invalid("invalid zero guard context"));
        }
        self.prepare_with_binding(
            administrator,
            expected,
            next,
            manifest,
            Some(platform_context),
            now_ms,
        )
    }

    fn prepare_with_binding(
        &self,
        administrator: &UserPrincipal,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        manifest: &ManagedTransitionManifest,
        platform_context: Option<[u8; 32]>,
        now_ms: i64,
    ) -> StorageResult<BeginManagedPolicyTransition> {
        validate_time(now_ms)?;
        if !administrator.has_valid_os_user_key() {
            return Err(invalid("administrator identity is invalid"));
        }
        let tx = self.begin_write()?;
        if let Some(record) = Self::read(&tx)? {
            Self::verify_pointer(&tx, &record)?;
            return Ok(BeginManagedPolicyTransition::Busy);
        }
        let current = ManagedPolicyRepository::new(&tx).get()?;
        if &current != expected {
            return Ok(BeginManagedPolicyTransition::StalePolicy);
        }
        if current.configuration() == next {
            return Ok(BeginManagedPolicyTransition::Unchanged);
        }
        let previous_revision =
            i64::try_from(current.revision()).map_err(|_| invalid("invalid committed revision"))?;
        if previous_revision == i64::MAX {
            return Err(invalid("managed policy revision exhausted"));
        }
        let proposed = ManagedPolicySnapshot::new(next.clone(), current.revision() + 1);
        // Check both possible targets before preparing the journal. A plan
        // that cannot fit the restart record must never enter application.
        if platform_context.is_some() {
            if current.enabled() {
                stable::projection(manifest, false)?;
            }
            if proposed.enabled() {
                stable::projection(manifest, true)?;
            }
        }
        let manifest_bytes = manifest.encode();
        let guard_binding = ManagedGuardBinding::generate(platform_context)?;
        tx.execute(
            "INSERT INTO managed_policy_transition (
                singleton, administrator_principal, previous_enabled, previous_owner,
                previous_revision, next_enabled, next_owner, phase, created_at, updated_at,
                manifest, guard_binding, guard_context
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 'prepared', ?7, ?7, ?8, ?9, ?10)",
            params![
                administrator.as_stored(),
                current.enabled(),
                current.selected_owner().map(UserPrincipal::as_stored),
                previous_revision,
                next.enabled(),
                next.selected_owner().map(UserPrincipal::as_stored),
                now_ms,
                manifest_bytes,
                guard_binding.encode_identity().as_slice(),
                platform_context.as_ref().map(|context| context.as_slice()),
            ],
        )
        .map_err(sql_error)?;
        // Bind the checksum to the allocated attempt ID in the same transaction.
        // A payload from an earlier attempt must never validate for this one.
        let id = tx.last_insert_rowid();
        let manifest_hash = bind_digest(
            manifest_digest(id, &manifest_bytes, administrator, &current, &proposed),
            Some(&guard_binding),
        );
        let changed = tx
            .execute(
                "UPDATE managed_policy_transition SET manifest_hash = ?2 WHERE id = ?1",
                params![id, manifest_hash.as_slice()],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(invalid(
                "prepared manifest could not be bound to the attempt",
            ));
        }
        let record = Self::read(&tx)?.ok_or_else(|| invalid("prepared transition missing"))?;
        tx.commit().map_err(sql_error)?;
        Ok(BeginManagedPolicyTransition::Prepared(Box::new(record)))
    }

    /// The caller attests that the transition's protection guard is in force.
    pub fn mark_guarded(&self, id: i64, now_ms: i64) -> StorageResult<bool> {
        self.advance(
            id,
            ManagedPolicyTransitionPhase::Prepared,
            ManagedPolicyTransitionPhase::Guarded,
            now_ms,
        )
    }

    pub fn begin_apply(&self, id: i64, now_ms: i64) -> StorageResult<bool> {
        self.advance(
            id,
            ManagedPolicyTransitionPhase::Guarded,
            ManagedPolicyTransitionPhase::Applying,
            now_ms,
        )
    }

    /// The service verifies all affected subjects, routes and DNS before
    /// recording this phase; the journal only validates the state transition.
    pub fn mark_verified(&self, id: i64, now_ms: i64) -> StorageResult<bool> {
        self.advance(
            id,
            ManagedPolicyTransitionPhase::Applying,
            ManagedPolicyTransitionPhase::Verified,
            now_ms,
        )
    }

    /// The proposed configuration is available to an explicitly identified
    /// protected apply pass. Only a live guard permits its use; a persisted
    /// phase found after restart is no proof of that guard.
    pub fn staged_view(&self, id: i64) -> StorageResult<Option<ManagedPolicySnapshot>> {
        let tx = Transaction::new_unchecked(self.conn, TransactionBehavior::Deferred)
            .map_err(sql_error)?;
        let result = match Self::read_for(&tx, id)? {
            Some(record)
                if matches!(
                    record.phase,
                    ManagedPolicyTransitionPhase::Guarded
                        | ManagedPolicyTransitionPhase::Applying
                        | ManagedPolicyTransitionPhase::Verified
                ) =>
            {
                Some(record.proposed)
            }
            _ => None,
        };
        tx.commit().map_err(sql_error)?;
        Ok(result)
    }

    /// Publish the verified configuration and commit the journal in one
    /// transaction. A service failure cannot make these disagree.
    pub fn commit(&self, id: i64, now_ms: i64) -> StorageResult<bool> {
        validate_time(now_ms)?;
        let tx = self.begin_write()?;
        let Some(record) = Self::read_for(&tx, id)? else {
            return Ok(false);
        };
        if record.phase != ManagedPolicyTransitionPhase::Verified {
            return Ok(false);
        }
        let time = now_ms.max(record.updated_at_ms);
        if !ManagedPolicyRepository::new(&tx).compare_and_set_committed(
            &record.previous,
            record.proposed.configuration(),
            time,
        )? {
            return Err(invalid("committed pointer changed during publication"));
        }
        Self::write_phase(&tx, &record, ManagedPolicyTransitionPhase::Committed, time)?;
        tx.commit().map_err(sql_error)?;
        Ok(true)
    }

    /// The service attests that the old effective policies were restored and
    /// verified under its guard. A committed transition cannot be rolled back
    /// by an old attempt; changing its configuration requires a new attempt.
    pub fn mark_restored(&self, id: i64, now_ms: i64) -> StorageResult<bool> {
        validate_time(now_ms)?;
        let tx = self.begin_write()?;
        let Some(record) = Self::read_for(&tx, id)? else {
            return Ok(false);
        };
        if matches!(
            record.phase,
            ManagedPolicyTransitionPhase::Committed | ManagedPolicyTransitionPhase::Restored
        ) {
            return Ok(false);
        }
        Self::write_phase(&tx, &record, ManagedPolicyTransitionPhase::Restored, now_ms)?;
        tx.commit().map_err(sql_error)?;
        Ok(true)
    }

    /// Retire the reconciled attempt after the service safely releases its
    /// protection guard. A crash before retirement leaves a recoverable row.
    pub fn finish(&self, id: i64) -> StorageResult<bool> {
        let tx = self.begin_write()?;
        let Some(record) = Self::read_for(&tx, id)? else {
            return Ok(false);
        };
        if !matches!(
            record.phase,
            ManagedPolicyTransitionPhase::Committed | ManagedPolicyTransitionPhase::Restored
        ) {
            return Ok(false);
        }
        record.require_guard_binding()?;
        stable::persist(&tx, &record)?;
        let changed = tx
            .execute("DELETE FROM managed_policy_transition WHERE id = ?1", [id])
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(invalid("transition could not be retired"));
        }
        tx.commit().map_err(sql_error)?;
        Ok(true)
    }

    /// Startup must re-establish and verify the policy selected by the durable
    /// pointer before releasing any guard. The journal cannot override it.
    pub fn recovery_state(&self) -> StorageResult<ManagedPolicyRecoveryState> {
        let tx = Transaction::new_unchecked(self.conn, TransactionBehavior::Deferred)
            .map_err(sql_error)?;
        let state = match Self::read(&tx)? {
            Some(record) => {
                Self::verify_pointer(&tx, &record)?;
                if record.phase == ManagedPolicyTransitionPhase::Committed {
                    ManagedPolicyRecoveryState::ReconcileCommitted(record)
                } else {
                    ManagedPolicyRecoveryState::RestorePrevious(record)
                }
            }
            None => {
                let current = ManagedPolicyRepository::new(&tx).get()?;
                if !current.enabled() && !Self::no_restart_data(&tx)? {
                    return Err(invalid(
                        "disabled managed policy retains unexpected restart data",
                    ));
                }
                ManagedPolicyRecoveryState::Stable(current)
            }
        };
        tx.commit().map_err(sql_error)?;
        Ok(state)
    }

    fn begin_write(&self) -> StorageResult<Transaction<'c>> {
        Transaction::new_unchecked(self.conn, TransactionBehavior::Immediate).map_err(sql_error)
    }

    fn advance(
        &self,
        id: i64,
        from: ManagedPolicyTransitionPhase,
        to: ManagedPolicyTransitionPhase,
        now_ms: i64,
    ) -> StorageResult<bool> {
        validate_time(now_ms)?;
        let tx = self.begin_write()?;
        let Some(record) = Self::read_for(&tx, id)? else {
            return Ok(false);
        };
        if record.phase != from {
            return Ok(false);
        }
        Self::write_phase(&tx, &record, to, now_ms)?;
        tx.commit().map_err(sql_error)?;
        Ok(true)
    }

    fn write_phase(
        conn: &Connection,
        record: &ManagedPolicyTransition,
        next: ManagedPolicyTransitionPhase,
        now_ms: i64,
    ) -> StorageResult<()> {
        let changed = conn.execute(
            "UPDATE managed_policy_transition SET phase = ?2, updated_at = ?3 WHERE id = ?1 AND phase = ?4",
            params![record.id, next.slug(), now_ms.max(record.updated_at_ms), record.phase.slug()],
        ).map_err(sql_error)?;
        if changed != 1 {
            return Err(invalid("transition phase changed"));
        }
        Ok(())
    }

    fn read_for(conn: &Connection, id: i64) -> StorageResult<Option<ManagedPolicyTransition>> {
        let record = Self::read(conn)?;
        if let Some(record) = record.as_ref() {
            Self::verify_pointer(conn, record)?;
            if record.manifest.is_none() {
                return Err(invalid("transition has no pinned manifest"));
            }
        }
        Ok(record.filter(|record| record.id == id))
    }

    fn verify_pointer(conn: &Connection, record: &ManagedPolicyTransition) -> StorageResult<()> {
        let committed = ManagedPolicyRepository::new(conn).get()?;
        let expected = if record.phase == ManagedPolicyTransitionPhase::Committed {
            &record.proposed
        } else {
            &record.previous
        };
        if &committed != expected {
            return Err(invalid("transition journal and committed pointer disagree"));
        }
        Ok(())
    }

    fn read(conn: &Connection) -> StorageResult<Option<ManagedPolicyTransition>> {
        let mut stmt = conn
            .prepare(
                "SELECT id, singleton, administrator_principal, previous_enabled, previous_owner,
                previous_revision, next_enabled, next_owner, phase, created_at, updated_at,
                manifest, manifest_hash, guard_binding, guard_context
             FROM managed_policy_transition LIMIT 2",
            )
            .map_err(sql_error)?;
        let mut rows = stmt.query([]).map_err(sql_error)?;
        let Some(row) = rows.next().map_err(sql_error)? else {
            return Ok(None);
        };
        let id: i64 = row.get(0).map_err(sql_error)?;
        let singleton: i64 = row.get(1).map_err(sql_error)?;
        let administrator =
            UserPrincipal::from_stored(&row.get::<_, String>(2).map_err(sql_error)?)
                .map_err(|_| invalid("invalid administrator identity"))?;
        if id <= 0 || singleton != 1 || !administrator.has_valid_os_user_key() {
            return Err(invalid("invalid transition identity"));
        }
        let previous = read_configuration(
            row.get(3).map_err(sql_error)?,
            row.get(4).map_err(sql_error)?,
        )?;
        let previous_revision: i64 = row.get(5).map_err(sql_error)?;
        let next_revision = previous_revision
            .checked_add(1)
            .filter(|_| previous_revision >= 0)
            .ok_or_else(|| invalid("invalid transition revision"))?;
        let proposed = read_configuration(
            row.get(6).map_err(sql_error)?,
            row.get(7).map_err(sql_error)?,
        )?;
        if proposed == previous {
            return Err(invalid("transition has no configuration change"));
        }
        let phase =
            ManagedPolicyTransitionPhase::parse(&row.get::<_, String>(8).map_err(sql_error)?)?;
        let created_at_ms: i64 = row.get(9).map_err(sql_error)?;
        let updated_at_ms: i64 = row.get(10).map_err(sql_error)?;
        let previous = ManagedPolicySnapshot::new(previous, previous_revision as u64);
        let proposed = ManagedPolicySnapshot::new(proposed, next_revision as u64);
        let guard_binding = match row.get_ref(13).map_err(sql_error)? {
            rusqlite::types::ValueRef::Null => None,
            rusqlite::types::ValueRef::Blob(bytes) if bytes.len() == 33 => {
                Some(ManagedGuardBinding::decode(bytes)?)
            }
            _ => return Err(invalid("invalid guard binding storage")),
        };
        let guard_binding = match (guard_binding, row.get_ref(14).map_err(sql_error)?) {
            (binding, rusqlite::types::ValueRef::Null) => binding,
            (Some(binding), rusqlite::types::ValueRef::Blob(bytes))
                if binding.platform_context.is_none() =>
            {
                let context = bytes
                    .try_into()
                    .map_err(|_| invalid("invalid guard context length"))?;
                Some(ManagedGuardBinding::from_parts(
                    binding.nonce,
                    Some(context),
                )?)
            }
            _ => return Err(invalid("invalid guard context storage")),
        };
        let manifest = match (
            row.get_ref(11).map_err(sql_error)?,
            row.get_ref(12).map_err(sql_error)?,
        ) {
            (rusqlite::types::ValueRef::Null, rusqlite::types::ValueRef::Null)
                if guard_binding.is_none() =>
            {
                None
            }
            (rusqlite::types::ValueRef::Blob(bytes), rusqlite::types::ValueRef::Blob(hash))
                if bytes.len() <= MAX_MANIFEST_BYTES && hash.len() == 32 =>
            {
                let digest = bind_digest(
                    manifest_digest(id, bytes, &administrator, &previous, &proposed),
                    guard_binding.as_ref(),
                );
                if digest.as_slice() != hash {
                    return Err(invalid("transition manifest does not match its journal"));
                }
                Some(ManagedTransitionManifest::decode(bytes)?)
            }
            _ => return Err(invalid("invalid transition manifest storage")),
        };
        if created_at_ms < 0
            || updated_at_ms < created_at_ms
            || rows.next().map_err(sql_error)?.is_some()
        {
            return Err(invalid("inconsistent transition journal"));
        }
        Ok(Some(ManagedPolicyTransition {
            id,
            administrator,
            previous,
            proposed,
            manifest,
            guard_binding,
            phase,
            created_at_ms,
            updated_at_ms,
        }))
    }
}

fn bind_digest(legacy: [u8; 32], binding: Option<&ManagedGuardBinding>) -> [u8; 32] {
    let Some(binding) = binding else {
        return legacy;
    };
    let mut hash = Sha256::new();
    hash.update(b"NRR-managed-transition-manifest-v2");
    hash.update(legacy);
    hash.update(binding.encode());
    hash.finalize().into()
}

/// Detect a damaged or mismatched journal payload. This checksum is bound to
/// the journal identities and revisions; it is not an authentication key.
fn manifest_digest(
    id: i64,
    bytes: &[u8],
    administrator: &UserPrincipal,
    previous: &ManagedPolicySnapshot,
    proposed: &ManagedPolicySnapshot,
) -> [u8; 32] {
    fn field(hash: &mut Sha256, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    let mut hash = Sha256::new();
    hash.update(b"NRR-managed-transition-manifest-v1");
    hash.update(id.to_be_bytes());
    field(&mut hash, administrator.as_stored().as_bytes());
    for snapshot in [previous, proposed] {
        hash.update(snapshot.revision().to_be_bytes());
        hash.update([u8::from(snapshot.enabled())]);
        field(
            &mut hash,
            snapshot
                .selected_owner()
                .map_or("", UserPrincipal::as_stored)
                .as_bytes(),
        );
    }
    field(&mut hash, bytes);
    hash.finalize().into()
}

fn validate_time(now_ms: i64) -> StorageResult<()> {
    if now_ms < 0 {
        Err(invalid("invalid transition time"))
    } else {
        Ok(())
    }
}

fn read_configuration(
    enabled: i64,
    owner: Option<String>,
) -> StorageResult<ManagedPolicyConfiguration> {
    let enabled = match enabled {
        0 => false,
        1 => true,
        _ => return Err(invalid("invalid transition mode")),
    };
    let owner = owner
        .as_deref()
        .map(UserPrincipal::from_stored)
        .transpose()
        .map_err(|_| invalid("invalid transition owner"))?;
    ManagedPolicyConfiguration::new(enabled, owner)
        .map_err(|_| invalid("invalid transition configuration"))
}

fn invalid(message: &str) -> StorageError {
    StorageError::Internal(format!("managed policy transition: {message}"))
}

fn sql_error(error: rusqlite::Error) -> StorageError {
    invalid(&error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{open_connection, SqliteMigrationRunner};
    use crate::repository::MigrationRunner;

    fn migrated() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().expect("directory");
        let runner = SqliteMigrationRunner::for_state_db(
            open_connection(&dir.path().join("state.db")).expect("DB"),
        );
        runner.run_pending_migrations().expect("migrate");
        (dir, runner.into_connection())
    }

    fn enabled(uid: u32) -> ManagedPolicyConfiguration {
        ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(uid)))
            .expect("owner")
    }

    fn manifest() -> ManagedTransitionManifest {
        ManagedTransitionManifest::new(
            "test-v1".into(),
            vec![ManagedTransitionSubject {
                principal: UserPrincipal::from_linux_uid(1001),
                previous_plan: vec![1],
                proposed_plan: vec![2],
            }],
        )
        .expect("manifest")
    }

    fn stable_restart_target(
        conn: &Connection,
    ) -> (ManagedPolicySnapshot, ManagedTransitionManifest) {
        let journal = ManagedPolicyTransitionRepository::new(conn);
        let before = ManagedPolicyRepository::new(conn).get().expect("before");
        let BeginManagedPolicyTransition::Prepared(record) = journal
            .prepare_bound(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &enabled(1001),
                &manifest(),
                [7; 32],
                10,
            )
            .expect("prepare")
        else {
            panic!("expected prepared transition")
        };
        assert!(journal.mark_guarded(record.id, 11).expect("guard"));
        assert!(journal.begin_apply(record.id, 12).expect("apply"));
        assert!(journal.mark_verified(record.id, 13).expect("verify"));
        assert!(journal.commit(record.id, 14).expect("commit"));
        assert!(journal.finish(record.id).expect("retire"));
        let pinned = journal
            .stable_manifest(&record.proposed)
            .expect("stable read")
            .expect("retained plan");
        (record.proposed, pinned)
    }

    #[test]
    fn managed_restart_pin_blocks_other_writers_until_restore_returns() {
        let (dir, conn) = migrated();
        let (expected, pinned) = stable_restart_target(&conn);
        let other = open_connection(&dir.path().join("state.db")).expect("second connection");
        other
            .busy_timeout(std::time::Duration::ZERO)
            .expect("no wait");
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let blocked = journal
            .with_stable_restart_pin(&expected, &pinned, || {
                matches!(
                    Transaction::new_unchecked(&other, TransactionBehavior::Immediate),
                    Err(rusqlite::Error::SqliteFailure(error, _))
                        if error.code == rusqlite::ErrorCode::DatabaseBusy
                )
            })
            .expect("stable restart");
        assert!(
            blocked,
            "another connection can replace the pinned generation"
        );
        Transaction::new_unchecked(&other, TransactionBehavior::Immediate)
            .expect("writer resumes after restore")
            .rollback()
            .expect("rollback");
    }

    #[test]
    fn managed_restart_pin_rejects_disabled_stale_pending_and_different_plans() {
        use std::cell::Cell;

        let (_dir, conn) = migrated();
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let before = ManagedPolicyRepository::new(&conn).get().expect("before");
        let called = Cell::new(false);
        let restore = || called.set(true);
        assert!(journal
            .with_stable_restart_pin(&before, &manifest(), restore)
            .is_err());
        let (expected, pinned) = stable_restart_target(&conn);
        assert!(journal
            .with_stable_restart_pin(&before, &pinned, restore)
            .is_err());
        assert!(journal
            .with_stable_restart_pin(&expected, &manifest(), restore)
            .is_err());
        let BeginManagedPolicyTransition::Prepared(_) = journal
            .prepare_bound(
                &UserPrincipal::from_linux_uid(0),
                &expected,
                &enabled(1002),
                &manifest(),
                [8; 32],
                15,
            )
            .expect("prepare another transition")
        else {
            panic!("expected pending transition")
        };
        assert!(journal
            .with_stable_restart_pin(&expected, &pinned, restore)
            .is_err());
        assert!(!called.get(), "invalid target must never be restored");
    }

    #[test]
    fn corrupted_manifest_cannot_be_replayed_or_advanced() {
        let (_dir, conn) = migrated();
        let record = prepared(&conn, &enabled(1001));
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let mut bytes = manifest().encode();
        let last = bytes.last_mut().expect("nonempty manifest");
        *last ^= 1;
        conn.execute(
            "UPDATE managed_policy_transition SET manifest = ?1",
            [bytes],
        )
        .expect("simulate damaged payload");
        assert!(journal.recovery_state().is_err());
        assert!(journal.mark_guarded(record.id, 11).is_err());
    }

    #[test]
    fn manifest_from_an_earlier_attempt_cannot_be_reused() {
        let (_dir, conn) = migrated();
        let first = prepared(&conn, &enabled(1001));
        let (bytes, hash): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT manifest, manifest_hash FROM managed_policy_transition WHERE id = ?1",
                [first.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("first manifest");
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        assert!(journal.mark_restored(first.id, 11).expect("restore"));
        assert!(journal.finish(first.id).expect("retire"));
        let second = prepared(&conn, &enabled(1001));
        assert!(second.id > first.id);
        conn.execute(
            "UPDATE managed_policy_transition SET manifest = ?1, manifest_hash = ?2 WHERE id = ?3",
            params![bytes, hash, second.id],
        )
        .expect("simulate stale manifest");
        assert!(journal.recovery_state().is_err());
    }

    #[test]
    fn prepared_binding_is_fresh_and_cannot_be_swapped_between_attempts() {
        let (_dir, conn) = migrated();
        let binding = |id| {
            conn.query_row(
                "SELECT guard_binding FROM managed_policy_transition WHERE id = ?1",
                [id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .expect("durable binding")
        };
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let first = prepared(&conn, &enabled(1001));
        let first_binding = binding(first.id);
        assert_eq!(first_binding.len(), 33);
        assert_eq!(first_binding[0], 1);
        assert_eq!(
            first
                .require_guard_binding()
                .expect("prepared identity")
                .nonce(),
            &first_binding[1..],
        );
        assert!(journal.mark_restored(first.id, 11).expect("restore"));
        assert!(journal.finish(first.id).expect("retire"));

        let second = prepared(&conn, &enabled(1001));
        assert_ne!(binding(second.id), first_binding);
        conn.execute(
            "UPDATE managed_policy_transition SET guard_binding = ?1 WHERE id = ?2",
            params![first_binding, second.id],
        )
        .expect("simulate stale binding");
        assert!(journal.recovery_state().is_err());
    }

    #[test]
    fn a_bound_context_is_persisted_and_covered_by_the_journal_digest() {
        let (_dir, conn) = migrated();
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let previous = ManagedPolicyRepository::new(&conn).get().expect("current");
        let administrator = UserPrincipal::from_linux_uid(0);
        assert!(journal
            .prepare_bound(
                &administrator,
                &previous,
                &enabled(1001),
                &manifest(),
                [0; 32],
                10
            )
            .is_err());
        let BeginManagedPolicyTransition::Prepared(record) = journal
            .prepare_bound(
                &administrator,
                &previous,
                &enabled(1001),
                &manifest(),
                [7; 32],
                10,
            )
            .expect("prepare bound")
        else {
            panic!("expected prepared transition");
        };
        assert_eq!(
            record
                .require_guard_binding()
                .expect("binding")
                .require_platform_context()
                .expect("context"),
            &[7; 32]
        );
        let mut bytes: Vec<u8> = conn
            .query_row(
                "SELECT guard_context FROM managed_policy_transition WHERE id = ?1",
                [record.id],
                |row| row.get(0),
            )
            .expect("context bytes");
        assert_eq!(bytes.len(), 32);
        bytes[31] ^= 1;
        conn.execute(
            "UPDATE managed_policy_transition SET guard_context = ?1 WHERE id = ?2",
            params![bytes, record.id],
        )
        .expect("simulate changed context");
        assert!(journal.recovery_state().is_err());
    }

    #[test]
    fn migrating_v94_keeps_a_pending_manifest_without_a_release_binding() {
        use crate::migration::STATE_MIGRATIONS;

        let mut conn = Connection::open_in_memory().expect("legacy state DB");
        let before_binding = STATE_MIGRATIONS.partition_point(|migration| migration.version < 95);
        nrr_sqlite_support::migrate(&mut conn, &STATE_MIGRATIONS[..before_binding])
            .expect("install v94");
        let previous = ManagedPolicyRepository::new(&conn)
            .get()
            .expect("commit pointer");
        let proposed = ManagedPolicySnapshot::new(enabled(1001), previous.revision() + 1);
        let administrator = UserPrincipal::from_linux_uid(0);
        let bytes = manifest().encode();
        let hash = manifest_digest(1, &bytes, &administrator, &previous, &proposed);
        conn.execute(
            "INSERT INTO managed_policy_transition (
                id, singleton, administrator_principal, previous_enabled, previous_owner,
                previous_revision, next_enabled, next_owner, phase, created_at, updated_at,
                manifest, manifest_hash
             ) VALUES (1, 1, ?1, 0, NULL, 0, 1, ?2, 'restored', 10, 11, ?3, ?4)",
            params![
                administrator.as_stored(),
                UserPrincipal::from_linux_uid(1001).as_stored(),
                bytes,
                hash.as_slice(),
            ],
        )
        .expect("persist previously restored v94 attempt");

        let migrated =
            nrr_sqlite_support::migrate(&mut conn, STATE_MIGRATIONS).expect("upgrade state schema");
        assert_eq!(migrated.from_version, 94);
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let ManagedPolicyRecoveryState::RestorePrevious(record) =
            journal.recovery_state().expect("legacy pending record")
        else {
            panic!("legacy attempt disappeared");
        };
        assert_eq!(record.manifest, Some(manifest()));
        assert!(record.require_guard_binding().is_err());
        assert!(journal.finish(record.id).is_err());
    }

    #[test]
    fn a_binding_removed_or_with_an_unknown_version_is_a_recovery_error() {
        for invalid_binding in [None, Some(vec![2u8; 33])] {
            let (_dir, conn) = migrated();
            let record = prepared(&conn, &enabled(1001));
            conn.execute(
                "UPDATE managed_policy_transition SET guard_binding = ?1 WHERE id = ?2",
                params![invalid_binding, record.id],
            )
            .expect("simulate damaged binding");
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            assert!(journal.recovery_state().is_err());
            assert!(journal.mark_guarded(record.id, 11).is_err());
        }
    }

    #[test]
    fn a_legacy_manifest_can_be_read_but_must_not_retire_the_attempt() {
        let (_dir, conn) = migrated();
        let record = prepared(&conn, &enabled(1001));
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        assert!(journal.mark_restored(record.id, 11).expect("restore"));
        let bytes = record.manifest.as_ref().expect("manifest").encode();
        let old_hash = manifest_digest(
            record.id,
            &bytes,
            &record.administrator,
            &record.previous,
            &record.proposed,
        );
        conn.execute(
            "UPDATE managed_policy_transition SET guard_binding = NULL, manifest_hash = ?1 WHERE id = ?2",
            params![old_hash.as_slice(), record.id],
        )
        .expect("restore legacy row shape");
        assert!(matches!(
            journal
                .recovery_state()
                .expect("legacy record remains readable"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
        assert!(journal.finish(record.id).is_err());
        assert!(matches!(
            journal
                .recovery_state()
                .expect("legacy record was retained"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
    }

    fn prepared(conn: &Connection, next: &ManagedPolicyConfiguration) -> ManagedPolicyTransition {
        let current = ManagedPolicyRepository::new(conn)
            .get()
            .expect("committed config");
        let BeginManagedPolicyTransition::Prepared(record) =
            ManagedPolicyTransitionRepository::new(conn)
                .prepare(
                    &UserPrincipal::from_linux_uid(0),
                    &current,
                    next,
                    &manifest(),
                    10,
                )
                .expect("stage")
        else {
            panic!("a new attempt");
        };
        *record
    }

    #[test]
    fn repeated_restore_does_not_rewrite_the_recorded_completion_time() {
        let (_dir, conn) = migrated();
        let record = prepared(&conn, &enabled(1001));
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        assert!(journal.mark_restored(record.id, 20).expect("first restore"));
        assert!(!journal
            .mark_restored(record.id, 30)
            .expect("replayed restore"));
        let ManagedPolicyRecoveryState::RestorePrevious(restored) =
            journal.recovery_state().expect("read restored attempt")
        else {
            panic!("restored attempt must remain pending retirement");
        };
        assert_eq!(restored.updated_at_ms, 20);
    }

    #[test]
    fn managed_transition_before_publication_recovers_previous_configuration() {
        let (dir, conn) = migrated();
        let record = prepared(&conn, &enabled(1001));
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        assert_eq!(journal.staged_view(record.id).expect("read"), None);
        assert!(!journal
            .mark_verified(record.id, 11)
            .expect("must apply first"));
        assert!(!journal.commit(record.id, 11).expect("must verify first"));
        assert!(!journal.finish(record.id).expect("unfinished attempt"));

        let other_conn = open_connection(&dir.path().join("state.db")).expect("another connection");
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&other_conn)
                .prepare(
                    &UserPrincipal::from_linux_uid(0),
                    &record.previous,
                    &enabled(1002),
                    &manifest(),
                    11,
                )
                .expect("concurrent attempt"),
            BeginManagedPolicyTransition::Busy
        );
        assert!(ManagedPolicyRepository::new(&other_conn)
            .compare_and_set(&record.previous, &enabled(1002), 11)
            .is_err());
        assert!(journal
            .mark_guarded(record.id, 5)
            .expect("guard acknowledgment despite clock jump"));
        assert_eq!(
            journal
                .staged_view(record.id)
                .expect("protected staged view"),
            Some(record.proposed.clone())
        );
        assert_eq!(
            ManagedPolicyRepository::new(&conn)
                .get()
                .expect("committed view"),
            record.previous
        );
        assert!(journal.begin_apply(record.id, 12).expect("apply"));
        drop(other_conn);
        drop(conn);

        let conn = open_connection(&dir.path().join("state.db")).expect("restart");
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let ManagedPolicyRecoveryState::RestorePrevious(pending) =
            journal.recovery_state().expect("recover")
        else {
            panic!("restore old configuration after incomplete application");
        };
        assert_eq!(pending.id, record.id);
        assert_eq!(pending.previous, record.previous);
        assert_eq!(pending.phase, ManagedPolicyTransitionPhase::Applying);
        assert!(!journal.finish(record.id).expect("still unverified"));
        assert!(journal
            .mark_restored(record.id, 13)
            .expect("verified restore"));
        assert!(journal.finish(record.id).expect("retire"));
        assert_eq!(
            journal.recovery_state().expect("stable"),
            ManagedPolicyRecoveryState::Stable(record.previous.clone())
        );

        let next = prepared(&conn, &enabled(1002));
        assert!(next.id > record.id);
        assert!(!journal.mark_guarded(record.id, 14).expect("stale attempt"));
        assert_eq!(journal.staged_view(next.id).expect("still prepared"), None);
    }

    #[test]
    fn managed_disabled_with_restart_residue_is_not_safe_for_independent_startup() {
        let (_dir, conn) = migrated();
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        for residue in [
            "UPDATE managed_policy_configuration SET stable_hash = zeroblob(32)",
            "UPDATE managed_policy_configuration SET stable_manifest = x'01', stable_hash = NULL",
        ] {
            conn.execute(residue, [])
                .expect("simulate stale restart data");
            let tx =
                Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).expect("reserve");
            assert!(
                !ManagedPolicyTransitionRepository::independent_for_cleanup(&tx).expect("cleanup")
            );
            drop(tx);
            assert!(
                journal.recovery_state().is_err(),
                "independent startup would discard retained protection"
            );
        }
    }

    #[test]
    fn managed_stable_upgrade_preserves_owner_without_inventing_a_restart_plan() {
        use crate::migration::STATE_MIGRATIONS;
        let mut conn = Connection::open_in_memory().expect("legacy");
        let old = STATE_MIGRATIONS
            .iter()
            .position(|m| m.name == "retain_managed_policy_restart_plan")
            .expect("migration");
        nrr_sqlite_support::migrate(&mut conn, &STATE_MIGRATIONS[..old]).expect("legacy schema");
        let owner = UserPrincipal::from_linux_uid(1001);
        conn.execute("UPDATE managed_policy_configuration SET enabled=1, owner_principal=?1, revision=9 WHERE id=1", [owner.as_stored()]).expect("legacy policy");
        let before = ManagedPolicyRepository::new(&conn).get().expect("before");
        nrr_sqlite_support::migrate(&mut conn, STATE_MIGRATIONS).expect("upgrade");
        let after = ManagedPolicyRepository::new(&conn).get().expect("after");
        assert_eq!(before, after);
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&conn)
                .stable_manifest(&after)
                .expect("legacy"),
            None
        );
    }

    #[test]
    fn managed_stable_restart_keeps_only_the_selected_plan_after_retirement() {
        let (dir, conn) = migrated();
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let before = ManagedPolicyRepository::new(&conn).get().expect("before");
        let BeginManagedPolicyTransition::Prepared(record) = journal
            .prepare_bound(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &enabled(1001),
                &manifest(),
                [7; 32],
                10,
            )
            .expect("prepare")
        else {
            panic!("expected prepared transition")
        };
        assert!(journal.mark_guarded(record.id, 11).expect("guard"));
        assert!(journal.begin_apply(record.id, 12).expect("apply"));
        assert!(journal.mark_verified(record.id, 13).expect("verify"));
        assert!(journal.commit(record.id, 14).expect("commit"));
        assert!(journal.finish(record.id).expect("retire"));
        drop(conn);
        let reopened = open_connection(&dir.path().join("state.db")).expect("reopen");
        let journal = ManagedPolicyTransitionRepository::new(&reopened);
        assert!(journal.stable_manifest(&before).is_err());
        let pinned = journal
            .stable_manifest(&record.proposed)
            .expect("read restart plan")
            .expect("retirement discarded the only pinned plan needed on restart");
        assert_eq!(pinned.subjects().len(), 1);
        assert_eq!(pinned.subjects()[0].previous_plan, vec![2]);
        assert_eq!(pinned.subjects()[0].proposed_plan, vec![2]);
        reopened
            .execute(
                "UPDATE managed_policy_configuration SET revision=revision+1",
                [],
            )
            .expect("next revision");
        let advanced = ManagedPolicyRepository::new(&reopened)
            .get()
            .expect("advanced");
        assert!(
            journal.stable_manifest(&advanced).is_err(),
            "old plan replayed at a new revision"
        );
        reopened
            .execute(
                "UPDATE managed_policy_configuration SET revision=revision-1",
                [],
            )
            .expect("reset revision");
        reopened
            .execute(
                "UPDATE managed_policy_configuration SET stable_hash = zeroblob(32)",
                [],
            )
            .expect("damage checksum");
        assert!(journal.stable_manifest(&record.proposed).is_err());
    }

    #[test]
    fn managed_stable_rollback_is_atomic_and_disable_discards_the_restart_plan() {
        let (_dir, conn) = migrated();
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        let prepare = |next: &ManagedPolicyConfiguration| {
            let current = ManagedPolicyRepository::new(&conn).get().expect("current");
            let BeginManagedPolicyTransition::Prepared(record) = journal
                .prepare_bound(
                    &UserPrincipal::from_linux_uid(0),
                    &current,
                    next,
                    &manifest(),
                    [8; 32],
                    10,
                )
                .expect("prepare")
            else {
                panic!("expected a new transition")
            };
            assert!(journal.stable_manifest(&current).is_err());
            record
        };
        let commit = |id| {
            assert!(journal.mark_guarded(id, 11).expect("guard"));
            assert!(journal.begin_apply(id, 12).expect("apply"));
            assert!(journal.mark_verified(id, 13).expect("verify"));
            assert!(journal.commit(id, 14).expect("commit"));
        };
        let record = prepare(&enabled(1001));
        commit(record.id);
        assert!(journal.finish(record.id).expect("retire"));
        let transfer = prepare(&enabled(1002));
        assert!(journal.mark_restored(transfer.id, 12).expect("restore"));
        conn.execute_batch("CREATE TRIGGER refuse_retire BEFORE DELETE ON managed_policy_transition BEGIN SELECT RAISE(ABORT, 'busy'); END;").expect("fault");
        assert!(journal.finish(transfer.id).is_err());
        assert!(matches!(
            journal.recovery_state().expect("pending"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
        let pending_bytes: Vec<u8> = conn
            .query_row(
                "SELECT stable_manifest FROM managed_policy_configuration WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .expect("old plan");
        assert_eq!(
            ManagedTransitionManifest::decode(&pending_bytes)
                .expect("old plan")
                .subjects()[0]
                .proposed_plan,
            vec![2]
        );
        conn.execute_batch("DROP TRIGGER refuse_retire")
            .expect("resume");
        assert!(journal.finish(transfer.id).expect("retire restored"));
        let restored = journal
            .stable_manifest(&record.proposed)
            .expect("read")
            .expect("restored plan");
        assert_eq!(restored.subjects()[0].proposed_plan, vec![1]);
        assert_eq!(restored.subjects()[0].previous_plan, vec![1]);
        let disabled = prepare(&ManagedPolicyConfiguration::new(false, None).expect("off"));
        commit(disabled.id);
        assert!(journal.finish(disabled.id).expect("retire disabled"));
        assert_eq!(
            journal
                .stable_manifest(&disabled.proposed)
                .expect("no residual plan"),
            None
        );
    }

    #[test]
    fn managed_transition_publication_rolls_back_both_writes_on_failure() {
        let (dir, conn) = migrated();
        let record = prepared(&conn, &enabled(1001));
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        assert!(journal.mark_guarded(record.id, 11).expect("guard"));
        assert!(journal.begin_apply(record.id, 12).expect("apply"));
        assert!(journal.mark_verified(record.id, 13).expect("verify"));
        conn.execute_batch("CREATE TRIGGER refuse_journal_commit BEFORE UPDATE OF phase ON managed_policy_transition
            WHEN NEW.phase = 'committed' BEGIN SELECT RAISE(ABORT, 'journal write refused'); END;")
            .expect("inject write failure");
        assert!(journal.commit(record.id, 14).is_err());
        assert_eq!(
            ManagedPolicyRepository::new(&conn)
                .get()
                .expect("rollback pointer"),
            record.previous
        );
        assert!(
            matches!(journal.recovery_state().expect("recover"), ManagedPolicyRecoveryState::RestorePrevious(pending) if pending.phase == ManagedPolicyTransitionPhase::Verified)
        );
        conn.execute_batch("DROP TRIGGER refuse_journal_commit")
            .expect("recover storage");
        assert!(journal
            .commit(record.id, 15)
            .expect("retry verified publication"));
        drop(conn);

        let conn = open_connection(&dir.path().join("state.db")).expect("restart after commit");
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        assert_eq!(
            ManagedPolicyRepository::new(&conn)
                .get()
                .expect("published"),
            record.proposed
        );
        let ManagedPolicyRecoveryState::ReconcileCommitted(committed) =
            journal.recovery_state().expect("recover")
        else {
            panic!("the new committed mode must be reconciled");
        };
        assert_eq!(committed.id, record.id);
        assert!(!journal
            .mark_restored(record.id, 16)
            .expect("cannot revert a committed attempt"));
        assert!(journal
            .finish(record.id)
            .expect("retire after reconciliation"));
        assert_eq!(
            journal.recovery_state().expect("stable"),
            ManagedPolicyRecoveryState::Stable(record.proposed)
        );
    }

    #[test]
    fn managed_transition_inconsistent_pointer_is_recovery_error() {
        let (_dir, conn) = migrated();
        let record = prepared(&conn, &enabled(1001));
        let journal = ManagedPolicyTransitionRepository::new(&conn);
        conn.execute(
            "UPDATE managed_policy_configuration SET revision = revision + 1",
            [],
        )
        .expect("simulate inconsistency");
        assert!(journal.recovery_state().is_err());
        assert!(journal.staged_view(record.id).is_err());
        assert!(journal.mark_guarded(record.id, 11).is_err());
        assert!(journal.finish(record.id).is_err());
    }
}
