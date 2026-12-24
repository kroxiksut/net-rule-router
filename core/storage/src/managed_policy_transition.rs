//! Durable state of a managed policy transition. The service must hold its
//! protection guard and verify the actual platform at each reported phase.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{params, Connection, Transaction, TransactionBehavior};

use crate::error::{StorageError, StorageResult};
use crate::managed_policy::ManagedPolicyRepository;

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
    pub phase: ManagedPolicyTransitionPhase,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeginManagedPolicyTransition {
    Prepared(ManagedPolicyTransition),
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

    /// Begin an audited change authorized by the service. Until publication,
    /// the ordinary configuration repository keeps serving the previous mode.
    pub fn prepare(
        &self,
        administrator: &UserPrincipal,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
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
        tx.execute(
            "INSERT INTO managed_policy_transition (
                singleton, administrator_principal, previous_enabled, previous_owner,
                previous_revision, next_enabled, next_owner, phase, created_at, updated_at
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 'prepared', ?7, ?7)",
            params![
                administrator.as_stored(),
                current.enabled(),
                current.selected_owner().map(UserPrincipal::as_stored),
                previous_revision,
                next.enabled(),
                next.selected_owner().map(UserPrincipal::as_stored),
                now_ms
            ],
        )
        .map_err(sql_error)?;
        let record = Self::read(&tx)?.ok_or_else(|| invalid("prepared transition missing"))?;
        tx.commit().map_err(sql_error)?;
        Ok(BeginManagedPolicyTransition::Prepared(record))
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
            None => ManagedPolicyRecoveryState::Stable(ManagedPolicyRepository::new(&tx).get()?),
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
                previous_revision, next_enabled, next_owner, phase, created_at, updated_at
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
        if created_at_ms < 0
            || updated_at_ms < created_at_ms
            || rows.next().map_err(sql_error)?.is_some()
        {
            return Err(invalid("inconsistent transition journal"));
        }
        Ok(Some(ManagedPolicyTransition {
            id,
            administrator,
            previous: ManagedPolicySnapshot::new(previous, previous_revision as u64),
            proposed: ManagedPolicySnapshot::new(proposed, next_revision as u64),
            phase,
            created_at_ms,
            updated_at_ms,
        }))
    }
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

    fn prepared(conn: &Connection, next: &ManagedPolicyConfiguration) -> ManagedPolicyTransition {
        let current = ManagedPolicyRepository::new(conn)
            .get()
            .expect("committed config");
        let BeginManagedPolicyTransition::Prepared(record) =
            ManagedPolicyTransitionRepository::new(conn)
                .prepare(&UserPrincipal::from_linux_uid(0), &current, next, 10)
                .expect("stage")
        else {
            panic!("a new attempt");
        };
        record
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
