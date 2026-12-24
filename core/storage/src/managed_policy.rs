//! Machine-wide managed-policy configuration in the service state database.
//! Administrative authorization, account verification and transition audit
//! are the responsibility of the trusted caller.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{params, Connection, Transaction, TransactionBehavior};

use crate::error::{StorageError, StorageResult};

pub struct ManagedPolicyRepository<'c> {
    conn: &'c Connection,
}

impl<'c> ManagedPolicyRepository<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self { conn }
    }

    /// The singleton must exist after migration. Missing or invalid state is
    /// an error; callers must preserve their applicable protection posture.
    pub fn get(&self) -> StorageResult<ManagedPolicySnapshot> {
        let (enabled, owner, revision): (i64, Option<String>, i64) = self.conn.query_row(
            "SELECT enabled, owner_principal, revision FROM managed_policy_configuration WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).map_err(|e| StorageError::Internal(format!("managed policy get: {e}")))?;
        let enabled = match enabled {
            0 => false,
            1 => true,
            _ => return Err(StorageError::Internal("invalid managed policy mode".into())),
        };
        let owner = owner
            .as_deref()
            .map(UserPrincipal::from_stored)
            .transpose()
            .map_err(|_| StorageError::Internal("invalid managed policy owner".into()))?;
        let configuration = ManagedPolicyConfiguration::new(enabled, owner).map_err(|_| {
            StorageError::Internal("inconsistent managed policy configuration".into())
        })?;
        let revision = u64::try_from(revision)
            .map_err(|_| StorageError::Internal("invalid managed policy revision".into()))?;
        Ok(ManagedPolicySnapshot::new(configuration, revision))
    }

    /// Atomically change the mode and selected owner together. The trusted
    /// caller supplies the previously observed state for comparison. `false`
    /// means a valid configuration no longer matches it. An absent singleton
    /// is an error, and is never recreated by a write.
    pub fn compare_and_set(
        &self,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        now_ms: i64,
    ) -> StorageResult<bool> {
        let tx = Transaction::new_unchecked(self.conn, TransactionBehavior::Immediate).map_err(
            |error| StorageError::Internal(format!("managed policy transaction: {error}")),
        )?;
        let pending: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM managed_policy_transition)",
                [],
                |row| row.get(0),
            )
            .map_err(|error| {
                StorageError::Internal(format!("managed policy transition: {error}"))
            })?;
        if pending {
            return Err(StorageError::Internal(
                "a managed policy transition must be reconciled before another configuration write"
                    .into(),
            ));
        }
        let changed =
            ManagedPolicyRepository::new(&tx).compare_and_set_committed(expected, next, now_ms)?;
        tx.commit().map_err(|error| {
            StorageError::Internal(format!("managed policy transaction: {error}"))
        })?;
        Ok(changed)
    }

    /// The transition repository calls this only within its checked publish
    /// transaction, while the journal still excludes other configuration writes.
    pub(crate) fn compare_and_set_committed(
        &self,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        now_ms: i64,
    ) -> StorageResult<bool> {
        let expected_revision = i64::try_from(expected.revision()).map_err(|_| {
            StorageError::Internal("invalid expected managed policy revision".into())
        })?;
        let changed = self
            .conn
            .execute(
                "UPDATE managed_policy_configuration
             SET enabled = ?4, owner_principal = ?5, updated_at = ?6, revision = revision + 1
             WHERE id = 1 AND enabled = ?1 AND owner_principal IS ?2 AND revision = ?3",
                params![
                    expected.enabled(),
                    expected.selected_owner().map(UserPrincipal::as_stored),
                    expected_revision,
                    next.enabled(),
                    next.selected_owner().map(UserPrincipal::as_stored),
                    now_ms,
                ],
            )
            .map_err(|e| StorageError::Internal(format!("managed policy update: {e}")))?;
        if changed == 0 {
            self.get()?;
            return Ok(false);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{open_connection, SqliteMigrationRunner};
    use crate::repository::MigrationRunner;

    fn migrated() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().expect("temp dir");
        let conn = open_connection(&dir.path().join("state.db")).expect("open");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate");
        (dir, runner.into_connection())
    }

    fn configuration(enabled: bool, sid: &str) -> ManagedPolicyConfiguration {
        let owner = UserPrincipal::from_windows_sid(sid).expect("principal");
        ManagedPolicyConfiguration::new(enabled, Some(owner)).expect("configuration")
    }

    #[test]
    fn managed_policy_stale_administrator_write_cannot_replace_the_new_owner() {
        let (dir, conn) = migrated();
        let initial_config = ManagedPolicyConfiguration::default();
        let selected_a = configuration(false, "S-1-5-21-11-22-33-1001");
        let enabled_a = configuration(true, "S-1-5-21-11-22-33-1001");
        let enabled_b = configuration(true, "S-1-5-21-11-22-33-1002");
        let disabled_b = configuration(false, "S-1-5-21-11-22-33-1002");
        let repo = ManagedPolicyRepository::new(&conn);
        let initial = repo.get().expect("initial");
        assert_eq!(initial.configuration(), &initial_config);
        assert_eq!(initial.revision(), 0);
        assert!(repo
            .compare_and_set(&initial, &selected_a, 1)
            .expect("select"));
        let selected = repo.get().expect("selected");
        assert_eq!(selected.configuration(), &selected_a);
        assert!(repo
            .compare_and_set(&selected, &enabled_a, 2)
            .expect("enable"));
        let enabled = repo.get().expect("enabled");
        let other_conn = open_connection(&dir.path().join("state.db")).expect("second connection");
        let other = ManagedPolicyRepository::new(&other_conn);
        assert!(other
            .compare_and_set(&enabled, &enabled_b, 3)
            .expect("transfer"));
        assert!(!repo
            .compare_and_set(&enabled, &initial_config, 4)
            .expect("stale disable"));
        let transferred = repo.get().expect("owner survives");
        assert_eq!(transferred.configuration(), &enabled_b);
        assert!(repo
            .compare_and_set(&transferred, &disabled_b, 5)
            .expect("disable"));
        drop(other_conn);
        drop(conn);
        let conn = open_connection(&dir.path().join("state.db")).expect("reopen");
        let repo = ManagedPolicyRepository::new(&conn);
        let reopened = repo.get().expect("disabled survives reopen");
        assert_eq!(reopened.configuration(), &disabled_b);
        assert_eq!(reopened.revision(), 4);
    }

    #[test]
    fn managed_policy_a_stale_confirmation_survives_no_aba_transition() {
        let (_dir, conn) = migrated();
        let repo = ManagedPolicyRepository::new(&conn);
        let stale = repo.get().expect("initial confirmation");
        let enabled_a = configuration(true, "S-1-5-21-11-22-33-1001");
        let enabled_b = configuration(true, "S-1-5-21-11-22-33-1002");
        assert!(repo.compare_and_set(&stale, &enabled_a, 1).expect("enable"));
        let observed = repo.get().expect("observe change");
        assert!(repo
            .compare_and_set(&observed, &ManagedPolicyConfiguration::default(), 2)
            .expect("disable"));
        assert!(!repo
            .compare_and_set(&stale, &enabled_b, 3)
            .expect("old confirmation"));
        let current = repo.get().expect("current confirmation");
        assert_eq!(current.configuration(), stale.configuration());
        assert_eq!(current.revision(), 2);
        assert!(repo
            .compare_and_set(&current, &enabled_b, 4)
            .expect("fresh confirmation"));
    }

    #[test]
    fn managed_policy_missing_or_damaged_singleton_is_an_error_not_independent_mode() {
        let (_dir, conn) = migrated();
        let repo = ManagedPolicyRepository::new(&conn);
        let initial = repo.get().expect("initial");
        conn.execute("PRAGMA ignore_check_constraints = ON", [])
            .expect("simulate damaged data");
        for update in [
            "UPDATE managed_policy_configuration SET enabled = 1, owner_principal = NULL",
            "UPDATE managed_policy_configuration SET enabled = 2, owner_principal = NULL",
            "UPDATE managed_policy_configuration SET enabled = 1, owner_principal = 'invalid'",
            "UPDATE managed_policy_configuration SET enabled = 0, owner_principal = '__baseline__'",
            "UPDATE managed_policy_configuration SET enabled = 0, owner_principal = NULL, revision = -1",
            "DELETE FROM managed_policy_configuration",
        ] {
            conn.execute(update, []).expect("damage state");
            assert!(repo.get().is_err());
            assert!(repo.compare_and_set(&initial, initial.configuration(), 1).is_err());
        }
    }

    #[test]
    fn managed_policy_revision_overflow_cannot_discard_the_old_configuration() {
        let (_dir, conn) = migrated();
        conn.execute(
            "UPDATE managed_policy_configuration SET revision = 9223372036854775807",
            [],
        )
        .expect("maximum stored revision");
        let repo = ManagedPolicyRepository::new(&conn);
        let maximum = repo.get().expect("read maximum");
        let next = configuration(true, "S-1-5-21-11-22-33-1001");
        assert!(repo.compare_and_set(&maximum, &next, 1).is_err());
        let out_of_range = ManagedPolicySnapshot::new(maximum.configuration().clone(), u64::MAX);
        assert!(repo.compare_and_set(&out_of_range, &next, 1).is_err());
        assert_eq!(repo.get().expect("old state survives"), maximum);
    }

    #[test]
    fn pending_managed_transition_cannot_be_bypassed_by_direct_configuration_write() {
        let (_dir, conn) = migrated();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS managed_policy_transition (
                id INTEGER PRIMARY KEY AUTOINCREMENT, singleton INTEGER NOT NULL UNIQUE,
                administrator_principal TEXT NOT NULL,
                previous_enabled INTEGER NOT NULL, previous_owner TEXT,
                previous_revision INTEGER NOT NULL, next_enabled INTEGER NOT NULL,
                next_owner TEXT, phase TEXT NOT NULL, created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );
             INSERT INTO managed_policy_transition (
                singleton, administrator_principal, previous_enabled, previous_owner, previous_revision,
                next_enabled, next_owner, phase, created_at, updated_at
             ) VALUES (1, 'unix:uid:0', 0, NULL, 0, 1, 'unix:uid:1001', 'applying', 1, 1);",
        ).expect("simulate a durable pending transition");
        let repository = ManagedPolicyRepository::new(&conn);
        let current = repository.get().expect("committed config");
        let next = configuration(true, "S-1-5-21-1-2-3-1002");
        assert!(repository.compare_and_set(&current, &next, 2).is_err());
        assert_eq!(repository.get().expect("unchanged commit"), current);
    }
}
