//! Coordinates durable managed-policy attempts. The platform port must keep
//! protection in force until an explicit, successful release, including when
//! an operation fails or the service stops. A journal phase is never proof
//! that the platform is protected.

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use nrr_storage::managed_policy_transition::{
    BeginManagedPolicyTransition, ManagedPolicyRecoveryState, ManagedPolicyTransition,
    ManagedPolicyTransitionPhase, ManagedPolicyTransitionRepository,
};
use rusqlite::Connection;

/// Service-owned policy operations. Implementations must verify the live
/// platform state for the supplied snapshot, and must never release protection
/// on error or when the Rust handle is dropped.
pub trait ManagedTransitionPort {
    fn hold(&mut self, attempt: &ManagedPolicyTransition) -> Result<(), String>;
    fn apply(&mut self, snapshot: &ManagedPolicySnapshot) -> Result<(), String>;
    fn verify(&mut self, snapshot: &ManagedPolicySnapshot) -> Result<(), String>;
    fn release(&mut self, attempt: &ManagedPolicyTransition) -> Result<(), String>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransitionError {
    Journal(String),
    JournalChanged,
    Platform { step: &'static str, detail: String },
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransitionOutcome {
    Applied,
    Recovered,
    Stable,
    Busy,
    StalePolicy,
    Unchanged,
}

/// The service must serialize calls with other policy writers. Only an
/// authenticated administrator's already-validated request may call change.
pub struct ManagedTransitionCoordinator<'a, P> {
    conn: &'a Connection,
    port: &'a mut P,
}

impl<'a, P: ManagedTransitionPort> ManagedTransitionCoordinator<'a, P> {
    pub fn new(conn: &'a Connection, port: &'a mut P) -> Self {
        Self { conn, port }
    }

    pub fn change(
        &mut self,
        administrator: &UserPrincipal,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        now_ms: i64,
    ) -> Result<TransitionOutcome, TransitionError> {
        let journal = ManagedPolicyTransitionRepository::new(self.conn);
        let attempt = match journal
            .prepare(administrator, expected, next, now_ms)
            .map_err(journal_error)?
        {
            BeginManagedPolicyTransition::Prepared(attempt) => attempt,
            BeginManagedPolicyTransition::Busy => return Ok(TransitionOutcome::Busy),
            BeginManagedPolicyTransition::StalePolicy => return Ok(TransitionOutcome::StalePolicy),
            BeginManagedPolicyTransition::Unchanged => return Ok(TransitionOutcome::Unchanged),
        };
        self.port.hold(&attempt).map_err(platform_error("hold"))?;
        require_change(journal.mark_guarded(attempt.id, now_ms))?;
        require_change(journal.begin_apply(attempt.id, now_ms))?;
        self.port
            .apply(&attempt.proposed)
            .map_err(platform_error("apply"))?;
        self.port
            .verify(&attempt.proposed)
            .map_err(platform_error("verify"))?;
        require_change(journal.mark_verified(attempt.id, now_ms))?;
        require_change(journal.commit(attempt.id, now_ms))?;
        let committed = match journal.recovery_state().map_err(journal_error)? {
            ManagedPolicyRecoveryState::ReconcileCommitted(record) if record.id == attempt.id => {
                record
            }
            _ => return Err(TransitionError::JournalChanged),
        };
        self.port
            .verify(&committed.proposed)
            .map_err(platform_error("verify"))?;
        self.port
            .release(&committed)
            .map_err(platform_error("release"))?;
        require_change(journal.finish(committed.id))?;
        Ok(TransitionOutcome::Applied)
    }

    /// Re-establish protection even when the journal says a guard was held.
    /// Failures leave the attempt pending and never implicitly release it.
    pub fn recover(&mut self, now_ms: i64) -> Result<TransitionOutcome, TransitionError> {
        let journal = ManagedPolicyTransitionRepository::new(self.conn);
        let (attempt, target, restore) = match journal.recovery_state().map_err(journal_error)? {
            ManagedPolicyRecoveryState::Stable(_) => return Ok(TransitionOutcome::Stable),
            ManagedPolicyRecoveryState::RestorePrevious(record) => {
                let target = record.previous.clone();
                (record, target, true)
            }
            ManagedPolicyRecoveryState::ReconcileCommitted(record) => {
                let target = record.proposed.clone();
                (record, target, false)
            }
        };
        self.port.hold(&attempt).map_err(platform_error("hold"))?;
        self.port.apply(&target).map_err(platform_error("apply"))?;
        self.port
            .verify(&target)
            .map_err(platform_error("verify"))?;
        if restore && attempt.phase != ManagedPolicyTransitionPhase::Restored {
            require_change(journal.mark_restored(attempt.id, now_ms))?;
        }
        let reconciled = match journal.recovery_state().map_err(journal_error)? {
            ManagedPolicyRecoveryState::RestorePrevious(record)
                if restore
                    && record.id == attempt.id
                    && record.phase == ManagedPolicyTransitionPhase::Restored =>
            {
                record
            }
            ManagedPolicyRecoveryState::ReconcileCommitted(record)
                if !restore && record.id == attempt.id =>
            {
                record
            }
            _ => return Err(TransitionError::JournalChanged),
        };
        self.port
            .release(&reconciled)
            .map_err(platform_error("release"))?;
        require_change(journal.finish(reconciled.id))?;
        Ok(TransitionOutcome::Recovered)
    }
}

fn journal_error(error: impl std::fmt::Display) -> TransitionError {
    TransitionError::Journal(error.to_string())
}

fn platform_error(step: &'static str) -> impl FnOnce(String) -> TransitionError {
    move |detail| TransitionError::Platform { step, detail }
}

fn require_change(result: nrr_storage::error::StorageResult<bool>) -> Result<(), TransitionError> {
    if result.map_err(journal_error)? {
        Ok(())
    } else {
        Err(TransitionError::JournalChanged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_transition::{
        ManagedPolicyRecoveryState, ManagedPolicyTransitionRepository,
    };
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    #[derive(Default)]
    struct Port {
        events: Vec<&'static str>,
        held: bool,
        fail_hold: bool,
        fail_release: bool,
        fail_verify: bool,
        fail_verify_at: Option<usize>,
        verify_count: usize,
        applied: Vec<ManagedPolicySnapshot>,
    }

    impl ManagedTransitionPort for Port {
        fn hold(&mut self, _: &ManagedPolicyTransition) -> Result<(), String> {
            self.events.push("hold");
            if self.fail_hold {
                return Err("guard unavailable".into());
            }
            self.held = true;
            Ok(())
        }

        fn apply(&mut self, snapshot: &ManagedPolicySnapshot) -> Result<(), String> {
            assert!(self.held);
            self.events.push("apply");
            self.applied.push(snapshot.clone());
            Ok(())
        }

        fn verify(&mut self, _: &ManagedPolicySnapshot) -> Result<(), String> {
            assert!(self.held);
            self.events.push("verify");
            self.verify_count += 1;
            if self.fail_verify || self.fail_verify_at == Some(self.verify_count) {
                Err("verification unavailable".into())
            } else {
                Ok(())
            }
        }

        fn release(&mut self, _: &ManagedPolicyTransition) -> Result<(), String> {
            assert!(self.held);
            self.events.push("release");
            if self.fail_release {
                return Err("release unavailable".into());
            }
            self.held = false;
            Ok(())
        }
    }

    fn state() -> Connection {
        let runner = SqliteMigrationRunner::for_state_db(
            Connection::open_in_memory().expect("open database"),
        );
        runner.run_pending_migrations().expect("migrate");
        runner.into_connection()
    }

    fn policy() -> ManagedPolicyConfiguration {
        ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1001)))
            .expect("owner")
    }

    #[test]
    fn change_publishes_only_after_verification_and_releases_last() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&conn).get().expect("current");
        let mut port = Port::default();
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert_eq!(result, Ok(TransitionOutcome::Applied));
        assert_eq!(
            port.events,
            ["hold", "apply", "verify", "verify", "release"]
        );
        assert!(!port.held);
        let current = ManagedPolicyRepository::new(&conn)
            .get()
            .expect("published");
        assert!(current.enabled());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&conn)
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::Stable(_)
        ));
    }

    #[test]
    fn failed_verification_keeps_protection_and_recovery_restores_previous() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&conn).get().expect("current");
        let mut port = Port {
            fail_verify: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "verify", .. })
        ));
        assert!(port.held);
        assert_eq!(port.events, ["hold", "apply", "verify"]);
        assert_eq!(
            ManagedPolicyRepository::new(&conn).get().expect("current"),
            before
        );
        port.fail_verify = false;
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).recover(20);
        assert_eq!(result, Ok(TransitionOutcome::Recovered));
        assert_eq!(
            port.events,
            ["hold", "apply", "verify", "hold", "apply", "verify", "release"]
        );
        assert!(!port.held);
        assert_eq!(
            ManagedPolicyRepository::new(&conn).get().expect("restored"),
            before
        );
    }

    #[test]
    fn failure_after_publication_reconciles_the_committed_policy() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&conn).get().expect("current");
        let mut port = Port {
            fail_verify_at: Some(2),
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "verify", .. })
        ));
        assert!(port.held);
        assert!(!port.events.contains(&"release"));
        let committed = ManagedPolicyRepository::new(&conn)
            .get()
            .expect("committed");
        assert!(committed.enabled());
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(20),
            Ok(TransitionOutcome::Recovered)
        );
        assert_eq!(port.applied.last(), Some(&committed));
        assert!(!port.held);
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&conn).recovery_state().expect("state"),
            ManagedPolicyRecoveryState::Stable(snapshot) if snapshot == committed
        ));
    }

    #[test]
    fn failed_hold_never_applies_or_publishes_the_proposal() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&conn).get().expect("current");
        let mut port = Port {
            fail_hold: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "hold", .. })
        ));
        assert_eq!(port.events, ["hold"]);
        assert_eq!(
            ManagedPolicyRepository::new(&conn).get().expect("current"),
            before
        );
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&conn)
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
    }

    #[test]
    fn failed_release_keeps_committed_attempt_recoverable() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&conn).get().expect("current");
        let mut port = Port {
            fail_release: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform {
                step: "release",
                ..
            })
        ));
        assert!(port.held);
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&conn)
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::ReconcileCommitted(_)
        ));
        port.fail_release = false;
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(20),
            Ok(TransitionOutcome::Recovered)
        );
        assert!(!port.held);
    }
}
