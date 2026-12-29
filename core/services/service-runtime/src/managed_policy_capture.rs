//! Read-only database portion of a managed-policy transition capture.
//! External DNS, machine state, observations and principal discovery must be
//! captured separately and revalidated before preparing a transition.

use std::net::IpAddr;

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::per_sid_orchestrator::{ActiveRulesSnapshot, PerSidPolicySnapshot};

/// One actual OS subject and its explicitly captured DNS lockdown addresses.
/// The caller must capture and revalidate these addresses independently.
pub struct CaptureSubject {
    pub principal: UserPrincipal,
    pub doh_resolver_ips: Vec<IpAddr>,
}

pub struct ConfigurationInputs {
    pub effective_principal: String,
    pub book_owner: String,
    pub revision_id: String,
    pub rules: ActiveRulesSnapshot,
    pub rules_are_baseline: bool,
    pub policy: Option<PerSidPolicySnapshot>,
}

pub struct SubjectInputs {
    pub principal: UserPrincipal,
    pub previous: ConfigurationInputs,
    pub proposed: ConfigurationInputs,
}

/// This covers only database inputs and the checked rule overlay generation.
/// It does not certify external inputs or authorize journal preparation.
pub struct ManagedPolicyDbCapture {
    pub expected: ManagedPolicySnapshot,
    pub subjects: Vec<SubjectInputs>,
    pub books_stamp: u64,
}

const OVERLAYS_CHANGED: &str = "rule overlays changed during managed capture";
const CAPTURE_ATTEMPTS: usize = 3;

/// Retry only a complete read-only capture invalidated by an overlay change.
/// Every attempt takes a new snapshot and checks the overlay stamp again.
fn retry_changed_overlays<T>(mut read: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    for _ in 1..CAPTURE_ATTEMPTS {
        match read() {
            Err(error) if error == OVERLAYS_CHANGED => {}
            result => return result,
        }
    }
    read()
}

pub fn capture(
    conn: &Connection,
    expected: &ManagedPolicySnapshot,
    next: &ManagedPolicyConfiguration,
    subjects: &[CaptureSubject],
    doh_lockdown_forced: bool,
) -> Result<ManagedPolicyDbCapture, String> {
    let key = crate::production_rules_provider::capture_signing_key()?;
    retry_changed_overlays(|| {
        capture_with_key(conn, expected, next, subjects, doh_lockdown_forced, key)
    })
}

pub(crate) fn belongs_to_current_platform(principal: &UserPrincipal) -> bool {
    use nrr_domain::rules_file::HostPlatform;
    use nrr_domain::user_principal::{LINUX_PRINCIPAL_SCHEME, MACOS_PRINCIPAL_SCHEME};

    principal.has_valid_os_user_key()
        && match HostPlatform::compiled() {
            HostPlatform::Windows => principal.as_stored().starts_with("S-1-"),
            HostPlatform::Linux => principal.as_stored().starts_with(LINUX_PRINCIPAL_SCHEME),
            HostPlatform::MacOS => principal.as_stored().starts_with(MACOS_PRINCIPAL_SCHEME),
        }
}

fn capture_with_key(
    conn: &Connection,
    expected: &ManagedPolicySnapshot,
    next: &ManagedPolicyConfiguration,
    subjects: &[CaptureSubject],
    doh_lockdown_forced: bool,
    key: &[u8],
) -> Result<ManagedPolicyDbCapture, String> {
    use std::collections::HashSet;

    if subjects.is_empty() || subjects.len() > 256 {
        return Err("invalid managed capture subject count".into());
    }
    if [expected.configuration(), next]
        .into_iter()
        .any(|configuration| {
            configuration
                .selected_owner()
                .is_some_and(|owner| !belongs_to_current_platform(owner))
        })
    {
        return Err("invalid managed capture owner".into());
    }
    let mut seen = HashSet::new();
    for subject in subjects {
        if !belongs_to_current_platform(&subject.principal)
            || !seen.insert(subject.principal.as_stored())
            || subject.doh_resolver_ips.len() > 4096
        {
            return Err("invalid or duplicate managed capture subject".into());
        }
    }
    let stamp = crate::production_rules_provider::books_stamp();
    let read = Transaction::new_unchecked(conn, TransactionBehavior::Deferred)
        .map_err(|error| error.to_string())?;
    let pending: bool = read
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM managed_policy_transition)",
            [],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    let current = nrr_storage::managed_policy::ManagedPolicyRepository::new(&read)
        .get()
        .map_err(|error| error.to_string())?;
    if &current != expected || pending {
        return Err("managed policy changed or a transition is pending".into());
    }
    let mut inputs = Vec::with_capacity(subjects.len());
    for subject in subjects {
        let for_configuration = |configuration: &ManagedPolicyConfiguration| {
            let sid = subject.principal.as_stored();
            let book = crate::production_rules_provider::rules_in_snapshot(
                &read,
                sid,
                configuration,
                key,
            )?;
            let policy = crate::production_handlers_misc::route_policy_for_configuration(
                &read,
                sid,
                configuration,
                doh_lockdown_forced,
                subject.doh_resolver_ips.clone(),
            )?;
            Ok::<_, String>(ConfigurationInputs {
                effective_principal: book.effective_principal,
                book_owner: book.book_owner,
                revision_id: book.revision_id,
                rules: book.rules,
                rules_are_baseline: book.baseline,
                policy,
            })
        };
        inputs.push(SubjectInputs {
            principal: subject.principal.clone(),
            previous: for_configuration(expected.configuration())?,
            proposed: for_configuration(next)?,
        });
    }
    if stamp != crate::production_rules_provider::books_stamp() {
        return Err(OVERLAYS_CHANGED.into());
    }
    read.commit().map_err(|error| error.to_string())?;
    Ok(ManagedPolicyDbCapture {
        expected: current,
        subjects: inputs,
        books_stamp: stamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Other tests mutate the process-wide overlay stamps. Run snapshot tests
    // in a separate process so their inputs remain stable.
    fn isolated_capture_test(test: &str) -> bool {
        const CHILD: &str = "NRR_MANAGED_CAPTURE_TEST_CHILD";
        if std::env::var(CHILD).as_deref() == Ok(test) {
            return true;
        }
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, test)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start isolated capture test");
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().expect("check isolated capture test") {
                let output = child
                    .wait_with_output()
                    .expect("read isolated capture test");
                assert!(
                    status.success()
                        && String::from_utf8_lossy(&output.stdout)
                            .contains("test result: ok. 1 passed;"),
                    "isolated capture test failed: {status}\n{}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return false;
            }
            if start.elapsed() >= Duration::from_secs(30) {
                let _ = child.kill();
                child.wait().expect("reap timed-out capture test");
                panic!("isolated capture test timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn capture_retries_only_overlay_changes_and_remains_bounded() {
        let mut attempts = 0;
        let result = retry_changed_overlays(|| {
            attempts += 1;
            if attempts == 1 {
                Err(OVERLAYS_CHANGED.into())
            } else {
                Ok(7)
            }
        });
        assert_eq!(result, Ok(7));
        assert_eq!(attempts, 2);

        let mut attempts = 0;
        let result = retry_changed_overlays::<()>(|| {
            attempts += 1;
            Err(OVERLAYS_CHANGED.into())
        });
        assert_eq!(result, Err(OVERLAYS_CHANGED.into()));
        assert_eq!(attempts, CAPTURE_ATTEMPTS);

        let mut attempts = 0;
        let result = retry_changed_overlays::<()>(|| {
            attempts += 1;
            Err("invalid subject".into())
        });
        assert_eq!(result, Err("invalid subject".into()));
        assert_eq!(attempts, 1);
    }
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::repository::MigrationRunner;
    use nrr_storage::SqliteMigrationRunner;

    fn test_principal(id: u32) -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("sid")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    #[test]
    fn foreign_os_subject_cannot_be_captured() {
        use nrr_domain::rules_file::HostPlatform;
        let foreign = match HostPlatform::compiled() {
            HostPlatform::Windows => UserPrincipal::from_linux_uid(1001),
            HostPlatform::Linux | HostPlatform::MacOS => {
                UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("sid")
            }
        };
        assert!(foreign.has_valid_os_user_key());
        let conn = Connection::open_in_memory().expect("state DB");
        let expected = ManagedPolicySnapshot::new(ManagedPolicyConfiguration::default(), 0);
        let next =
            ManagedPolicyConfiguration::new(true, Some(foreign.clone())).expect("configuration");
        let native = [CaptureSubject {
            principal: test_principal(1001),
            doh_resolver_ips: vec![],
        }];
        let owner_result = capture_with_key(&conn, &expected, &next, &native, false, &[42; 32]);
        assert!(
            matches!(owner_result, Err(ref reason) if reason == "invalid managed capture owner")
        );
        let subjects = [CaptureSubject {
            principal: foreign,
            doh_resolver_ips: vec![],
        }];
        let result = capture_with_key(
            &conn,
            &expected,
            expected.configuration(),
            &subjects,
            false,
            &[42; 32],
        );
        assert!(
            matches!(result, Err(ref reason) if reason == "invalid or duplicate managed capture subject")
        );
        assert!(belongs_to_current_platform(&test_principal(1001)));
    }

    #[test]
    fn managed_book_uses_subject_bindings_and_rejects_stale_or_duplicate_inputs() {
        if !isolated_capture_test("managed_policy_capture::tests::managed_book_uses_subject_bindings_and_rejects_stale_or_duplicate_inputs") {
            return;
        }
        use nrr_storage::route_bindings::{
            BindingSource, RouteBindingRecord, RouteBindingsRepository, RoutePolicyRecord,
        };
        let runner =
            SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("state DB"));
        runner.run_pending_migrations().expect("migrate");
        let conn = runner.into_connection();
        let expected = ManagedPolicyRepository::new(&conn)
            .get()
            .expect("configuration");
        let owner = test_principal(1001);
        let subject = test_principal(1002);
        let key = [43; 32];
        let json = serde_json::to_string(&nrr_shared::rules_json::CanonicalRulesJsonV1 {
            schema_version: nrr_shared::rules_json::RULES_JSON_SCHEMA_VERSION,
            primary: Vec::new(),
            secondary: Vec::new(),
        })
        .expect("canonical book");
        for (principal, name) in [(&owner, "owner-link"), (&subject, "subject-link")] {
            let revision = format!("rev-{name}");
            conn.execute(
                "INSERT INTO revisions (principal, revision_id, content_hash, rules_json, status, source, correlation_id, created_at, activated_at)
                 VALUES (?1, ?2, 'hash', ?3, 'active', 'gui-rules-edit', 'corr', 1, 1)",
                rusqlite::params![principal.as_stored(), revision, json],
            ).expect("book");
            nrr_storage::revisions::RevisionsRepository::with_signing_key(&conn, key.to_vec())
                .re_sign_row(&revision)
                .expect("sign")
                .expect("row");
            let mut record = RoutePolicyRecord::empty(BindingSource::UserAssigned);
            record.primary = Some(RouteBindingRecord {
                stable_id: name.into(),
                display_name: name.into(),
                user_confirmed: true,
                known_stable_ids: Vec::new(),
            });
            RouteBindingsRepository::new(&conn)
                .update_for_sid(principal.as_stored(), &record, 1)
                .expect("binding");
        }
        let next = ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("managed");
        let subjects = [CaptureSubject {
            principal: subject.clone(),
            doh_resolver_ips: vec![],
        }];
        let capture =
            capture_with_key(&conn, &expected, &next, &subjects, false, &key).expect("capture");
        let inputs = &capture.subjects[0];
        assert_eq!(inputs.previous.book_owner, subject.as_stored());
        assert_eq!(inputs.proposed.book_owner, owner.as_stored());
        assert_eq!(
            inputs
                .proposed
                .policy
                .as_ref()
                .and_then(|p| p.primary.as_ref())
                .map(|b| b.stable_id.as_str()),
            Some("subject-link"),
        );
        assert_eq!(
            ManagedPolicyRepository::new(&conn)
                .get()
                .expect("unchanged"),
            expected
        );
        let stale =
            ManagedPolicySnapshot::new(expected.configuration().clone(), expected.revision() + 1);
        assert!(capture_with_key(&conn, &stale, &next, &subjects, false, &key).is_err());
        let duplicate = [
            CaptureSubject {
                principal: subject.clone(),
                doh_resolver_ips: vec![],
            },
            CaptureSubject {
                principal: subject,
                doh_resolver_ips: vec![],
            },
        ];
        assert!(capture_with_key(&conn, &expected, &next, &duplicate, false, &key).is_err());
    }

    #[test]
    fn signed_subject_capture_returns_both_configurations_without_publishing() {
        if !isolated_capture_test("managed_policy_capture::tests::signed_subject_capture_returns_both_configurations_without_publishing") {
            return;
        }

        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate");
        let conn = runner.into_connection();
        let expected = ManagedPolicyRepository::new(&conn)
            .get()
            .expect("configuration");
        let subject = test_principal(1001);
        let key = [42; 32];
        let json = serde_json::to_string(&nrr_shared::rules_json::CanonicalRulesJsonV1 {
            schema_version: nrr_shared::rules_json::RULES_JSON_SCHEMA_VERSION,
            primary: Vec::new(),
            secondary: Vec::new(),
        })
        .expect("canonical book");
        conn.execute(
            "INSERT INTO revisions (principal, revision_id, content_hash, rules_json, status, source, correlation_id, created_at, activated_at)
             VALUES (?1, 'rev-capture', 'hash', ?2, 'active', 'gui-rules-edit', 'corr', 1, 1)",
            rusqlite::params![subject.as_stored(), json],
        ).expect("book");
        nrr_storage::revisions::RevisionsRepository::with_signing_key(&conn, key.to_vec())
            .re_sign_row("rev-capture")
            .expect("sign")
            .expect("row");
        let subjects = [CaptureSubject {
            principal: subject.clone(),
            doh_resolver_ips: vec![],
        }];
        let capture = capture_with_key(
            &conn,
            &expected,
            expected.configuration(),
            &subjects,
            false,
            &key,
        )
        .expect("signed subject must be capturable");
        assert_eq!(capture.subjects[0].previous.revision_id, "rev-capture");
        assert_eq!(capture.subjects[0].proposed.revision_id, "rev-capture");
        assert_eq!(
            ManagedPolicyRepository::new(&conn)
                .get()
                .expect("unchanged"),
            expected
        );
    }
}
