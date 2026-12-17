use nrr_domain::user_principal::UserPrincipal;
use nrr_storage::{
    ip_insight_observation::{IpInsightRepository, Observation},
    repository::MigrationRunner,
    SqliteMigrationRunner,
};
use rusqlite::Connection;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn debug_output_does_not_expose_the_queried_ip() {
    let observation = Observation {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        provider: "ip2location.io".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(
        !format!("{observation:?}").contains("192.0.2.1"),
        "an accidental debug log must not disclose the queried IP"
    );
}

#[test]
fn a_late_result_cannot_replace_the_new_connections_observation() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migrate");
    let db = runner.into_connection();
    let repo = IpInsightRepository::new(&db);
    let alice = UserPrincipal::from_windows_sid("alice").expect("principal");
    let bob = UserPrincipal::from_windows_sid("bob").expect("principal");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: Some("CY".into()),
        timezone: None,
        observed_at: 1,
    };
    assert!(repo.begin(&alice, ip, [1; 32], None).expect("first"));
    assert!(repo.commit(&alice, [1; 32], &result).expect("first result"));
    assert!(repo.invalidate(&alice, ip, [1; 32]).expect("disconnect"));
    assert!(!repo
        .commit(&alice, [1; 32], &result)
        .expect("late response"));
    assert!(repo
        .begin(&alice, ip, [2; 32], Some(([1; 32], None)))
        .expect("reconnect with same IP"));
    assert!(!repo
        .invalidate(&alice, ip, [1; 32])
        .expect("old disconnect"));
    assert!(!repo
        .commit(&alice, [1; 32], &result)
        .expect("old generation"));
    assert!(
        !repo
            .last(&alice, ip, Some([2; 32]))
            .expect("read")
            .expect("old result")
            .1
    );
    assert!(repo.commit(&alice, [2; 32], &result).expect("new response"));
    assert!(!repo
        .commit(&alice, [2; 32], &result)
        .expect("duplicate response"));
    assert!(
        repo.last(&alice, ip, Some([2; 32]))
            .expect("read")
            .expect("new result")
            .1
    );
    assert!(
        !repo
            .last(&alice, ip, None)
            .expect("restart")
            .expect("historical")
            .1
    );
    assert!(repo
        .last(&bob, ip, Some([2; 32]))
        .expect("other user")
        .is_none());
}

#[test]
fn an_old_generation_must_not_be_reinstalled_by_a_late_begin() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migrate");
    let db = runner.into_connection();
    let repo = IpInsightRepository::new(&db);
    let alice = UserPrincipal::from_windows_sid("alice").expect("principal");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let result = Observation {
        ip,
        provider: "fixture".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(repo.begin(&alice, ip, [1; 32], None).expect("first"));
    assert!(repo
        .begin(&alice, ip, [2; 32], Some(([1; 32], Some(ip))))
        .expect("new"));
    assert!(!repo.begin(&alice, ip, [1; 32], None).expect("late begin"));
    assert!(!repo.commit(&alice, [1; 32], &result).expect("late result"));
}

#[test]
fn a_result_for_another_current_ip_is_not_current() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migrate");
    let db = runner.into_connection();
    let repo = IpInsightRepository::new(&db);
    let alice = UserPrincipal::from_windows_sid("alice").expect("principal");
    let old_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let new_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let result = Observation {
        ip: old_ip,
        provider: "fixture".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(repo.begin(&alice, old_ip, [1; 32], None).expect("first"));
    assert!(repo.commit(&alice, [1; 32], &result).expect("result"));
    let (_, current) = repo
        .last(&alice, new_ip, Some([1; 32]))
        .expect("read")
        .expect("last result");
    assert!(!current, "a different IP must not be reported as current");
}

#[test]
fn a_restart_keeps_the_last_value_but_requires_live_confirmation() {
    let dir = tempfile::tempdir().expect("directory");
    let path = dir.path().join("state.sqlite");
    let alice = UserPrincipal::from_windows_sid("alice").expect("principal");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    {
        let runner = SqliteMigrationRunner::for_state_db(Connection::open(&path).expect("db"));
        runner.run_pending_migrations().expect("migrate");
        let db = runner.into_connection();
        let repo = IpInsightRepository::new(&db);
        assert!(repo.begin(&alice, ip, [1; 32], None).expect("begin"));
        assert!(repo.commit(&alice, [1; 32], &result).expect("commit"));
    }
    let db = Connection::open(&path).expect("reopen");
    let (observed, current) = IpInsightRepository::new(&db)
        .last(&alice, ip, None)
        .expect("read")
        .expect("saved");
    assert_eq!(observed, result);
    assert!(!current, "a saved value without a live token is historical");
}

#[test]
fn latest_snapshot_marks_disconnect_as_stale_without_erasing_the_result() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migrate");
    let db = runner.into_connection();
    let repo = IpInsightRepository::new(&db);
    let alice = UserPrincipal::from_windows_sid("alice").expect("principal");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: Some("CY".into()),
        timezone: Some("Asia/Nicosia".into()),
        observed_at: 123,
    };

    assert!(repo.begin(&alice, ip, [7; 32], None).expect("begin"));
    assert!(repo.commit(&alice, [7; 32], &result).expect("commit"));
    let current = repo.latest(&alice).expect("latest").expect("snapshot");
    assert!(current.current);
    assert_eq!(current.observation, result);
    assert_eq!(current.connection_generation, [7; 32]);

    assert!(repo.invalidate(&alice, ip, [7; 32]).expect("disconnect"));
    let stale = repo.latest(&alice).expect("latest").expect("snapshot");
    assert!(!stale.current);
    assert_eq!(stale.observation, result);
}
