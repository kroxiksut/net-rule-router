#![cfg(feature = "ip-insight-prototype")]

use nrr_domain::user_principal::UserPrincipal;
use nrr_service_runtime::ip_insight_coordinator::IpInsightCoordinator;
use nrr_storage::{
    ip_insight_observation::Observation, repository::MigrationRunner, SqliteMigrationRunner,
};
use rusqlite::Connection;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
};

#[test]
fn an_unregistered_provider_cannot_be_granted() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    for provider in ["unlisted.example", "Ip2location.io", "ip2location.io/", ""] {
        assert!(coordinator.grant_source(&principal, provider).is_err());
    }
}

#[test]
fn lookup_token_is_not_issued_without_source_grant() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("connection")
        .expect("new");
    assert!(
        coordinator
            .start_lookup(&principal, &connection, "ip2location.io")
            .is_err(),
        "STUN consent is not geolocation consent"
    );
}

#[test]
fn revoked_source_cannot_commit_even_after_it_is_granted_again() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    let other = UserPrincipal::from_windows_sid("other").expect("principal");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("connection")
        .expect("new");
    coordinator
        .grant_source(&other, "ip2location.io")
        .expect("other consent");
    assert!(coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .is_err());
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    assert!(coordinator
        .start_lookup(&principal, &connection, "other.example")
        .is_err());
    let token = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("token");
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: Some("CY".into()),
        timezone: None,
        observed_at: 1,
    };
    assert!(coordinator
        .revoke_source(&principal, "ip2location.io")
        .expect("revoke"));
    assert!(!coordinator
        .commit(&principal, &token, &result)
        .expect("revoked"));
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("regrant");
    assert!(!coordinator
        .commit(&principal, &token, &result)
        .expect("old grant"));
    let fresh = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("token");
    assert!(coordinator
        .commit(&principal, &fresh, &result)
        .expect("new grant"));
}

#[test]
fn explicit_source_result_cannot_commit_after_disconnect() {
    use ip_insight_rs::transport::{HttpResponse, Transport, TransportError};
    struct Fixture;
    impl Transport for Fixture {
        fn get(&self, _: &str) -> Result<HttpResponse, TransportError> {
            Ok(HttpResponse {
                status: 200,
                body: br#"{"ip":"192.0.2.1","country_code":"CY"}"#.to_vec(),
            })
        }
    }
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("connection")
        .expect("new");
    let token = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    let mut snapshot = ip_insight_rs::ip2location::lookup(&Fixture, ip).expect("fixture lookup");
    snapshot.source.retrieved_at = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1234);
    let mut wrong = snapshot.clone();
    wrong.source.provider = "other.example".into();
    assert!(!coordinator
        .commit_insight(&principal, &token, &wrong)
        .expect("wrong source"));
    let mut wrong_ip = snapshot.clone();
    wrong_ip.ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    assert!(!coordinator
        .commit_insight(&principal, &token, &wrong_ip)
        .expect("wrong ip"));
    let mut conflicting = snapshot.clone();
    conflicting.issues.push(ip_insight_rs::FieldIssue {
        field: "location.country.code".into(),
        kind: ip_insight_rs::FieldIssueKind::ConflictingValues,
    });
    assert!(coordinator
        .commit_insight(&principal, &token, &conflicting)
        .is_err());
    for field in ["location.time_zone", "location.time_zone.iana"] {
        let mut bad_timezone = snapshot.clone();
        bad_timezone.issues.push(ip_insight_rs::FieldIssue {
            field: field.into(),
            kind: ip_insight_rs::FieldIssueKind::InvalidValue,
        });
        assert!(
            coordinator
                .commit_insight(&principal, &token, &bad_timezone)
                .is_err(),
            "{field}"
        );
    }
    // Windows SystemTime has a narrower range than i64 milliseconds. Exercise
    // storage overflow only when this platform can construct that input.
    if let Some(retrieved_at) = std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(i64::MAX as u64 / 1000 + 1))
    {
        let mut overflow = snapshot.clone();
        overflow.source.retrieved_at = retrieved_at;
        assert!(coordinator
            .commit_insight(&principal, &token, &overflow)
            .is_err());
    }
    let mut empty_country = snapshot.clone();
    empty_country.location.country = Some(ip_insight_rs::Country {
        code: Some(String::new()),
        name: None,
    });
    assert!(coordinator
        .commit_insight(&principal, &token, &empty_country)
        .is_err());
    let mut empty_timezone = snapshot.clone();
    empty_timezone.location.time_zone = Some(ip_insight_rs::TimeZone {
        iana: Some(String::new()),
        utc_offset_seconds: None,
        offset_observed_at: None,
    });
    assert!(coordinator
        .commit_insight(&principal, &token, &empty_timezone)
        .is_err());
    let mut pre_epoch = snapshot.clone();
    pre_epoch.source.retrieved_at = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
    assert!(coordinator
        .commit_insight(&principal, &token, &pre_epoch)
        .is_err());
    snapshot.issues.push(ip_insight_rs::FieldIssue {
        field: "network.asn".into(),
        kind: ip_insight_rs::FieldIssueKind::InvalidValue,
    });
    assert!(coordinator
        .commit_insight(&principal, &token, &snapshot)
        .expect("save"));
    let (saved, same_connection) = coordinator
        .last(&principal, ip)
        .expect("read")
        .expect("saved");
    assert_eq!(saved.country.as_deref(), Some("CY"));
    assert_eq!(saved.provider, "ip2location.io");
    assert_eq!(saved.observed_at, 1234);
    assert!(same_connection);
    assert!(coordinator
        .disconnect(&principal, &connection)
        .expect("disconnect"));
    assert!(!coordinator
        .commit_insight(&principal, &token, &snapshot)
        .expect("stale"));
}

#[test]
fn missing_country_and_timezone_remain_absent() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("connection")
        .expect("new");
    let token = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    let snapshot = ip_insight_rs::IpInsight {
        ip,
        source: ip_insight_rs::Source {
            provider: "ip2location.io".into(),
            retrieved_at: std::time::UNIX_EPOCH,
            data_updated_at: None,
        },
        location: Default::default(),
        network: Default::default(),
        classification: Default::default(),
        issues: Vec::new(),
    };
    assert!(coordinator
        .commit_insight(&principal, &token, &snapshot)
        .expect("save"));
    let (saved, _) = coordinator
        .last(&principal, ip)
        .expect("read")
        .expect("saved");
    assert_eq!(saved.country, None);
    assert_eq!(saved.timezone, None);
}

#[test]
fn reconnect_with_the_same_ip_never_reaccepts_the_old_response() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: Some("CY".into()),
        timezone: None,
        observed_at: 1,
    };
    let old_connection = coordinator
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let old = coordinator
        .start_lookup(&principal, &old_connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    assert!(coordinator
        .disconnect(&principal, &old_connection)
        .expect("disconnect"));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("reconnect")
        .expect("connection");
    let new = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    assert!(!coordinator
        .disconnect(&principal, &old_connection)
        .expect("late disconnect"));
    assert!(!coordinator.commit(&principal, &old, &result).expect("old"));
    assert!(coordinator.commit(&principal, &new, &result).expect("new"));
    assert!(
        coordinator
            .last(&principal, ip)
            .expect("last")
            .expect("value")
            .1
    );
}

#[test]
fn restart_does_not_confirm_a_saved_value_without_a_live_observation() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let first = IpInsightCoordinator::new(Arc::clone(&db));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    first
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: Some("CY".into()),
        timezone: None,
        observed_at: 1,
    };
    let connection = first
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let old = first
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    assert!(first.commit(&principal, &old, &result).expect("save"));
    let pending = first
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("retry")
        .expect("lookup");
    assert!(
        first.last(&principal, ip).expect("last").expect("saved").1,
        "pending retry must not hide same-connection result"
    );
    assert!(first.cancel(&principal, &pending).expect("cancel"));
    assert!(
        first.last(&principal, ip).expect("last").expect("saved").1,
        "cancel must not hide same-connection result"
    );
    drop(first);
    let restarted = IpInsightCoordinator::new(db);
    restarted
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    assert!(
        !restarted
            .last(&principal, ip)
            .expect("last")
            .expect("saved")
            .1
    );
    assert!(!restarted.commit(&principal, &old, &result).expect("late"));
    let connection = restarted
        .connect(&principal, ip)
        .expect("reconfirm")
        .expect("connection");
    let new = restarted
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    assert!(!restarted
        .commit(&principal, &old, &result)
        .expect("old response"));
    assert!(restarted
        .commit(&principal, &new, &result)
        .expect("new response"));
}

#[test]
fn disconnect_and_revocation_cancel_current_request_and_reject_wrong_provider() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let coordinator = IpInsightCoordinator::new(Arc::new(Mutex::new(runner.into_connection())));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let first = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    let second = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("retry")
        .expect("lookup");
    let mut result = Observation {
        ip,
        provider: "ipinfo-lite".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(!coordinator
        .commit(&principal, &second, &result)
        .expect("wrong provider"));
    result.provider = "ip2location.io".into();
    assert!(!coordinator
        .commit(&principal, &first, &result)
        .expect("late response"));
    assert!(coordinator.cancel(&principal, &second).expect("revoke"));
    assert!(!coordinator
        .commit(&principal, &second, &result)
        .expect("revoked"));
    let third = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("restart")
        .expect("lookup");
    assert!(coordinator
        .disconnect(&principal, &connection)
        .expect("disconnect"));
    assert!(!coordinator
        .commit(&principal, &third, &result)
        .expect("after disconnect"));
}

#[test]
fn failure_to_record_a_disconnect_never_reaccepts_its_response() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let coordinator = IpInsightCoordinator::new(Arc::clone(&db));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let lookup = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    db.lock()
        .expect("lock")
        .execute_batch("DROP TABLE ip_insight_observations")
        .expect("drop");
    assert!(coordinator.disconnect(&principal, &connection).is_err());
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(!coordinator
        .commit(&principal, &lookup, &result)
        .expect("stale"));
}

#[test]
fn cancel_then_disconnect_invalidates_the_stored_ip() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let coordinator = IpInsightCoordinator::new(Arc::clone(&db));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let token = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    assert!(coordinator.cancel(&principal, &token).expect("cancel"));
    assert!(coordinator
        .disconnect(&principal, &connection)
        .expect("disconnect"));
    let current: Option<String> = db
        .lock()
        .expect("lock")
        .query_row(
            "SELECT current_ip FROM ip_insight_observations WHERE sid = 'test'",
            [],
            |row| row.get(0),
        )
        .expect("stored");
    assert!(current.is_none(), "disconnect must clear even after cancel");
}

#[test]
fn failed_replacement_never_authorizes_the_previous_response() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let coordinator = IpInsightCoordinator::new(Arc::clone(&db));
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let old = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    db.lock()
        .expect("lock")
        .execute_batch("DROP TABLE ip_insight_observations")
        .expect("drop");
    assert!(coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .is_err());
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(!coordinator
        .commit(&principal, &old, &result)
        .expect("old response"));
}

#[test]
fn another_coordinator_cannot_be_silently_overwritten() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let a = IpInsightCoordinator::new(Arc::clone(&db));
    let b = IpInsightCoordinator::new(db);
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    a.grant_source(&principal, "ip2location.io")
        .expect("consent");
    b.grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ca = a
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let cb = b
        .connect(&principal, ip)
        .expect("second")
        .expect("connection");
    let _a = a
        .start_lookup(&principal, &ca, "ip2location.io")
        .expect("start a")
        .expect("lookup");
    let _b = b
        .start_lookup(&principal, &cb, "ip2location.io")
        .expect("start b")
        .expect("lookup");
    assert!(
        a.start_lookup(&principal, &ca, "ip2location.io").is_err(),
        "coordinator must not overwrite an unexpected predecessor"
    );
    assert!(
        a.disconnect(&principal, &ca).is_err(),
        "a CAS miss must not be reported as a successful database invalidation"
    );
}

#[test]
fn a_disconnect_must_report_a_database_cas_miss() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let a = IpInsightCoordinator::new(Arc::clone(&db));
    let b = IpInsightCoordinator::new(db);
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    a.grant_source(&principal, "ip2location.io")
        .expect("consent");
    b.grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ca = a
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let cb = b
        .connect(&principal, ip)
        .expect("second")
        .expect("connection");
    a.start_lookup(&principal, &ca, "ip2location.io")
        .expect("start a")
        .expect("lookup");
    b.start_lookup(&principal, &cb, "ip2location.io")
        .expect("start b")
        .expect("lookup");
    assert!(
        a.disconnect(&principal, &ca).is_err(),
        "CAS miss must not be reported as success"
    );
}

#[test]
fn invalid_provider_is_rejected_without_implicitly_revoking_the_old_request() {
    let runner = SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("db"));
    runner.run_pending_migrations().expect("migration");
    let db = Arc::new(Mutex::new(runner.into_connection()));
    let coordinator = IpInsightCoordinator::new(db);
    let principal = UserPrincipal::from_windows_sid("test").expect("principal");
    coordinator
        .grant_source(&principal, "ip2location.io")
        .expect("consent");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let connection = coordinator
        .connect(&principal, ip)
        .expect("first")
        .expect("connection");
    let previous = coordinator
        .start_lookup(&principal, &connection, "ip2location.io")
        .expect("start")
        .expect("lookup");
    assert!(coordinator
        .start_lookup(&principal, &connection, "https://bad.example/?token=secret")
        .is_err());
    let result = Observation {
        ip,
        provider: "ip2location.io".into(),
        country: None,
        timezone: None,
        observed_at: 1,
    };
    assert!(coordinator
        .commit(&principal, &previous, &result)
        .expect("previous request remains valid"));
}
