use nrr_domain::browser_policy::{
    resolve_browser_policy, BrowserChoice, BrowserPolicyScope, BrowserPolicySource, BrowserProfile,
    BrowserSite, BrowserWebRtcPreference, ResolvedBrowserChoice,
};
use nrr_domain::{user_principal::UserPrincipal, RouteRole};
use nrr_storage::browser_policy::BrowserPolicyRepository;
use nrr_storage::principal_purge::{principals_with_state, purge_principal_data};
use nrr_storage::repository::MigrationRunner;
use nrr_storage::{open_connection, SqliteMigrationRunner};

#[test]
fn simultaneous_secondary_edits_cannot_both_replace_the_same_snapshot() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let path = dir.path().join("nrr_service_state.db");
    let runner = SqliteMigrationRunner::for_state_db(open_connection(&path).expect("state DB"));
    runner.run_pending_migrations().expect("migrate state DB");
    drop(runner.into_connection());
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let workers: Vec<_> = ["en-GB", "fr-CA"]
        .into_iter()
        .map(|language| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let conn = open_connection(&path).expect("open separate connection");
                let repo = BrowserPolicyRepository::new(&conn);
                let profile = BrowserProfile {
                    language: Some(BrowserChoice::Configured(language.into())),
                    ..Default::default()
                };
                barrier.wait();
                repo.replace_if_unchanged(
                    &UserPrincipal::from_linux_uid(13),
                    &BrowserPolicyScope::Route(RouteRole::Secondary),
                    None,
                    &profile,
                )
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker"))
        .collect();
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Ok(true)))
            .count(),
        1
    );
    for result in &results {
        if let Err(error) = result {
            let detail = error.to_string().to_ascii_lowercase();
            assert!(
                detail.contains("locked") || detail.contains("busy"),
                "unexpected storage error: {error}"
            );
        }
    }
    let conn = open_connection(&path).expect("reopen state DB");
    let saved = BrowserPolicyRepository::new(&conn)
        .load(
            &UserPrincipal::from_linux_uid(13),
            &BrowserPolicyScope::Route(RouteRole::Secondary),
        )
        .expect("read")
        .expect("profile");
    assert!(
        matches!(saved.language, Some(BrowserChoice::Configured(ref value)) if value == "en-GB" || value == "fr-CA")
    );
}

#[test]
fn stale_secondary_editor_cannot_overwrite_another_edit() {
    let runner = SqliteMigrationRunner::for_state_db(
        rusqlite::Connection::open_in_memory().expect("state DB"),
    );
    runner.run_pending_migrations().expect("migrate state DB");
    let conn = runner.into_connection();
    let repo = BrowserPolicyRepository::new(&conn);
    let alice = UserPrincipal::from_linux_uid(13);
    let scope = BrowserPolicyScope::Route(RouteRole::Secondary);
    let first = BrowserProfile {
        language: Some(BrowserChoice::Configured("fr-CA".into())),
        ..Default::default()
    };
    let stale = BrowserProfile {
        timezone: Some(BrowserChoice::Configured("Europe/Paris".into())),
        ..Default::default()
    };
    assert!(repo
        .replace_if_unchanged(&alice, &scope, None, &first)
        .expect("first edit"));
    assert!(!repo
        .replace_if_unchanged(&alice, &scope, None, &stale)
        .expect("stale edit"));
    assert_eq!(
        repo.load(&alice, &scope).expect("preserved profile"),
        Some(first)
    );
}

#[test]
fn secondary_follow_choice_survives_restart_without_changing_primary_or_other_user() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let path = dir.path().join("nrr_service_state.db");
    let runner = SqliteMigrationRunner::for_state_db(open_connection(&path).expect("state DB"));
    runner.run_pending_migrations().expect("migrate state DB");
    let conn = runner.into_connection();
    let alice = UserPrincipal::from_linux_uid(13);
    let bob = UserPrincipal::from_linux_uid(14);
    let primary = BrowserPolicyScope::Route(RouteRole::Primary);
    let secondary = BrowserPolicyScope::Route(RouteRole::Secondary);
    let profile = BrowserProfile {
        language: Some(BrowserChoice::FollowRoute),
        timezone: Some(BrowserChoice::Configured("Europe/Paris".into())),
        country: Some(BrowserChoice::Configured("FR".into())),
        ..Default::default()
    };
    BrowserPolicyRepository::new(&conn)
        .replace(&alice, &secondary, &profile)
        .expect("store secondary profile");
    drop(conn);

    let conn = open_connection(&path).expect("reopen state DB");
    let repo = BrowserPolicyRepository::new(&conn);
    assert_eq!(
        repo.load(&alice, &secondary).expect("read profile"),
        Some(profile)
    );
    assert_eq!(repo.load(&alice, &primary).expect("read primary"), None);
    assert_eq!(repo.load(&bob, &secondary).expect("read other user"), None);
    let invalid = BrowserProfile {
        webrtc: Some(BrowserChoice::FollowRoute),
        ..Default::default()
    };
    assert!(repo.replace(&alice, &secondary, &invalid).is_err());
    assert!(repo
        .load(&alice, &secondary)
        .expect("profile preserved")
        .is_some());
}

#[test]
fn browser_profiles_survive_reopen_and_reset_erases_only_one_users_rows() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let path = dir.path().join("nrr_service_state.db");
    let runner = SqliteMigrationRunner::for_state_db(open_connection(&path).expect("state DB"));
    runner.run_pending_migrations().expect("migrate state DB");
    let conn = runner.into_connection();
    conn.execute_batch(
        "INSERT INTO browser_policy_profiles (sid, scope_kind, scope_key, language)
         VALUES ('unix:uid:13', 'global', '', 'fr-CA'),
                ('unix:uid:13', 'site', 'example.test', 'en-GB'),
                ('unix:uid:14', 'global', '', 'de-DE');",
    )
    .expect("store both users' browser policy");
    drop(conn);

    let mut conn = open_connection(&path).expect("reopen state DB");
    assert_eq!(
        principals_with_state(&conn).expect("principals with policy"),
        ["unix:uid:13", "unix:uid:14"]
    );
    purge_principal_data(&mut conn, "unix:uid:13").expect("reset one user");
    let rows = conn
        .prepare("SELECT sid, language FROM browser_policy_profiles")
        .expect("read retained policy")
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .expect("read retained rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("decode retained rows");
    assert_eq!(rows, [("unix:uid:14".into(), "de-DE".into())]);
}

#[test]
fn site_default_stops_language_inheritance_without_overwriting_other_fields() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let path = dir.path().join("nrr_service_state.db");
    let runner = SqliteMigrationRunner::for_state_db(open_connection(&path).expect("state DB"));
    runner.run_pending_migrations().expect("migrate state DB");
    let conn = runner.into_connection();
    let repo = BrowserPolicyRepository::new(&conn);
    let alice = UserPrincipal::from_linux_uid(13);
    let bob = UserPrincipal::from_linux_uid(14);
    let global = BrowserPolicyScope::Global;
    let route = BrowserPolicyScope::Route(RouteRole::Secondary);
    let site = BrowserPolicyScope::Site(BrowserSite::parse("EXAMPLE.TEST.").expect("hostname"));
    let global_profile = BrowserProfile {
        language: Some(BrowserChoice::Configured("en-GB".into())),
        webrtc: Some(BrowserChoice::Configured(
            BrowserWebRtcPreference::DisableNonProxiedUdp,
        )),
        ..Default::default()
    };
    repo.replace(&alice, &global, &global_profile)
        .expect("global");
    repo.replace(
        &alice,
        &route,
        &BrowserProfile {
            language: Some(BrowserChoice::Configured("fr-CA".into())),
            timezone: Some(BrowserChoice::Configured("America/Toronto".into())),
            ..Default::default()
        },
    )
    .expect("route");
    repo.replace(
        &alice,
        &site,
        &BrowserProfile {
            language: Some(BrowserChoice::BrowserDefault),
            ..Default::default()
        },
    )
    .expect("site");
    for scope in [&global, &route, &site] {
        assert_eq!(repo.load(&bob, scope).expect("read second user"), None);
    }
    assert!(repo.load(&UserPrincipal::baseline(), &global).is_err());

    let resolve = || {
        resolve_browser_policy(
            repo.load(&alice, &global)
                .expect("read global")
                .expect("global row"),
            repo.load(&alice, &route).expect("read route"),
            repo.load(&alice, &site).expect("read site"),
        )
    };
    let policy = resolve();
    assert_eq!(
        policy.language,
        Some(ResolvedBrowserChoice {
            choice: BrowserChoice::BrowserDefault,
            source: BrowserPolicySource::Site,
        })
    );
    assert_eq!(
        policy.timezone.expect("timezone").source,
        BrowserPolicySource::Route
    );
    assert_eq!(
        policy.webrtc.expect("webrtc").source,
        BrowserPolicySource::Global
    );

    let invalid = BrowserProfile {
        language: Some(BrowserChoice::Configured(String::new())),
        ..Default::default()
    };
    assert!(repo.replace(&alice, &site, &invalid).is_err());
    assert_eq!(resolve().language, policy.language);
    repo.replace(&alice, &site, &BrowserProfile::default())
        .expect("restore inheritance");
    assert_eq!(repo.load(&alice, &site).expect("read site"), None);
    assert_eq!(
        resolve().language,
        Some(ResolvedBrowserChoice {
            choice: BrowserChoice::Configured("fr-CA".into()),
            source: BrowserPolicySource::Route,
        })
    );
}
