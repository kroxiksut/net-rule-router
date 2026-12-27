use super::*;

const KEY: [u8; 32] = [0x42; 32];

fn rules(revision: &str) -> ActiveRules {
    ActiveRules {
        revision: revision.into(),
        hash: format!("h-{revision}"),
    }
}

fn set(entries: &[(&str, &str)]) -> ActiveSet {
    entries
        .iter()
        .map(|(p, r)| ((*p).to_owned(), rules(r)))
        .collect()
}

fn stored(entries: &[(&str, &str)]) -> Vec<u8> {
    AnchorRecord::of(set(entries)).encode(&KEY)
}

#[test]
fn a_deleted_active_row_disagrees_with_the_record() {
    let check = check_at_boot(
        &set(&[("base", "b1")]),
        Some(&stored(&[("base", "b1"), ("S-1", "r2")])),
        &KEY,
    );
    let Some(AnchorAlert::Disagrees(found)) = check.alert else {
        panic!("a vanished rule set went unnoticed: {check:?}");
    };
    assert_eq!(
        found,
        vec![Disagreement {
            principal: "S-1".into(),
            recorded: Some(rules("r2")),
            found: None,
        }]
    );
    assert_eq!(
        check.start.expect("kept").active.get("S-1"),
        Some(&rules("r2")),
        "the record keeps what was lost until an administrator accepts it"
    );
}

#[test]
fn an_older_copy_of_the_database_disagrees_with_the_record() {
    let check = check_at_boot(
        &set(&[("S-1", "r1")]),
        Some(&stored(&[("S-1", "r2")])),
        &KEY,
    );
    assert!(
        matches!(check.alert, Some(AnchorAlert::Disagrees(ref d)) if d.len() == 1),
        "{check:?}"
    );
}

#[test]
fn rules_the_record_never_named_disagree_too() {
    let check = check_at_boot(&set(&[("S-1", "r1")]), Some(&stored(&[])), &KEY);
    assert!(matches!(check.alert, Some(AnchorAlert::Disagrees(_))));
}

#[test]
fn an_install_from_before_the_record_is_not_an_alert() {
    let found = set(&[("S-1", "r1")]);
    let check = check_at_boot(&found, None, &KEY);
    assert_eq!(check.alert, None);
    assert!(check.rewrite);
    assert_eq!(check.start.expect("start").active, found);
}

#[test]
fn a_record_under_another_key_is_an_alert_and_not_trusted() {
    let forged = AnchorRecord::of(set(&[("S-1", "r1")])).encode(&[0x11; 32]);
    let check = check_at_boot(&set(&[("S-1", "r1")]), Some(&forged), &KEY);
    assert!(
        matches!(check.alert, Some(AnchorAlert::Unverifiable { .. })),
        "{check:?}"
    );
    assert_eq!(check.start, None, "nothing it says is kept");
}

#[test]
fn a_record_cut_short_or_reshaped_is_unverifiable() {
    let good = stored(&[("S-1", "r1")]);
    for bad in [
        Vec::new(),
        good[..HMAC_BYTE_LEN].to_vec(),
        good[..good.len() - 1].to_vec(),
        // Still a well-formed record, naming another revision.
        {
            let mut reshaped = good.clone();
            let at = reshaped
                .windows(4)
                .position(|w| w == b"\"r1\"")
                .expect("the revision in the payload");
            reshaped[at + 2] = b'0';
            reshaped
        },
    ] {
        let check = check_at_boot(&set(&[("S-1", "r1")]), Some(&bad), &KEY);
        assert!(
            matches!(check.alert, Some(AnchorAlert::Unverifiable { .. })),
            "{} bytes passed",
            bad.len()
        );
    }
}

#[test]
fn a_commit_cut_off_before_the_rewrite_is_taken_from_the_database() {
    let mut record = AnchorRecord::of(set(&[("S-1", "r1"), ("S-2", "q1")]));
    record.pending.insert("S-1".into());
    let check = check_at_boot(
        &set(&[("S-1", "r2"), ("S-2", "q1")]),
        Some(&record.encode(&KEY)),
        &KEY,
    );
    assert_eq!(check.alert, None);
    assert!(check.rewrite);
    let start = check.start.expect("start");
    assert_eq!(start.active.get("S-1"), Some(&rules("r2")));
    assert!(start.pending.is_empty());
}

#[test]
fn a_pending_commit_does_not_excuse_another_principal() {
    let mut record = AnchorRecord::of(set(&[("S-1", "r1"), ("S-2", "q1")]));
    record.pending.insert("S-1".into());
    let check = check_at_boot(&set(&[("S-1", "r2")]), Some(&record.encode(&KEY)), &KEY);
    let Some(AnchorAlert::Disagrees(found)) = check.alert else {
        panic!("{check:?}");
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].principal, "S-2");
}

#[test]
fn the_same_incident_keeps_its_alert_id_across_starts() {
    let record = stored(&[("S-1", "r2")]);
    let found = set(&[("S-1", "r1")]);
    let first = check_at_boot(&found, Some(&record), &KEY)
        .alert
        .expect("alert");
    let again = check_at_boot(&found, Some(&record), &KEY)
        .alert
        .expect("alert");
    assert_eq!(first.alert_id(), again.alert_id());
    let other = check_at_boot(&set(&[]), Some(&record), &KEY)
        .alert
        .expect("alert");
    assert_ne!(
        first.alert_id(),
        other.alert_id(),
        "a new incident, a new id"
    );
}
struct RefuseUnexpectedAnchorWrite(std::sync::atomic::AtomicUsize);

impl KeyStore for RefuseUnexpectedAnchorWrite {
    fn load(&self) -> Result<Option<Vec<u8>>, nrr_platform_api::PlatformError> {
        Ok(None)
    }
    fn save(&self, _: &[u8]) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn delete(&self) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn save_resign_marker(&self, _: &[u8]) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn load_resign_marker(&self) -> Result<Option<Vec<u8>>, nrr_platform_api::PlatformError> {
        Ok(None)
    }
    fn delete_resign_marker(&self) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn save_rules_anchor(&self, _: &[u8]) -> Result<(), nrr_platform_api::PlatformError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn load_rules_anchor(&self) -> Result<Option<Vec<u8>>, nrr_platform_api::PlatformError> {
        Ok(None)
    }
}

#[test]
fn rerecord_must_not_accept_rules_while_another_principal_is_in_flight() {
    let conn = Connection::open_in_memory().expect("sqlite");
    conn.execute_batch("CREATE TABLE revisions (principal TEXT, revision_id TEXT, content_hash TEXT, status TEXT); INSERT INTO revisions VALUES ('S-1','r1','h-r1','active');").expect("fixture");
    let conn = Mutex::new(conn);
    let store = Arc::new(RefuseUnexpectedAnchorWrite(0.into()));
    let anchor = RulesAnchor::new(
        store.clone(),
        KEY.to_vec(),
        Some(AnchorRecord::of(set(&[("S-1", "r1")]))),
    );
    anchor.lock().in_flight.insert("S-2".into(), 1);
    let outcome = anchor.re_record(&conn);
    assert!(
        outcome.is_err(),
        "an in-flight change must prevent acceptance"
    );
    assert_eq!(
        store.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no anchor write is permitted"
    );
}

#[test]
fn rerecord_must_not_accept_rules_while_all_principals_are_in_flight() {
    let conn = Connection::open_in_memory().expect("sqlite");
    conn.execute_batch("CREATE TABLE revisions (principal TEXT, revision_id TEXT, content_hash TEXT, status TEXT); INSERT INTO revisions VALUES ('S-1','r1','h-r1','active');").expect("fixture");
    let conn = Mutex::new(conn);
    let store = Arc::new(RefuseUnexpectedAnchorWrite(0.into()));
    let anchor = RulesAnchor::new(
        store.clone(),
        KEY.to_vec(),
        Some(AnchorRecord::of(set(&[("S-1", "r1")]))),
    );
    anchor.lock().every_in_flight = 1;
    let outcome = anchor.re_record(&conn);
    assert!(
        outcome.is_err(),
        "an all-principal change must prevent acceptance"
    );
    assert_eq!(
        store.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no anchor write is permitted"
    );
}
struct ConcurrentAnchorStore(std::sync::Mutex<Vec<Vec<u8>>>);

#[test]
fn ctl_review_refuses_changed_or_unreadable_books_before_writing_anchor() {
    use sha2::{Digest, Sha256};
    let db = Connection::open_in_memory().expect("sqlite");
    db.execute_batch("CREATE TABLE revisions (principal TEXT, revision_id TEXT, content_hash TEXT, rules_json TEXT, status TEXT)")
        .expect("fixture");
    let book = r#"{"schema-version":1,"primary":[],"secondary":[]}"#;
    let hash = format!("{:x}", Sha256::digest(book.as_bytes()));
    db.execute(
        "INSERT INTO revisions VALUES ('S-1','r1',?1,?2,'active')",
        rusqlite::params![hash, book],
    )
    .expect("insert");
    let conn = Mutex::new(db);
    let reviewed = read_ctl_active_rules(&conn.lock().expect("database")).expect("review");
    let store = Arc::new(ConcurrentAnchorStore(Mutex::new(Vec::new())));
    let anchor = RulesAnchor::new(
        store.clone(),
        KEY.to_vec(),
        Some(AnchorRecord::of(set(&[("S-1", "r1")]))),
    );
    conn.lock()
        .expect("database")
        .execute("UPDATE revisions SET rules_json = '{broken'", [])
        .expect("corrupt");
    assert!(read_ctl_active_rules(&conn.lock().expect("database")).is_none());
    assert!(anchor
        .re_record_ctl_checked(&conn, &reviewed, || -> () {
            panic!("stale review committed")
        })
        .is_err());
    assert!(store.0.lock().expect("store").is_empty());
    conn.lock()
        .expect("database")
        .execute("UPDATE revisions SET rules_json = ?1", [book])
        .expect("restore");
    anchor
        .re_record_ctl_checked(&conn, &reviewed, || ())
        .expect("unchanged review");
    assert_eq!(store.0.lock().expect("store").len(), 1);
}

#[test]
fn reviewed_rules_must_still_match_before_acknowledgement_writes_anchor() {
    let db = Connection::open_in_memory().expect("sqlite");
    db.execute_batch("CREATE TABLE revisions (principal TEXT, revision_id TEXT, content_hash TEXT, status TEXT); INSERT INTO revisions VALUES ('S-1','r2','h-r2','active');").expect("fixture");
    let conn = Mutex::new(db);
    let store = Arc::new(ConcurrentAnchorStore(Mutex::new(Vec::new())));
    let anchor = RulesAnchor::new(
        store.clone(),
        KEY.to_vec(),
        Some(AnchorRecord::of(set(&[("S-1", "r1")]))),
    );
    assert!(anchor
        .re_record_checked(&conn, &set(&[("S-1", "r1")]))
        .is_err());
    assert!(
        store.0.lock().expect("store lock").is_empty(),
        "stale review must not write an anchor"
    );
    anchor
        .re_record_checked(&conn, &set(&[("S-1", "r2")]))
        .expect("current review");
    assert_eq!(store.0.lock().expect("store lock").len(), 1);
}

impl KeyStore for ConcurrentAnchorStore {
    fn load(&self) -> Result<Option<Vec<u8>>, nrr_platform_api::PlatformError> {
        Ok(None)
    }
    fn save(&self, _: &[u8]) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn delete(&self) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn save_resign_marker(&self, _: &[u8]) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn load_resign_marker(&self) -> Result<Option<Vec<u8>>, nrr_platform_api::PlatformError> {
        Ok(None)
    }
    fn delete_resign_marker(&self) -> Result<(), nrr_platform_api::PlatformError> {
        Ok(())
    }
    fn save_rules_anchor(&self, bytes: &[u8]) -> Result<(), nrr_platform_api::PlatformError> {
        self.0.lock().expect("store lock").push(bytes.to_vec());
        Ok(())
    }
    fn load_rules_anchor(&self) -> Result<Option<Vec<u8>>, nrr_platform_api::PlatformError> {
        Ok(self.0.lock().expect("store lock").last().cloned())
    }
}

#[test]
fn rerecord_refuses_real_concurrent_other_principal_commit_then_recovers() {
    use std::sync::mpsc;
    use std::time::Duration;
    let db = Connection::open_in_memory().expect("sqlite");
    db.execute_batch("CREATE TABLE revisions (principal TEXT, revision_id TEXT, content_hash TEXT, status TEXT); INSERT INTO revisions VALUES ('S-1','r1','h-r1','active'); INSERT INTO revisions VALUES ('S-2','r2','h-r2','active');").expect("fixture");
    let conn = Arc::new(Mutex::new(db));
    let store = Arc::new(ConcurrentAnchorStore(Mutex::new(Vec::new())));
    let anchor = Arc::new(RulesAnchor::new(
        store.clone(),
        KEY.to_vec(),
        Some(AnchorRecord::of(set(&[("S-1", "r1"), ("S-2", "r2")]))),
    ));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let worker_anchor = anchor.clone();
    let worker_conn = conn.clone();
    let worker = std::thread::spawn(move || {
        let out: Result<(), String> = worker_anchor.change(&worker_conn, &AnchorScope::one("S-2"), || {
            entered_tx.send(()).map_err(|e| e.to_string())?;
            release_rx.recv_timeout(Duration::from_secs(10)).map_err(|e| e.to_string())?;
            worker_conn.lock().map_err(|e| e.to_string())?.execute("UPDATE revisions SET revision_id='r3', content_hash='h-r3' WHERE principal='S-2'", []).map_err(|e| e.to_string())?;
            Ok(())
        });
        done_tx.send(out).expect("report worker result");
    });
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the real change closure must start");
    let writes_before = store.0.lock().expect("store lock").len();
    assert!(
        writes_before >= 1,
        "the real change must save its pending anchor before entering the closure"
    );
    let (review_tx, review_rx) = mpsc::channel();
    let review_anchor = anchor.clone();
    let review_conn = conn.clone();
    let review_store = store.clone();
    let reviewer = std::thread::spawn(move || {
        let result = review_anchor.re_record(&review_conn);
        let writes_after = review_store.0.lock().expect("store lock").len();
        review_tx
            .send((result, writes_after))
            .expect("report review result");
    });
    let during = review_rx.recv_timeout(Duration::from_secs(3));
    // Always release the worker before asserting, including timeout/RED paths.
    release_tx.send(()).expect("release worker");
    let completed = done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("change must finish");
    worker.join().expect("change thread must not panic");
    reviewer.join().expect("review thread must not panic");
    completed.expect("change must successfully commit");
    let (result, writes_after) = during.expect("review must refuse without waiting for commit");
    assert!(result.is_err(), "in-flight review must fail");
    assert_eq!(
        writes_after, writes_before,
        "refused review must not write the anchor"
    );
    anchor
        .re_record(&conn)
        .expect("review must recover after completed change");
    let bytes = store
        .0
        .lock()
        .expect("store lock")
        .last()
        .cloned()
        .expect("anchor saved");
    let record = AnchorRecord::decode(&bytes, &KEY).expect("anchor authentic");
    assert_eq!(
        record.active.get("S-2"),
        Some(&rules("r3")),
        "retry must record the completed change"
    );
}
