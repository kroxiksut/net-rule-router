//! Durable review-only inbox in the service state database. This repository
//! has no connection to automatic rule candidates, DNS or route enforcement.
//! The caller supplies an authenticated OS principal, and diagnostic evidence
//! comes from a trusted source rather than a requester-supplied claim.

use nrr_domain::managed_policy::ManagedPolicySnapshot;
use nrr_domain::managed_policy_request::{
    ManagedPolicyRequest, ManagedRequestAddress, ManagedRequestDraft, ManagedRequestReason,
    ManagedRequestStatus,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_domain::RouteRole;
use rusqlite::{params, Connection, Params, Row, Transaction, TransactionBehavior};

use crate::error::{StorageError, StorageResult};
use crate::managed_policy::ManagedPolicyRepository;

pub const MAX_PENDING_PER_REQUESTER: i64 = 32;
pub const MAX_RETAINED_REQUESTS: i64 = 512;
pub const PENDING_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;
pub const STATUS_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitManagedRequestOutcome {
    Queued(ManagedPolicyRequest),
    Duplicate(ManagedPolicyRequest),
    StalePolicy,
    NotAllowed,
    RequesterLimit,
    QueueFull,
}

pub struct ManagedPolicyRequestsRepository<'c> {
    conn: &'c Connection,
}

impl<'c> ManagedPolicyRequestsRepository<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self { conn }
    }

    /// Submit to the owner shown to the requester. The recipient and its
    /// revision originate from the active configuration read in this same
    /// write transaction; a transfer cannot redirect an earlier request.
    pub fn submit(
        &self,
        requester: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        draft: &ManagedRequestDraft,
        now_ms: i64,
    ) -> StorageResult<SubmitManagedRequestOutcome> {
        if !requester.has_valid_os_user_key() {
            return Ok(SubmitManagedRequestOutcome::NotAllowed);
        }
        let expires_at = validate_time(now_ms)?
            .checked_add(PENDING_TTL_MS)
            .ok_or_else(|| StorageError::Internal("managed request time overflow".into()))?;
        let tx = self.begin()?;
        let current = ManagedPolicyRepository::new(&tx).get()?;
        if &current != expected_policy {
            return Ok(SubmitManagedRequestOutcome::StalePolicy);
        }
        let Some(owner) = current.effective_owner() else {
            return Ok(SubmitManagedRequestOutcome::NotAllowed);
        };
        if owner == requester {
            return Ok(SubmitManagedRequestOutcome::NotAllowed);
        }
        let revision = stored_revision(&current)?;
        refresh_requests(&tx, &current, now_ms)?;

        let duplicate = select_requests(
            &tx,
            "WHERE requester_principal = ?1 AND owner_principal = ?2 AND owner_revision = ?3
                   AND address_kind = ?4 AND address = ?5 AND desired_route = ?6 AND status = 'pending'",
            params![requester.as_stored(), owner.as_stored(), revision, draft.address().kind().slug(),
                draft.address().value(), draft.desired_route().slug()],
        )?.into_iter().next();
        if let Some(record) = duplicate {
            // Return the stable identity and original evidence/deadline. An
            // endless stream of repeats cannot indefinitely extend retention.
            return commit(tx, SubmitManagedRequestOutcome::Duplicate(record));
        }

        let pending_for_requester: i64 = tx.query_row(
            "SELECT COUNT(*) FROM managed_policy_requests WHERE requester_principal = ?1 AND status = 'pending'",
            params![requester.as_stored()], |r| r.get(0),
        ).map_err(sql_error)?;
        if pending_for_requester >= MAX_PENDING_PER_REQUESTER {
            return commit(tx, SubmitManagedRequestOutcome::RequesterLimit);
        }
        if !make_room(&tx)? {
            return commit(tx, SubmitManagedRequestOutcome::QueueFull);
        }

        let reason = draft.reason();
        let evidence = reason.evidence();
        tx.execute(
            "INSERT INTO managed_policy_requests
                 (requester_principal, owner_principal, owner_revision, address_kind, address,
                  desired_route, reason, evidence, http_status, created_at, expires_at, status, status_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending', ?10)",
            params![requester.as_stored(), owner.as_stored(), revision, draft.address().kind().slug(),
                draft.address().value(), draft.desired_route().slug(), reason.slug(),
                evidence.map_or("none", |e| e.slug()), evidence.and_then(|e| e.http_status()),
                now_ms, expires_at],
        ).map_err(sql_error)?;
        let record = select_requests(&tx, "WHERE id = ?1", params![tx.last_insert_rowid()])?
            .into_iter()
            .next()
            .ok_or_else(invalid_record)?;
        commit(tx, SubmitManagedRequestOutcome::Queued(record))
    }

    /// The requester may see only their own retained status, including after
    /// a handover or after managed mode was disabled.
    pub fn list_for_requester(
        &self,
        requester: &UserPrincipal,
        now_ms: i64,
    ) -> StorageResult<Vec<ManagedPolicyRequest>> {
        if !requester.has_valid_os_user_key() {
            return Err(StorageError::Internal(
                "invalid managed request requester".into(),
            ));
        }
        validate_time(now_ms)?;
        let tx = self.begin()?;
        let current = ManagedPolicyRepository::new(&tx).get()?;
        refresh_requests(&tx, &current, now_ms)?;
        let records = select_requests(
            &tx,
            "WHERE requester_principal = ?1",
            params![requester.as_stored()],
        )?;
        commit(tx, records)
    }

    /// Only the currently appointed owner may inspect their inbox. A stale
    /// snapshot, disabled mode or another identity returns no queue at all.
    /// Rows from a prior appointment never become visible to the new owner.
    pub fn list_for_owner(
        &self,
        viewer: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        now_ms: i64,
    ) -> StorageResult<Option<Vec<ManagedPolicyRequest>>> {
        validate_time(now_ms)?;
        let tx = self.begin()?;
        let current = ManagedPolicyRepository::new(&tx).get()?;
        if &current != expected_policy || current.effective_owner() != Some(viewer) {
            return Ok(None);
        }
        refresh_requests(&tx, &current, now_ms)?;
        let records = select_requests(
            &tx,
            "WHERE owner_principal = ?1 AND owner_revision = ?2",
            params![viewer.as_stored(), stored_revision(&current)?],
        )?;
        commit(tx, Some(records))
    }

    fn begin(&self) -> StorageResult<Transaction<'c>> {
        Transaction::new_unchecked(self.conn, TransactionBehavior::Immediate).map_err(sql_error)
    }
}

pub(crate) fn validate_time(now_ms: i64) -> StorageResult<i64> {
    if now_ms < 0 {
        return Err(StorageError::Internal(
            "invalid managed request time".into(),
        ));
    }
    Ok(now_ms)
}

pub(crate) fn stored_revision(policy: &ManagedPolicySnapshot) -> StorageResult<i64> {
    i64::try_from(policy.revision())
        .map_err(|_| StorageError::Internal("invalid managed policy revision for request".into()))
}

pub(crate) fn refresh_requests(
    conn: &Connection,
    current: &ManagedPolicySnapshot,
    now_ms: i64,
) -> StorageResult<()> {
    conn.execute(
        "UPDATE managed_policy_requests SET status = 'expired', status_at = expires_at
         WHERE status = 'pending' AND expires_at <= ?1 AND NOT EXISTS (
            SELECT 1 FROM managed_policy_request_decisions AS decision
            WHERE decision.request_id = managed_policy_requests.id)",
        params![now_ms],
    )
    .map_err(sql_error)?;
    conn.execute(
        "UPDATE managed_policy_requests SET status = 'owner-changed', status_at = MAX(created_at, ?3)
         WHERE status = 'pending' AND (owner_revision != ?1 OR owner_principal IS NOT ?2)",
        params![stored_revision(current)?, current.effective_owner().map(UserPrincipal::as_stored), now_ms],
    ).map_err(sql_error)?;
    conn.execute(
        "DELETE FROM managed_policy_requests WHERE status != 'pending' AND status_at <= ?1",
        params![now_ms.saturating_sub(STATUS_TTL_MS)],
    )
    .map_err(sql_error)?;
    Ok(())
}

fn make_room(conn: &Connection) -> StorageResult<bool> {
    let count = request_count(conn)?;
    if count < MAX_RETAINED_REQUESTS {
        return Ok(true);
    }
    // At saturation, an old terminal status is the only dispensable row. No
    // requester can displace an unanswered request from another user.
    conn.execute(
        "DELETE FROM managed_policy_requests WHERE id IN (
            SELECT id FROM managed_policy_requests WHERE status != 'pending'
            ORDER BY status_at, id LIMIT ?1)",
        params![count - MAX_RETAINED_REQUESTS + 1],
    )
    .map_err(sql_error)?;
    Ok(request_count(conn)? < MAX_RETAINED_REQUESTS)
}

fn request_count(conn: &Connection) -> StorageResult<i64> {
    conn.query_row("SELECT COUNT(*) FROM managed_policy_requests", [], |r| {
        r.get(0)
    })
    .map_err(sql_error)
}

/// Internal read conditions are static SQL; the data is bound through params.
/// Even a damaged database cannot cause an unbounded returned collection.
pub(crate) fn select_requests(
    conn: &Connection,
    condition: &str,
    bindings: impl Params,
) -> StorageResult<Vec<ManagedPolicyRequest>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT id, requester_principal, owner_principal, owner_revision, address_kind, address,
                desired_route, reason, evidence, http_status, created_at, expires_at, status, status_at
         FROM managed_policy_requests {condition} ORDER BY id LIMIT {MAX_RETAINED_REQUESTS}"
    )).map_err(sql_error)?;
    let mut rows = stmt.query(bindings).map_err(sql_error)?;
    let mut records = Vec::new();
    while let Some(row) = rows.next().map_err(sql_error)? {
        records.push(decode(row)?);
    }
    Ok(records)
}

fn decode(row: &Row<'_>) -> StorageResult<ManagedPolicyRequest> {
    let id: i64 = row.get(0).map_err(sql_error)?;
    let requester = decode_principal(row.get(1).map_err(sql_error)?)?;
    let owner = decode_principal(row.get(2).map_err(sql_error)?)?;
    let revision: i64 = row.get(3).map_err(sql_error)?;
    let owner_revision = u64::try_from(revision).map_err(|_| invalid_record())?;
    let address_kind: String = row.get(4).map_err(sql_error)?;
    let raw_address: String = row.get(5).map_err(sql_error)?;
    let address = ManagedRequestAddress::parse(&raw_address).ok_or_else(invalid_record)?;
    if address.kind().slug() != address_kind || address.value() != raw_address {
        return Err(invalid_record());
    }
    let route: String = row.get(6).map_err(sql_error)?;
    let desired_route = match route.as_str() {
        "primary" => RouteRole::Primary,
        "secondary" => RouteRole::Secondary,
        _ => return Err(invalid_record()),
    };
    let reason: String = row.get(7).map_err(sql_error)?;
    let evidence: String = row.get(8).map_err(sql_error)?;
    let status: Option<i64> = row.get(9).map_err(sql_error)?;
    let http_status = status
        .map(u16::try_from)
        .transpose()
        .map_err(|_| invalid_record())?;
    let reason = ManagedRequestReason::from_parts(&reason, &evidence, http_status)
        .ok_or_else(invalid_record)?;
    let draft =
        ManagedRequestDraft::new(address, desired_route, reason).ok_or_else(invalid_record)?;
    let created_at_ms: i64 = row.get(10).map_err(sql_error)?;
    let expires_at_ms: i64 = row.get(11).map_err(sql_error)?;
    let status_slug: String = row.get(12).map_err(sql_error)?;
    let status = ManagedRequestStatus::from_slug(&status_slug).ok_or_else(invalid_record)?;
    let status_at_ms: i64 = row.get(13).map_err(sql_error)?;
    if id <= 0
        || requester == owner
        || created_at_ms < 0
        || expires_at_ms <= created_at_ms
        || status_at_ms < created_at_ms
    {
        return Err(invalid_record());
    }
    Ok(ManagedPolicyRequest {
        id,
        requester,
        owner,
        owner_revision,
        draft,
        created_at_ms,
        expires_at_ms,
        status,
        status_at_ms,
    })
}

fn decode_principal(value: String) -> StorageResult<UserPrincipal> {
    let principal = UserPrincipal::from_stored(&value).map_err(|_| invalid_record())?;
    if !principal.has_valid_os_user_key() {
        return Err(invalid_record());
    }
    Ok(principal)
}

fn invalid_record() -> StorageError {
    StorageError::Internal("invalid managed request record".into())
}

fn sql_error(error: rusqlite::Error) -> StorageError {
    StorageError::Internal(format!("managed policy requests: {error}"))
}

pub(crate) fn commit<T>(tx: Transaction<'_>, value: T) -> StorageResult<T> {
    tx.commit().map_err(sql_error)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{open_connection, SqliteMigrationRunner};
    use crate::repository::MigrationRunner;
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_domain::managed_policy_request::{
        ManagedRequestDiagnosticEvidence, ManagedRequestManualReason,
    };

    fn migrated(conn: Connection) -> Connection {
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate");
        runner.into_connection()
    }

    fn principal(uid: u32) -> UserPrincipal {
        UserPrincipal::from_linux_uid(uid)
    }

    fn policy(conn: &Connection, owner: Option<UserPrincipal>, now: i64) -> ManagedPolicySnapshot {
        let repo = ManagedPolicyRepository::new(conn);
        let current = repo.get().expect("old policy");
        let next = ManagedPolicyConfiguration::new(owner.is_some(), owner).expect("new policy");
        assert!(repo
            .compare_and_set(&current, &next, now)
            .expect("change policy"));
        repo.get().expect("current policy")
    }

    fn draft(host: &str) -> ManagedRequestDraft {
        ManagedRequestDraft::new(
            ManagedRequestAddress::parse(host).expect("address"),
            RouteRole::Secondary,
            ManagedRequestReason::Manual(ManagedRequestManualReason::AccessNeeded),
        )
        .expect("draft")
    }

    fn queued(outcome: SubmitManagedRequestOutcome) -> ManagedPolicyRequest {
        match outcome {
            SubmitManagedRequestOutcome::Queued(request) => request,
            other => panic!("expected a new request, got {other:?}"),
        }
    }

    #[test]
    fn managed_request_in_flight_decision_is_not_expired_by_a_concurrent_reader() {
        let conn = migrated(Connection::open_in_memory().expect("DB"));
        let owner = principal(1000);
        let requester = principal(1001);
        let active = policy(&conn, Some(owner), 1);
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        let request = queued(
            repo.submit(&requester, &active, &draft("site.example"), 2)
                .expect("queue"),
        );
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS managed_policy_request_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, request_id INTEGER NOT NULL UNIQUE,
            reviewed_base TEXT NOT NULL, address_kind TEXT NOT NULL, address TEXT NOT NULL,
            desired_route TEXT NOT NULL, claimed_at INTEGER NOT NULL, activated_revision TEXT,
            activated_hash TEXT, decision_kind TEXT)",
        )
        .expect("simulate durable claim table");
        conn.execute("INSERT INTO managed_policy_request_decisions (request_id, reviewed_base, address_kind, address, desired_route, claimed_at)
            VALUES (?1, '', 'host', 'site.example', 'secondary', ?2)", params![request.id, request.expires_at_ms - 1]).expect("owner began approval");
        let after = repo
            .list_for_requester(&requester, request.expires_at_ms + 1)
            .expect("poll while approval is in flight");
        assert_eq!(after[0].status, ManagedRequestStatus::Pending);
    }

    #[test]
    fn managed_request_duplicate_is_stable_and_the_own_inbox_survives_restart() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("state.db");
        let conn = migrated(open_connection(&path).expect("open"));
        let owner = principal(1000);
        let requester = principal(1001);
        let other_requester = principal(1002);
        let active = policy(&conn, Some(owner.clone()), 1);
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        let first = queued(
            repo.submit(&requester, &active, &draft("SITE.example."), 100)
                .expect("submit"),
        );
        let duplicate = repo
            .submit(&requester, &active, &draft("site.example"), 200)
            .expect("repeat");
        assert_eq!(
            duplicate,
            SubmitManagedRequestOutcome::Duplicate(first.clone())
        );
        let evidence = ManagedRequestReason::SiteUnavailable(
            ManagedRequestDiagnosticEvidence::AlternateVerifiedHttp { status: 503 },
        );
        let diagnostic = ManagedRequestDraft::new(
            ManagedRequestAddress::parse("site.example").expect("address"),
            RouteRole::Secondary,
            evidence,
        )
        .expect("diagnostic draft");
        let second = queued(
            repo.submit(&other_requester, &active, &diagnostic, 201)
                .expect("other request"),
        );
        assert_ne!(first.id, second.id);
        assert_eq!(second.draft.reason(), evidence);
        assert_eq!(
            repo.list_for_requester(&requester, 202).expect("own"),
            vec![first.clone()]
        );
        assert!(repo
            .list_for_owner(&requester, &active, 202)
            .expect("unappointed")
            .is_none());
        assert_eq!(
            repo.list_for_owner(&owner, &active, 202)
                .expect("owner")
                .expect("inbox"),
            vec![first.clone(), second.clone()]
        );
        let automatic: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM auto_rule_pending_candidates",
                [],
                |r| r.get(0),
            )
            .expect("automatic queue");
        assert_eq!(automatic, 0);
        drop(conn);
        let conn = migrated(open_connection(&path).expect("reopen"));
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        assert_eq!(
            repo.list_for_owner(&owner, &active, 203)
                .expect("after restart")
                .expect("owner inbox"),
            vec![first, second]
        );
    }

    #[test]
    fn managed_request_owner_transfer_and_return_cannot_reveal_or_reuse_old_requests() {
        let conn = migrated(Connection::open_in_memory().expect("open"));
        let owner_a = principal(1000);
        let owner_b = principal(1002);
        let requester = principal(1001);
        let active_a = policy(&conn, Some(owner_a.clone()), 1);
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        let first = queued(
            repo.submit(&requester, &active_a, &draft("site.example"), 100)
                .expect("submit"),
        );
        let active_b = policy(&conn, Some(owner_b.clone()), 101);
        assert!(repo
            .list_for_owner(&owner_a, &active_a, 102)
            .expect("old owner")
            .is_none());
        assert!(repo
            .list_for_owner(&owner_b, &active_b, 102)
            .expect("new owner")
            .expect("inbox")
            .is_empty());
        let returned_a = policy(&conn, Some(owner_a.clone()), 103);
        assert_eq!(active_a.configuration(), returned_a.configuration());
        assert_eq!(
            repo.submit(&requester, &active_a, &draft("other.example"), 104)
                .expect("stale submit"),
            SubmitManagedRequestOutcome::StalePolicy
        );
        assert!(repo
            .list_for_owner(&owner_a, &returned_a, 104)
            .expect("returned owner")
            .expect("inbox")
            .is_empty());
        let visible = repo
            .list_for_requester(&requester, 105)
            .expect("requester's history");
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].id, first.id);
        assert_eq!(visible[0].status, ManagedRequestStatus::OwnerChanged);
        let fresh = queued(
            repo.submit(&requester, &returned_a, &draft("site.example"), 106)
                .expect("fresh request"),
        );
        assert_ne!(fresh.id, first.id);
        assert_eq!(fresh.owner_revision, returned_a.revision());
    }

    #[test]
    fn managed_request_caps_keep_existing_pending_requests_and_expiry_makes_room() {
        let conn = migrated(Connection::open_in_memory().expect("open"));
        let owner = principal(1000);
        let active = policy(&conn, Some(owner.clone()), 1);
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        let authors = MAX_RETAINED_REQUESTS / MAX_PENDING_PER_REQUESTER;
        let mut first_id = 0;
        for author in 0..authors {
            let requester = principal(2000 + author as u32);
            for index in 0..MAX_PENDING_PER_REQUESTER {
                let record = queued(
                    repo.submit(
                        &requester,
                        &active,
                        &draft(&format!("site-{index}.example")),
                        100,
                    )
                    .expect("within cap"),
                );
                if author == 0 && index == 0 {
                    first_id = record.id;
                }
            }
        }
        let first = principal(2000);
        assert_eq!(
            repo.submit(&first, &active, &draft("extra.example"), 101)
                .expect("requester cap"),
            SubmitManagedRequestOutcome::RequesterLimit
        );
        assert!(
            matches!(repo.submit(&first, &active, &draft("site-0.example"), 101).expect("duplicate at cap"),
            SubmitManagedRequestOutcome::Duplicate(record) if record.id == first_id)
        );
        let new_requester = principal(9000);
        assert_eq!(
            repo.submit(&new_requester, &active, &draft("new.example"), 102)
                .expect("machine cap"),
            SubmitManagedRequestOutcome::QueueFull
        );
        assert_eq!(
            request_count(&conn).expect("bounded size"),
            MAX_RETAINED_REQUESTS
        );
        let deadline = 100 + PENDING_TTL_MS;
        let new_record = queued(
            repo.submit(&new_requester, &active, &draft("new.example"), deadline)
                .expect("room after expiration"),
        );
        assert!(new_record.id > first_id);
        assert_eq!(
            request_count(&conn).expect("bounded size"),
            MAX_RETAINED_REQUESTS
        );
        let former = repo
            .list_for_requester(&first, deadline)
            .expect("retained statuses");
        assert_eq!(former.len() as i64, MAX_PENDING_PER_REQUESTER - 1);
        assert!(former
            .iter()
            .all(|r| r.status == ManagedRequestStatus::Expired));
        let later = deadline + STATUS_TTL_MS;
        assert!(repo
            .list_for_requester(&first, later)
            .expect("old statuses purged")
            .is_empty());
        assert_eq!(request_count(&conn).expect("expired history removed"), 1);
    }

    #[test]
    fn managed_request_disabled_policy_and_invalid_identity_never_create_a_request() {
        let conn = migrated(Connection::open_in_memory().expect("open"));
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        let owner = principal(1000);
        let requester = principal(1001);
        let disabled = ManagedPolicyRepository::new(&conn).get().expect("disabled");
        let request = draft("site.example");
        assert_eq!(
            repo.submit(&requester, &disabled, &request, 1)
                .expect("disabled submit"),
            SubmitManagedRequestOutcome::NotAllowed
        );
        let active = policy(&conn, Some(owner.clone()), 2);
        assert_eq!(
            repo.submit(&owner, &active, &request, 3)
                .expect("self request"),
            SubmitManagedRequestOutcome::NotAllowed
        );
        assert_eq!(
            repo.submit(&UserPrincipal::baseline(), &active, &request, 3)
                .expect("baseline"),
            SubmitManagedRequestOutcome::NotAllowed
        );
        assert!(repo
            .submit(&requester, &active, &request, i64::MAX)
            .is_err());
        assert!(repo
            .list_for_requester(&UserPrincipal::baseline(), 3)
            .is_err());
        assert_eq!(request_count(&conn).expect("no request"), 0);
    }
}
