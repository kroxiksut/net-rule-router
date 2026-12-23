//! Durable owner decisions for the review-only managed policy inbox.

use nrr_domain::managed_policy::ManagedPolicySnapshot;
use nrr_domain::managed_policy_request::{
    ManagedPolicyRequest, ManagedRequestAddress, ManagedRequestStatus,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_domain::RouteRole;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::error::{StorageError, StorageResult};
use crate::managed_policy::ManagedPolicyRepository;
use crate::managed_policy_requests::{
    commit, refresh_requests, select_requests, stored_revision, validate_time,
};
use crate::revisions::{RevisionRecord, RevisionsRepository};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRequestApproval {
    pub attempt_id: i64,
    pub request: ManagedPolicyRequest,
    pub reviewed_base: String,
    pub address: ManagedRequestAddress,
    pub route: RouteRole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRequestApprovalDraft {
    pub request_id: i64,
    pub reviewed_base: String,
    pub address: ManagedRequestAddress,
    pub route: RouteRole,
}

impl ManagedRequestApproval {
    pub fn correlation_id(&self) -> String {
        format!("managed-request-{}-{}", self.request.id, self.attempt_id)
    }

    pub fn rule_id(&self) -> String {
        self.correlation_id()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagedRequestDecisionOutcome {
    Claimed(ManagedRequestApproval),
    InFlight(ManagedRequestApproval),
    Decided(ManagedPolicyRequest),
    Released,
    StalePolicy,
    StaleBook,
    Busy,
    Conflict,
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedRequestActivationKind {
    Activated,
    AlreadyFulfilled,
}

impl ManagedRequestActivationKind {
    fn slug(self) -> &'static str {
        match self {
            Self::Activated => "activated",
            Self::AlreadyFulfilled => "already-fulfilled",
        }
    }
}

/// A checked active revision, supplied by the normal service activation path.
/// This describes the committed book, not the OS enforcement of its traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRequestActivation {
    pub kind: ManagedRequestActivationKind,
    pub revision_id: String,
    pub content_hash: String,
}

pub struct ManagedPolicyRequestDecisionsRepository<'c> {
    conn: &'c Connection,
}

impl<'c> ManagedPolicyRequestDecisionsRepository<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self { conn }
    }

    /// Begin exactly one approval against the committed book the owner saw.
    /// An existing claim is returned for reconciliation and never re-issued.
    pub fn claim_approval(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        draft: &ManagedRequestApprovalDraft,
        now_ms: i64,
    ) -> StorageResult<ManagedRequestDecisionOutcome> {
        validate_time(now_ms)?;
        if !valid_base(&draft.reviewed_base) {
            return Err(invalid("invalid reviewed book revision"));
        }
        let tx = self.begin()?;
        if !check_owner(&tx, owner, expected_policy)? {
            return Ok(ManagedRequestDecisionOutcome::StalePolicy);
        }
        refresh_requests(&tx, expected_policy, now_ms)?;
        let Some(request) = read_request(&tx, draft.request_id, owner, expected_policy)? else {
            return commit(tx, ManagedRequestDecisionOutcome::NotFound);
        };
        if request.status != ManagedRequestStatus::Pending {
            return commit(tx, ManagedRequestDecisionOutcome::Decided(request));
        }
        if let Some(claim) = read_claim(&tx, request.clone())? {
            let outcome = if claim.reviewed_base == draft.reviewed_base
                && claim.address == draft.address
                && claim.route == draft.route
            {
                ManagedRequestDecisionOutcome::InFlight(claim)
            } else {
                ManagedRequestDecisionOutcome::Conflict
            };
            return commit(tx, outcome);
        }
        if committed_base(&tx, owner)? != draft.reviewed_base {
            return commit(tx, ManagedRequestDecisionOutcome::StaleBook);
        }
        tx.execute(
            "INSERT INTO managed_policy_request_decisions (
            request_id, reviewed_base, address_kind, address, desired_route, claimed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                request.id,
                draft.reviewed_base,
                draft.address.kind().slug(),
                draft.address.value(),
                draft.route.slug(),
                now_ms.max(request.created_at_ms)
            ],
        )
        .map_err(sql_error)?;
        let claim = read_claim(&tx, request)?.ok_or_else(|| invalid("new claim missing"))?;
        commit(tx, ManagedRequestDecisionOutcome::Claimed(claim))
    }

    /// Reject without ever entering the rule writer. An in-flight approval
    /// must first be reconciled, so a reject cannot hide an applied change.
    pub fn reject(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        request_id: i64,
        now_ms: i64,
    ) -> StorageResult<ManagedRequestDecisionOutcome> {
        validate_time(now_ms)?;
        let tx = self.begin()?;
        if !check_owner(&tx, owner, expected_policy)? {
            return Ok(ManagedRequestDecisionOutcome::StalePolicy);
        }
        refresh_requests(&tx, expected_policy, now_ms)?;
        let Some(mut request) = read_request(&tx, request_id, owner, expected_policy)? else {
            return commit(tx, ManagedRequestDecisionOutcome::NotFound);
        };
        if request.status != ManagedRequestStatus::Pending {
            return commit(tx, ManagedRequestDecisionOutcome::Decided(request));
        }
        if read_claim(&tx, request.clone())?.is_some() {
            return commit(tx, ManagedRequestDecisionOutcome::Busy);
        }
        update_status(&tx, &mut request, ManagedRequestStatus::Rejected, now_ms)?;
        commit(tx, ManagedRequestDecisionOutcome::Decided(request))
    }

    /// Finish an owner-authorized approval only if its verified book is still
    /// active under the same appointment. This transaction records the proof
    /// with the terminal status so a retry cannot author the request again.
    pub fn complete_approval(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        claim: &ManagedRequestApproval,
        activation: &ManagedRequestActivation,
        now_ms: i64,
    ) -> StorageResult<ManagedRequestDecisionOutcome> {
        validate_time(now_ms)?;
        let tx = self.begin()?;
        if !check_owner(&tx, owner, expected_policy)? {
            return Ok(ManagedRequestDecisionOutcome::StalePolicy);
        }
        refresh_requests(&tx, expected_policy, now_ms)?;
        let Some(mut request) = read_request(&tx, claim.request.id, owner, expected_policy)? else {
            return commit(tx, ManagedRequestDecisionOutcome::NotFound);
        };
        let Some(current_claim) = read_claim(&tx, request.clone())? else {
            return commit(tx, ManagedRequestDecisionOutcome::Conflict);
        };
        if !same_claim(&current_claim, claim) {
            return commit(tx, ManagedRequestDecisionOutcome::Conflict);
        }
        if request.status != ManagedRequestStatus::Pending {
            return commit(tx, ManagedRequestDecisionOutcome::Decided(request));
        }
        let repo = RevisionsRepository::new(&tx);
        let active = match activation.kind {
            ManagedRequestActivationKind::Activated => repo.get_active_for(owner.as_stored())?,
            ManagedRequestActivationKind::AlreadyFulfilled => effective_revision(&tx, owner)?,
        };
        let Some(active) = active else {
            return commit(tx, ManagedRequestDecisionOutcome::StaleBook);
        };
        if active.revision_id != activation.revision_id
            || active.content_hash != activation.content_hash
            || revision_base(&active) != activation.content_hash
        {
            return commit(tx, ManagedRequestDecisionOutcome::StaleBook);
        }
        let verified = match activation.kind {
            ManagedRequestActivationKind::Activated => {
                active.correlation_id == claim.correlation_id()
            }
            ManagedRequestActivationKind::AlreadyFulfilled => {
                activation.content_hash == claim.reviewed_base
            }
        };
        if !verified {
            return commit(tx, ManagedRequestDecisionOutcome::Conflict);
        }
        let changed = tx
            .execute(
                "UPDATE managed_policy_request_decisions
            SET activated_revision = ?2, activated_hash = ?3, decision_kind = ?4
            WHERE id = ?1 AND activated_revision IS NULL",
                params![
                    claim.attempt_id,
                    activation.revision_id,
                    activation.content_hash,
                    activation.kind.slug()
                ],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(invalid("approval proof could not be recorded"));
        }
        update_status(&tx, &mut request, ManagedRequestStatus::Accepted, now_ms)?;
        commit(tx, ManagedRequestDecisionOutcome::Decided(request))
    }

    /// Release a known unapplied attempt after the service has verified that
    /// its reviewed book still holds. An uncertain activation stays claimed.
    pub fn abandon_unapplied(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        claim: &ManagedRequestApproval,
        now_ms: i64,
    ) -> StorageResult<ManagedRequestDecisionOutcome> {
        validate_time(now_ms)?;
        let tx = self.begin()?;
        if !check_owner(&tx, owner, expected_policy)? {
            return Ok(ManagedRequestDecisionOutcome::StalePolicy);
        }
        refresh_requests(&tx, expected_policy, now_ms)?;
        let Some(request) = read_request(&tx, claim.request.id, owner, expected_policy)? else {
            return commit(tx, ManagedRequestDecisionOutcome::NotFound);
        };
        if request.status != ManagedRequestStatus::Pending {
            return commit(tx, ManagedRequestDecisionOutcome::Decided(request));
        }
        if !read_claim(&tx, request)?
            .as_ref()
            .is_some_and(|current| same_claim(current, claim))
        {
            return commit(tx, ManagedRequestDecisionOutcome::Conflict);
        }
        if committed_base(&tx, owner)? != claim.reviewed_base {
            return commit(tx, ManagedRequestDecisionOutcome::StaleBook);
        }
        if tx.execute("DELETE FROM managed_policy_request_decisions WHERE id = ?1 AND activated_revision IS NULL", [claim.attempt_id]).map_err(sql_error)? != 1 {
            return Err(invalid("unapplied claim could not be released"));
        }
        refresh_requests(&tx, expected_policy, now_ms)?;
        commit(tx, ManagedRequestDecisionOutcome::Released)
    }

    fn begin(&self) -> StorageResult<Transaction<'c>> {
        Transaction::new_unchecked(self.conn, TransactionBehavior::Immediate).map_err(sql_error)
    }
}

fn check_owner(
    conn: &Connection,
    owner: &UserPrincipal,
    expected: &ManagedPolicySnapshot,
) -> StorageResult<bool> {
    let transitioning: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM managed_policy_transition)",
            [],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    let current = ManagedPolicyRepository::new(conn).get()?;
    Ok(!transitioning && &current == expected && current.effective_owner() == Some(owner))
}

fn read_request(
    conn: &Connection,
    id: i64,
    owner: &UserPrincipal,
    policy: &ManagedPolicySnapshot,
) -> StorageResult<Option<ManagedPolicyRequest>> {
    Ok(select_requests(
        conn,
        "WHERE id = ?1 AND owner_principal = ?2 AND owner_revision = ?3",
        params![id, owner.as_stored(), stored_revision(policy)?],
    )?
    .into_iter()
    .next())
}

fn read_claim(
    conn: &Connection,
    request: ManagedPolicyRequest,
) -> StorageResult<Option<ManagedRequestApproval>> {
    let record = conn.query_row("SELECT id, reviewed_base, address_kind, address, desired_route, claimed_at,
        activated_revision, activated_hash, decision_kind FROM managed_policy_request_decisions WHERE request_id = ?1",
        [request.id], |row| Ok((
            row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
            row.get::<_, String>(3)?, row.get::<_, String>(4)?, row.get::<_, i64>(5)?,
            row.get::<_, Option<String>>(6)?, row.get::<_, Option<String>>(7)?, row.get::<_, Option<String>>(8)?,
        )),
    ).optional().map_err(sql_error)?;
    let Some((id, base, kind, value, route, claimed_at, revision, hash, decision)) = record else {
        return Ok(None);
    };
    let address =
        ManagedRequestAddress::parse(&value).ok_or_else(|| invalid("invalid claim address"))?;
    let route = match route.as_str() {
        "primary" => RouteRole::Primary,
        "secondary" => RouteRole::Secondary,
        _ => return Err(invalid("invalid claim route")),
    };
    let valid_proof = match (revision, hash, decision) {
        (None, None, None) => request.status != ManagedRequestStatus::Accepted,
        (Some(revision), Some(hash), Some(kind)) => {
            request.status == ManagedRequestStatus::Accepted
                && !revision.is_empty()
                && revision.len() <= 128
                && valid_hash(&hash)
                && matches!(kind.as_str(), "activated" | "already-fulfilled")
        }
        _ => false,
    };
    if id <= 0
        || !valid_base(&base)
        || kind != address.kind().slug()
        || value != address.value()
        || claimed_at < request.created_at_ms
        || claimed_at >= request.expires_at_ms
        || !valid_proof
    {
        return Err(invalid("inconsistent managed request claim"));
    }
    Ok(Some(ManagedRequestApproval {
        attempt_id: id,
        request,
        reviewed_base: base,
        address,
        route,
    }))
}

fn same_claim(left: &ManagedRequestApproval, right: &ManagedRequestApproval) -> bool {
    left.attempt_id == right.attempt_id
        && left.request.id == right.request.id
        && left.request.owner == right.request.owner
        && left.request.owner_revision == right.request.owner_revision
        && left.reviewed_base == right.reviewed_base
        && left.address == right.address
        && left.route == right.route
}

fn effective_revision(
    conn: &Connection,
    owner: &UserPrincipal,
) -> StorageResult<Option<RevisionRecord>> {
    let repo = RevisionsRepository::new(conn);
    match repo.get_active_for(owner.as_stored())? {
        Some(record) => Ok(Some(record)),
        None => repo.get_active_for(crate::BASELINE_PRINCIPAL),
    }
}

fn committed_base(conn: &Connection, owner: &UserPrincipal) -> StorageResult<String> {
    Ok(effective_revision(conn, owner)?
        .as_ref()
        .map(revision_base)
        .unwrap_or_default())
}

fn revision_base(revision: &RevisionRecord) -> String {
    format!("{:x}", Sha256::digest(revision.rules_json.as_bytes()))
}

fn update_status(
    conn: &Connection,
    request: &mut ManagedPolicyRequest,
    status: ManagedRequestStatus,
    now_ms: i64,
) -> StorageResult<()> {
    let time = now_ms.max(request.status_at_ms);
    if conn.execute("UPDATE managed_policy_requests SET status = ?2, status_at = ?3 WHERE id = ?1 AND status = 'pending'",
        params![request.id, status.slug(), time]).map_err(sql_error)? != 1 {
        return Err(invalid("request status changed during the decision"));
    }
    request.status = status;
    request.status_at_ms = time;
    Ok(())
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_base(value: &str) -> bool {
    value.is_empty() || valid_hash(value)
}

fn invalid(message: &str) -> StorageError {
    StorageError::Internal(format!("managed request decision: {message}"))
}

fn sql_error(error: rusqlite::Error) -> StorageError {
    invalid(&error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_policy_requests::{
        ManagedPolicyRequestsRepository, SubmitManagedRequestOutcome,
    };
    use crate::migration::{open_connection, SqliteMigrationRunner};
    use crate::repository::MigrationRunner;
    use nrr_domain::{
        managed_policy::ManagedPolicyConfiguration,
        managed_policy_request::{
            ManagedRequestDraft, ManagedRequestManualReason, ManagedRequestReason,
        },
    };

    fn fixture() -> (
        tempfile::TempDir,
        Connection,
        UserPrincipal,
        ManagedPolicySnapshot,
        ManagedPolicyRequest,
        ManagedRequestApprovalDraft,
    ) {
        let dir = tempfile::tempdir().expect("directory");
        let runner = SqliteMigrationRunner::for_state_db(
            open_connection(&dir.path().join("state.db")).expect("DB"),
        );
        runner.run_pending_migrations().expect("migration");
        let conn = runner.into_connection();
        let owner = UserPrincipal::from_linux_uid(1000);
        let requester = UserPrincipal::from_linux_uid(1001);
        let policy = ManagedPolicyRepository::new(&conn);
        let initial = policy.get().expect("independent");
        assert!(policy
            .compare_and_set(
                &initial,
                &ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("owner"),
                1
            )
            .expect("enable"));
        let mode = policy.get().expect("active");
        let draft = ManagedRequestDraft::new(
            ManagedRequestAddress::parse("site.example").expect("host"),
            RouteRole::Secondary,
            ManagedRequestReason::Manual(ManagedRequestManualReason::AccessNeeded),
        )
        .expect("draft");
        let SubmitManagedRequestOutcome::Queued(request) =
            ManagedPolicyRequestsRepository::new(&conn)
                .submit(&requester, &mode, &draft, 2)
                .expect("queue")
        else {
            panic!("queued request");
        };
        let approval = ManagedRequestApprovalDraft {
            request_id: request.id,
            reviewed_base: String::new(),
            address: draft.address().clone(),
            route: draft.desired_route(),
        };
        (dir, conn, owner, mode, request, approval)
    }

    #[test]
    fn managed_request_reject_is_owner_epoch_scoped_and_idempotent() {
        let (_dir, conn, owner, mode, request, _) = fixture();
        let repo = ManagedPolicyRequestDecisionsRepository::new(&conn);
        assert_eq!(
            repo.reject(&request.requester, &mode, request.id, 3)
                .expect("foreign"),
            ManagedRequestDecisionOutcome::StalePolicy
        );
        let rejected = repo
            .reject(&owner, &mode, request.id, 4)
            .expect("owner reject");
        assert!(
            matches!(&rejected, ManagedRequestDecisionOutcome::Decided(record) if record.status == ManagedRequestStatus::Rejected)
        );
        assert_eq!(
            repo.reject(&owner, &mode, request.id, 5)
                .expect("duplicate"),
            rejected
        );
        assert!(RevisionsRepository::new(&conn)
            .revision_counts()
            .expect("no rule changes")
            .is_empty());
    }

    #[test]
    fn managed_request_claim_is_unique_and_release_requires_unchanged_book() {
        let (dir, conn, owner, mode, request, draft) = fixture();
        let repository = ManagedPolicyRequestDecisionsRepository::new(&conn);
        let ManagedRequestDecisionOutcome::Claimed(first) = repository
            .claim_approval(&owner, &mode, &draft, 3)
            .expect("claim")
        else {
            panic!("claim");
        };
        let second = open_connection(&dir.path().join("state.db")).expect("another connection");
        let other = ManagedPolicyRequestDecisionsRepository::new(&second);
        assert_eq!(
            other
                .claim_approval(&owner, &mode, &draft, 4)
                .expect("duplicate"),
            ManagedRequestDecisionOutcome::InFlight(first.clone())
        );
        assert_eq!(
            other
                .reject(&owner, &mode, request.id, 4)
                .expect("in flight"),
            ManagedRequestDecisionOutcome::Busy
        );
        assert_eq!(
            repository
                .abandon_unapplied(&owner, &mode, &first, 5)
                .expect("verified no apply"),
            ManagedRequestDecisionOutcome::Released
        );
        let ManagedRequestDecisionOutcome::Claimed(next) = other
            .claim_approval(&owner, &mode, &draft, 6)
            .expect("retry")
        else {
            panic!("new attempt");
        };
        assert!(next.attempt_id > first.attempt_id);
        assert_eq!(
            repository
                .abandon_unapplied(&owner, &mode, &first, 7)
                .expect("stale attempt"),
            ManagedRequestDecisionOutcome::Conflict
        );
    }

    #[test]
    fn managed_request_approval_requires_active_revision_and_reconciles_after_restart() {
        let (dir, conn, owner, mode, request, draft) = fixture();
        let repository = ManagedPolicyRequestDecisionsRepository::new(&conn);
        let ManagedRequestDecisionOutcome::Claimed(claim) = repository
            .claim_approval(&owner, &mode, &draft, 3)
            .expect("claim")
        else {
            panic!("claim");
        };
        let rules_json = r#"{"schema-version":1,"primary":[],"secondary":[]}"#;
        let content_hash = format!("{:x}", Sha256::digest(rules_json.as_bytes()));
        let evidence = ManagedRequestActivation {
            kind: ManagedRequestActivationKind::Activated,
            revision_id: "rev-approval".into(),
            content_hash: content_hash.clone(),
        };
        assert_eq!(
            repository
                .complete_approval(&owner, &mode, &claim, &evidence, 4)
                .expect("no actual activation"),
            ManagedRequestDecisionOutcome::StaleBook
        );
        conn.execute("INSERT INTO revisions (principal, revision_id, content_hash, rules_json, status, source, correlation_id, created_at, activated_at)
            VALUES (?1, ?2, ?3, ?4, 'active', 'gui-rules-edit', ?5, 1, 1)",
            params![owner.as_stored(), evidence.revision_id, content_hash, rules_json, claim.correlation_id()]).expect("simulate checked committed revision");
        assert_eq!(
            repository
                .abandon_unapplied(&owner, &mode, &claim, 5)
                .expect("cannot release after apply"),
            ManagedRequestDecisionOutcome::StaleBook
        );
        conn.execute_batch(
            "CREATE TRIGGER refuse_decision BEFORE UPDATE OF status ON managed_policy_requests
            WHEN NEW.status = 'accepted' BEGIN SELECT RAISE(ABORT, 'status write refused'); END;",
        )
        .expect("inject terminal status failure");
        assert!(repository
            .complete_approval(&owner, &mode, &claim, &evidence, 6)
            .is_err());
        assert_eq!(
            ManagedPolicyRequestsRepository::new(&conn)
                .list_for_requester(&request.requester, 7)
                .expect("claim remains pending")[0]
                .status,
            ManagedRequestStatus::Pending
        );
        conn.execute_batch("DROP TRIGGER refuse_decision")
            .expect("recover DB");
        drop(conn);
        let conn = open_connection(&dir.path().join("state.db")).expect("restart");
        let repo = ManagedPolicyRequestDecisionsRepository::new(&conn);
        let outcome = repo
            .complete_approval(&owner, &mode, &claim, &evidence, 8)
            .expect("recover committed proof");
        assert!(
            matches!(&outcome, ManagedRequestDecisionOutcome::Decided(record) if record.status == ManagedRequestStatus::Accepted)
        );
        assert_eq!(
            repo.complete_approval(&owner, &mode, &claim, &evidence, 9)
                .expect("repeat completion"),
            outcome
        );
    }

    #[test]
    fn managed_request_claim_never_follows_owner_away_and_back() {
        let (_dir, conn, owner, mode, request, draft) = fixture();
        let decisions = ManagedPolicyRequestDecisionsRepository::new(&conn);
        let ManagedRequestDecisionOutcome::Claimed(claim) = decisions
            .claim_approval(&owner, &mode, &draft, 3)
            .expect("claim")
        else {
            panic!("claim");
        };
        let policy = ManagedPolicyRepository::new(&conn);
        let other_owner = UserPrincipal::from_linux_uid(1002);
        assert!(policy
            .compare_and_set(
                &mode,
                &ManagedPolicyConfiguration::new(true, Some(other_owner)).expect("other"),
                4
            )
            .expect("transfer"));
        let changed = policy.get().expect("changed");
        assert!(policy
            .compare_and_set(
                &changed,
                &ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("owner"),
                5
            )
            .expect("return"));
        let returned = policy.get().expect("new epoch");
        assert_eq!(
            decisions
                .abandon_unapplied(&owner, &mode, &claim, 6)
                .expect("old claim"),
            ManagedRequestDecisionOutcome::StalePolicy
        );
        assert_eq!(
            decisions
                .claim_approval(&owner, &returned, &draft, 7)
                .expect("attempt in new epoch"),
            ManagedRequestDecisionOutcome::NotFound
        );
        assert_eq!(
            ManagedPolicyRequestsRepository::new(&conn)
                .list_for_requester(&request.requester, 8)
                .expect("requester status")[0]
                .status,
            ManagedRequestStatus::OwnerChanged
        );
    }
}
