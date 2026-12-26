//! Owner review of a managed policy request, using the ordinary rule writer.
//! Approval requires a verified managed lifecycle before the service claims it.
//! An uncertain writer result leaves the durable claim in flight. If a later
//! revision obscures that attempt, resolving the claim requires a separate
//! recovery receipt; the service cannot infer a decision from the new book.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
};
use nrr_domain::managed_policy::ManagedPolicySnapshot;
use nrr_domain::managed_policy_request::{
    ManagedPolicyRequest, ManagedRequestAddress, ManagedRequestAddressKind, ManagedRequestStatus,
};
use nrr_domain::rules_revision::RulesRevisionContent;
use nrr_domain::user_principal::UserPrincipal;
use nrr_domain::{rules_json_codec, RouteRole, RuleAction, RuleId};
use nrr_shared::ipc_payloads::{
    ManagedRequestReviewActionDto, ManagedRequestReviewPreviewDto, MutationKind, BASE_REVISION_KEY,
};
use nrr_storage::managed_policy_request_decisions::{
    ManagedPolicyRequestDecisionsRepository, ManagedRequestActivation,
    ManagedRequestActivationKind, ManagedRequestApproval, ManagedRequestApprovalDraft,
    ManagedRequestDecisionOutcome,
};
use nrr_storage::managed_policy_requests::ManagedPolicyRequestsRepository;
use nrr_storage::revisions::RevisionsRepository;
use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::ipc_handlers::mutation_token_store::StoredMutation;
use crate::ipc_handlers::operation_status_store::OperationError;
use crate::ipc_handlers::providers::{MutationExecutor, MutationOutcome};
use crate::production_rules_provider::{
    base_revision_of, book_in_force_for, decode_rules_snapshot,
};

/// Held while an approved rule is applied. A production implementation must
/// pin the verified managed lifecycle; it must not take the executor's gate.
pub trait ApprovalPermit {}

pub trait ManagedPolicyApprovalGate: Send + Sync {
    fn enter(
        &self,
        expected: &ManagedPolicySnapshot,
    ) -> Result<Box<dyn ApprovalPermit + '_>, OperationError>;
}

pub struct ManagedRequestDecisionService {
    state: Arc<Mutex<Connection>>,
    executor: Arc<dyn MutationExecutor>,
    approval_gate: Arc<dyn ManagedPolicyApprovalGate>,
}

/// Committed revision identity only; rule content must come from the provider.
struct CommittedRevisionIdentity {
    revision_id: String,
    content_hash: String,
    correlation_id: String,
}

impl ManagedRequestDecisionService {
    pub fn new(
        state: Arc<Mutex<Connection>>,
        executor: Arc<dyn MutationExecutor>,
        approval_gate: Arc<dyn ManagedPolicyApprovalGate>,
    ) -> Self {
        Self {
            state,
            executor,
            approval_gate,
        }
    }

    /// Approve the request as shown in the owner's review, deriving its
    /// address and route from the stored request.
    pub fn approve_reviewed(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        request_id: i64,
        reviewed_base: &str,
        now_ms: i64,
    ) -> Result<ManagedRequestDecisionOutcome, OperationError> {
        let draft = {
            let conn = crate::state_lock::lock_state(&self.state);
            let Some(requests) = ManagedPolicyRequestsRepository::new(&conn)
                .list_for_owner(owner, expected_policy, now_ms)
                .map_err(storage_error)?
            else {
                return Ok(ManagedRequestDecisionOutcome::StalePolicy);
            };
            let Some(request) = requests
                .into_iter()
                .find(|request| request.id == request_id)
            else {
                return Ok(ManagedRequestDecisionOutcome::NotFound);
            };
            if request.status != ManagedRequestStatus::Pending {
                return Ok(ManagedRequestDecisionOutcome::Decided(request));
            }
            let book = ManagedRequestReviewBook::load(&conn, owner)
                .ok_or_else(|| conflict("the reviewed rule book is unavailable"))?;
            let preview = book
                .preview(&request)
                .ok_or_else(|| conflict("the request cannot be reviewed"))?;
            if preview.base_revision != reviewed_base {
                return Ok(ManagedRequestDecisionOutcome::StaleBook);
            }
            if preview.action == ManagedRequestReviewActionDto::Conflict {
                return Ok(ManagedRequestDecisionOutcome::Conflict);
            }
            ManagedRequestApprovalDraft {
                request_id: request.id,
                reviewed_base: preview.base_revision,
                address: request.draft.address().clone(),
                route: request.draft.desired_route(),
            }
        };
        // The approval gate and repository recheck the policy and book
        // revisions before any rule write. Do not hold the database lock
        // while entering the gate or invoking the writer.
        self.approve(owner, expected_policy, &draft, now_ms)
    }

    pub fn approve(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        draft: &ManagedRequestApprovalDraft,
        now_ms: i64,
    ) -> Result<ManagedRequestDecisionOutcome, OperationError> {
        let _permit = self.approval_gate.enter(expected_policy)?;
        let outcome = {
            let guard = crate::state_lock::lock_state(&self.state);
            ManagedPolicyRequestDecisionsRepository::new(&guard)
                .claim_approval(owner, expected_policy, draft, now_ms)
                .map_err(storage_error)?
        };
        let claim = match outcome {
            ManagedRequestDecisionOutcome::Claimed(claim) => claim,
            ManagedRequestDecisionOutcome::InFlight(claim) => {
                return Ok(self
                    .reconcile(owner, expected_policy, &claim, now_ms)?
                    .unwrap_or(ManagedRequestDecisionOutcome::InFlight(claim)))
            }
            other => return Ok(other),
        };
        if let Some(decided) = self.reconcile(owner, expected_policy, &claim, now_ms)? {
            return Ok(decided);
        }
        let edit = self.reviewed_edit(owner, &claim);
        let mutation = match edit {
            Ok(mutation) => mutation,
            Err(error) => {
                return self.release_or_keep(owner, expected_policy, &claim, now_ms, error)
            }
        };
        let result =
            self.executor
                .execute_managed_approval(mutation, owner.as_stored(), expected_policy);
        if let Some(decided) = self.reconcile(owner, expected_policy, &claim, now_ms)? {
            return Ok(decided);
        }
        // A generic executor failure can follow an attempted external apply
        // even while the old book pointer remains. Retain the claim until
        // verified recovery settles it. A pre-flight rejection alone proves
        // that this attempt never left the pre-apply phase.
        match result {
            MutationOutcome::Failed(error) if error.code == "pre-flight-failed" => {
                self.release_or_keep(owner, expected_policy, &claim, now_ms, error)
            }
            _ => Ok(ManagedRequestDecisionOutcome::InFlight(claim)),
        }
    }

    fn reviewed_edit(
        &self,
        owner: &UserPrincipal,
        claim: &ManagedRequestApproval,
    ) -> Result<StoredMutation, OperationError> {
        let guard = crate::state_lock::lock_state(&self.state);
        let stored = book_in_force_for(&guard, owner.as_stored()).map_err(book_error)?;
        if base_revision_of(stored.as_ref()) != claim.reviewed_base {
            return Err(conflict("the reviewed rule book changed before approval"));
        }
        let book = match stored {
            Some(stored) if stored.revision_id.is_some() => {
                decode_rules_snapshot(&stored.rules_json, "managed-request-review")
                    .ok_or_else(|| conflict("the reviewed rule book cannot be decoded"))?
                    .rule_book
            }
            Some(_) => return Err(conflict("another rule activation is in progress")),
            None => CanonicalRuleBook::default(),
        };
        drop(guard);
        let book = edit_book(book, claim)?;
        let content = RulesRevisionContent::new(book);
        let rules_json =
            nrr_shared::rules_json::to_canonical_string(&rules_json_codec::encode(&content))
                .map_err(|error| book_error(error.to_string()))?;
        let content_hash = format!("{:x}", Sha256::digest(rules_json.as_bytes()));
        let correlation_id = claim.correlation_id();
        Ok(StoredMutation {
            kind: MutationKind::RulesUpdate,
            payload: serde_json::json!({
                "rules-json": rules_json,
                "content-hash": content_hash,
                "correlation-id": correlation_id,
                (BASE_REVISION_KEY): claim.reviewed_base,
                (crate::production_mutation_executor::KEEP_INACTIVE_KEY): true,
            }),
            correlation_id: Some(correlation_id),
            issuer_sid: owner.as_stored().to_string(),
            caller_is_elevated: false,
        })
    }

    fn reconcile(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        claim: &ManagedRequestApproval,
        now_ms: i64,
    ) -> Result<Option<ManagedRequestDecisionOutcome>, OperationError> {
        let guard = crate::state_lock::lock_state(&self.state);
        let Some(stored) = book_in_force_for(&guard, owner.as_stored()).map_err(book_error)? else {
            return Ok(None);
        };
        let Some(revision_id) = stored.revision_id.as_deref() else {
            return Ok(None);
        };
        if !provider_book_is_fulfilled(&stored, claim)? {
            return Ok(None);
        }
        let Some(active) = self.committed_revision_identity(&guard, owner)? else {
            return Ok(None);
        };
        if active.revision_id != revision_id {
            return Ok(None);
        }
        let kind = if active.correlation_id == claim.correlation_id() {
            ManagedRequestActivationKind::Activated
        } else if active.content_hash == claim.reviewed_base {
            ManagedRequestActivationKind::AlreadyFulfilled
        } else {
            return Ok(None);
        };
        let activation = ManagedRequestActivation {
            kind,
            revision_id: active.revision_id,
            content_hash: active.content_hash,
        };
        Ok(Some(
            ManagedPolicyRequestDecisionsRepository::new(&guard)
                .complete_approval(owner, expected_policy, claim, &activation, now_ms)
                .map_err(storage_error)?,
        ))
    }

    /// Correlation is a property of the committed row, not of an applying
    /// overlay. Return only identity fields so callers cannot read its rules.
    fn committed_revision_identity(
        &self,
        guard: &Connection,
        owner: &UserPrincipal,
    ) -> Result<Option<CommittedRevisionIdentity>, OperationError> {
        let revisions = RevisionsRepository::new(guard);
        let active = match revisions
            .get_active_for(owner.as_stored())
            .map_err(storage_error)?
        {
            Some(record) => Some(record),
            None => revisions
                .get_active_for(nrr_storage::BASELINE_PRINCIPAL)
                .map_err(storage_error)?,
        };
        Ok(active.map(|row| CommittedRevisionIdentity {
            revision_id: row.revision_id,
            content_hash: row.content_hash,
            correlation_id: row.correlation_id,
        }))
    }

    fn release_or_keep(
        &self,
        owner: &UserPrincipal,
        expected_policy: &ManagedPolicySnapshot,
        claim: &ManagedRequestApproval,
        now_ms: i64,
        error: OperationError,
    ) -> Result<ManagedRequestDecisionOutcome, OperationError> {
        let guard = crate::state_lock::lock_state(&self.state);
        match ManagedPolicyRequestDecisionsRepository::new(&guard)
            .abandon_unapplied(owner, expected_policy, claim, now_ms)
            .map_err(storage_error)?
        {
            ManagedRequestDecisionOutcome::Released => Err(error),
            other => Ok(other),
        }
    }
}

fn provider_book_is_fulfilled(
    stored: &crate::production_rules_provider::BookInForce,
    claim: &ManagedRequestApproval,
) -> Result<bool, OperationError> {
    let Some(book) = decode_rules_snapshot(&stored.rules_json, "managed-request-reconcile") else {
        return Ok(false);
    };
    is_fulfilled(&book.rule_book, claim)
}

fn approved_address(
    address: &ManagedRequestAddress,
) -> Result<CanonicalAddressMatch, OperationError> {
    match address.kind() {
        ManagedRequestAddressKind::Host => {
            Ok(CanonicalAddressMatch::ExactFqdn(address.value().to_owned()))
        }
        ManagedRequestAddressKind::Ip => address
            .value()
            .parse::<IpAddr>()
            .map(CanonicalAddressMatch::ExactIp)
            .map_err(|_| conflict("the approved address is invalid")),
    }
}

fn exact_rule(rule: &CanonicalRule, address: &CanonicalAddressMatch) -> bool {
    rule.enabled && rule.app_match.is_none() && rule.address_match.as_ref() == Some(address)
}

fn is_fulfilled(
    book: &CanonicalRuleBook,
    claim: &ManagedRequestApproval,
) -> Result<bool, OperationError> {
    let address = approved_address(&claim.address)?;
    Ok(matches!(
        review_plan(book, &address, claim.route),
        ReviewPlan::AlreadyMatches
    ))
}

/// One plan drives both the owner preview and the eventual edit. An index is
/// meaningful only against the same book, whose revision is checked on write.
enum ReviewPlan {
    Add,
    Move(usize),
    AlreadyMatches,
    Conflict(&'static str),
}

fn review_plan(
    book: &CanonicalRuleBook,
    address: &CanonicalAddressMatch,
    route: RouteRole,
) -> ReviewPlan {
    let (desired, opposite) = match route {
        RouteRole::Primary => (&book.primary, &book.secondary),
        RouteRole::Secondary => (&book.secondary, &book.primary),
    };
    let mut matching = desired
        .rules()
        .iter()
        .filter(|rule| exact_rule(rule, address))
        .peekable();
    if matching.peek().is_some()
        && matching.all(|rule| rule.action == RuleAction::Route)
        && !opposite
            .rules()
            .iter()
            .any(|rule| exact_rule(rule, address))
    {
        return ReviewPlan::AlreadyMatches;
    }
    if desired.rules().iter().any(|rule| exact_rule(rule, address))
        || opposite
            .rules()
            .iter()
            .any(|rule| exact_rule(rule, address) && rule.action != RuleAction::Route)
    {
        return ReviewPlan::Conflict(
            "the requested route conflicts with an existing exact rule; review the rule book",
        );
    }
    let mut moves = opposite
        .rules()
        .iter()
        .enumerate()
        .filter(|(_, rule)| exact_rule(rule, address));
    let existing = moves.next().map(|(index, _)| index);
    if moves.next().is_some() {
        return ReviewPlan::Conflict(
            "several exact rules match the requested address; review the rule book",
        );
    }
    existing.map_or(ReviewPlan::Add, ReviewPlan::Move)
}

/// A read-only view of the committed book, shared across one inbox response.
pub(crate) struct ManagedRequestReviewBook {
    book: CanonicalRuleBook,
    base_revision: String,
}

impl ManagedRequestReviewBook {
    pub(crate) fn load(conn: &Connection, owner: &UserPrincipal) -> Option<Self> {
        let stored = book_in_force_for(conn, owner.as_stored()).ok()?;
        let base_revision = base_revision_of(stored.as_ref());
        let book = match stored {
            Some(stored) if stored.revision_id.is_some() => {
                decode_rules_snapshot(&stored.rules_json, "managed-request-preview")?.rule_book
            }
            Some(_) => return None,
            None => CanonicalRuleBook::default(),
        };
        Some(Self {
            book,
            base_revision,
        })
    }

    pub(crate) fn preview(
        &self,
        request: &ManagedPolicyRequest,
    ) -> Option<ManagedRequestReviewPreviewDto> {
        if request.status != ManagedRequestStatus::Pending {
            return None;
        }
        let address = approved_address(request.draft.address()).ok()?;
        let action = match review_plan(&self.book, &address, request.draft.desired_route()) {
            ReviewPlan::Add => ManagedRequestReviewActionDto::Add,
            ReviewPlan::Move(_) => ManagedRequestReviewActionDto::Move,
            ReviewPlan::AlreadyMatches => ManagedRequestReviewActionDto::AlreadyMatches,
            ReviewPlan::Conflict(_) => ManagedRequestReviewActionDto::Conflict,
        };
        Some(ManagedRequestReviewPreviewDto {
            base_revision: self.base_revision.clone(),
            action,
        })
    }
}

fn edit_book(
    book: CanonicalRuleBook,
    claim: &ManagedRequestApproval,
) -> Result<CanonicalRuleBook, OperationError> {
    let address = approved_address(&claim.address)?;
    let plan = review_plan(&book, &address, claim.route);
    let mut primary = book.primary.rules().to_vec();
    let mut secondary = book.secondary.rules().to_vec();
    let (desired, opposite) = match claim.route {
        RouteRole::Primary => (&mut primary, &mut secondary),
        RouteRole::Secondary => (&mut secondary, &mut primary),
    };
    match plan {
        ReviewPlan::AlreadyMatches => {
            return Err(conflict(
                "the approved rule already holds; recheck the committed book",
            ))
        }
        ReviewPlan::Conflict(message) => return Err(conflict(message)),
        ReviewPlan::Move(index) => desired.push(opposite.remove(index)),
        ReviewPlan::Add => {
            let id = RuleId(claim.rule_id());
            if desired
                .iter()
                .chain(opposite.iter())
                .any(|rule| rule.id == id)
            {
                return Err(conflict("the approval's rule identity is already in use"));
            }
            desired.push(CanonicalRule {
                id,
                enabled: true,
                address_match: Some(address),
                app_match: None,
                comment: String::new(),
                action: RuleAction::Route,
                origin: None,
            });
        }
    }
    Ok(CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(primary),
        secondary: CanonicalRuleSet::from_rules(secondary),
    })
}

fn conflict(message: &str) -> OperationError {
    OperationError {
        args: Default::default(),
        code: "rules-changed-elsewhere".into(),
        message: message.into(),
    }
}

fn book_error(message: String) -> OperationError {
    OperationError {
        args: Default::default(),
        code: "storage-failure".into(),
        message,
    }
}

fn storage_error(error: nrr_storage::error::StorageError) -> OperationError {
    book_error(error.to_string())
}

#[cfg(test)]
mod edit_book_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(action: RuleAction) -> CanonicalRule {
        CanonicalRule {
            id: RuleId("existing".into()),
            enabled: true,
            address_match: Some(CanonicalAddressMatch::ExactFqdn("example.test".into())),
            app_match: None,
            comment: "keep this comment".into(),
            action,
            origin: None,
        }
    }

    #[test]
    fn managed_request_review_plan_distinguishes_move_match_and_block() {
        let address = CanonicalAddressMatch::ExactFqdn("example.test".into());
        let mut book = CanonicalRuleBook::default();
        assert!(matches!(
            review_plan(&book, &address, RouteRole::Secondary),
            ReviewPlan::Add
        ));
        book.primary = CanonicalRuleSet::from_rules(vec![rule(RuleAction::Route)]);
        assert!(matches!(
            review_plan(&book, &address, RouteRole::Secondary),
            ReviewPlan::Move(0)
        ));
        assert!(matches!(
            review_plan(&book, &address, RouteRole::Primary),
            ReviewPlan::AlreadyMatches
        ));
        book.primary = CanonicalRuleSet::from_rules(vec![rule(RuleAction::Block)]);
        assert!(matches!(
            review_plan(&book, &address, RouteRole::Secondary),
            ReviewPlan::Conflict(_)
        ));
    }
}
