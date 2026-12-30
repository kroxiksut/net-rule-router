//! Review-only managed-policy requests. Neither GET nor submit applies any
//! routing policy. The authenticated context and the service's configuration
//! determine the requester and recipient respectively.

use std::sync::{Arc, Mutex};

use nrr_domain::managed_policy::ManagedPolicySnapshot;
use nrr_domain::managed_policy_request::{
    ManagedPolicyRequest, ManagedRequestAddress, ManagedRequestDraft, ManagedRequestManualReason,
    ManagedRequestReason,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::ipc_payloads::{
    ManagedPolicyRequestDto, ManagedPolicyRequestOutcomeDto,
    ManagedPolicyRequestsApproveOutcomeDto, ManagedPolicyRequestsApproveRequest,
    ManagedPolicyRequestsApproveResponse, ManagedPolicyRequestsListRequest,
    ManagedPolicyRequestsListResponse, ManagedPolicyRequestsRejectOutcomeDto,
    ManagedPolicyRequestsRejectRequest, ManagedPolicyRequestsRejectResponse,
    ManagedPolicyRequestsSubmitRequest, ManagedPolicyRequestsSubmitResponse,
    ManagedPolicyStatusGetRequest, ManagedPolicyStatusResponse, ManagedPolicyTransitionPhaseDto,
    ManagedRequestManualReasonDto,
};
use nrr_storage::managed_policy_request_decisions::{
    ManagedPolicyRequestDecisionsRepository, ManagedRequestDecisionOutcome,
};
use nrr_storage::managed_policy_requests::{
    ManagedPolicyRequestsRepository, SubmitManagedRequestOutcome,
};
use rusqlite::Connection;

use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};

type State = Option<Arc<Mutex<Connection>>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    ReadOnly,
    Selection,
    Transition,
}

pub(super) struct Status(pub State, pub Access);
pub(super) struct List(pub State, pub Access);
pub(super) struct Submit(pub State);
pub(super) struct Reject(pub State);
pub(super) struct Approve(
    pub State,
    pub Option<Arc<crate::managed_policy_request_decision::ManagedRequestDecisionService>>,
);

pub(super) struct Checked {
    draft: ManagedRequestDraft,
    revision: u64,
}

pub(super) struct CheckedReject {
    request_id: i64,
    revision: u64,
}

pub(super) struct CheckedApprove {
    request_id: i64,
    revision: u64,
    reviewed_base: String,
}

pub(super) fn error(code: IpcErrorCode, message: &'static str) -> IpcError {
    IpcError {
        code,
        message: message.into(),
        diagnostics_id: None,
    }
}

fn unavailable() -> IpcError {
    error(
        IpcErrorCode::RecoveryRequired,
        "managed policy state is unavailable",
    )
}

fn principal(ctx: &IpcRequestContext) -> Result<&UserPrincipal, IpcError> {
    ctx.caller_principal
        .as_ref()
        .filter(|p| p.has_valid_os_user_key())
        .ok_or_else(|| error(IpcErrorCode::Unauthorized, "authenticated user required"))
}

fn snapshot(
    conn: &Connection,
) -> Result<
    (
        ManagedPolicySnapshot,
        Option<nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase>,
    ),
    IpcError,
> {
    crate::managed_policy_authority::load_for_status(conn).map_err(|_| unavailable())
}

fn snapshot_for_mutation(conn: &Connection) -> Result<ManagedPolicySnapshot, IpcError> {
    crate::managed_policy_authority::load_for_write(conn).map_err(|message| IpcError {
        code: IpcErrorCode::RecoveryRequired,
        message,
        diagnostics_id: None,
    })
}

fn response(
    snapshot: &ManagedPolicySnapshot,
    phase: Option<nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase>,
    ctx: &IpcRequestContext,
    caller: &UserPrincipal,
    access: Access,
) -> ManagedPolicyStatusResponse {
    let owner_selection_supported = access != Access::ReadOnly
        && ctx.caller_is_elevated
        && !snapshot.enabled()
        && phase.is_none();
    ManagedPolicyStatusResponse {
        enabled: snapshot.enabled(),
        revision: snapshot.revision().to_string(),
        selected_owner: if snapshot.enabled() || ctx.caller_is_elevated {
            snapshot.selected_owner().map(|p| p.as_stored().to_owned())
        } else {
            None
        },
        caller_is_owner: snapshot.effective_owner() == Some(caller),
        configuration_supported: access == Access::Transition,
        owner_selection_supported,
        owner_candidate: (owner_selection_supported && caller.as_unix_uid() != Some(0))
            .then(|| caller.as_stored().to_owned()),
        enforcement_confirmed: false,
        recovery_required: phase.is_some(),
        last_transition_phase: phase.map(|phase| {
            use nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase as Stored;
            match phase {
                Stored::Prepared => ManagedPolicyTransitionPhaseDto::Prepared,
                Stored::Guarded => ManagedPolicyTransitionPhaseDto::Guarded,
                Stored::Applying => ManagedPolicyTransitionPhaseDto::Applying,
                Stored::Verified => ManagedPolicyTransitionPhaseDto::Verified,
                Stored::Committed => ManagedPolicyTransitionPhaseDto::Committed,
                Stored::Restored => ManagedPolicyTransitionPhaseDto::Restored,
            }
        }),
    }
}

fn dto(record: ManagedPolicyRequest) -> ManagedPolicyRequestDto {
    let evidence = record.draft.reason().evidence();
    ManagedPolicyRequestDto {
        id: record.id.to_string(),
        requester: record.requester.as_stored().to_owned(),
        owner: record.owner.as_stored().to_owned(),
        owner_revision: record.owner_revision.to_string(),
        address_kind: record.draft.address().kind().slug().to_owned(),
        address: record.draft.address().value().to_owned(),
        desired_route: record.draft.desired_route(),
        reason: record.draft.reason().slug().to_owned(),
        evidence: evidence.map(|e| e.slug().to_owned()),
        http_status: evidence.and_then(|e| e.http_status()),
        created_at_ms: record.created_at_ms,
        expires_at_ms: record.expires_at_ms,
        status: record.status.slug().to_owned(),
        status_at_ms: record.status_at_ms,
        review_preview: None,
    }
}

fn submit_response(outcome: SubmitManagedRequestOutcome) -> ManagedPolicyRequestsSubmitResponse {
    let (outcome, request) = match outcome {
        SubmitManagedRequestOutcome::Queued(record) => {
            (ManagedPolicyRequestOutcomeDto::Queued, Some(dto(record)))
        }
        SubmitManagedRequestOutcome::Duplicate(record) => {
            (ManagedPolicyRequestOutcomeDto::Duplicate, Some(dto(record)))
        }
        SubmitManagedRequestOutcome::StalePolicy => {
            (ManagedPolicyRequestOutcomeDto::StalePolicy, None)
        }
        SubmitManagedRequestOutcome::NotAllowed => {
            (ManagedPolicyRequestOutcomeDto::NotAllowed, None)
        }
        SubmitManagedRequestOutcome::RequesterLimit => {
            (ManagedPolicyRequestOutcomeDto::RequesterLimit, None)
        }
        SubmitManagedRequestOutcome::QueueFull => (ManagedPolicyRequestOutcomeDto::QueueFull, None),
    };
    ManagedPolicyRequestsSubmitResponse { outcome, request }
}

impl IpcHandler for Status {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let caller = principal(ctx)?;
        let _: ManagedPolicyStatusGetRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid managed policy status query",
                )
            })?;
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        let (active, phase) = snapshot(&conn)?;
        serde_json::to_value(response(&active, phase, ctx, caller, self.1))
            .map_err(|_| unavailable())
    }
}

impl IpcHandler for List {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let caller = principal(ctx)?;
        let _: ManagedPolicyRequestsListRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid managed request list query",
            )
        })?;
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        let (active, phase) = snapshot(&conn)?;
        let recovery_required = phase.is_some();
        let repo = ManagedPolicyRequestsRepository::new(&conn);
        let now = crate::timed_window::now_ms();
        let own_requests = repo
            .list_for_requester(caller, now)
            .map_err(|_| unavailable())?
            .into_iter()
            .map(dto)
            .collect();
        let owner_records = repo
            .list_for_owner(caller, &active, now)
            .map_err(|_| unavailable())?;
        let review_book = (owner_records.is_some() && !recovery_required)
            .then(|| {
                crate::managed_policy_request_decision::ManagedRequestReviewBook::load(
                    &conn, caller,
                )
            })
            .flatten();
        // Preview the captured book outside the database lock. The response is
        // advisory, and approval rechecks the revision before writing.
        drop(conn);
        let owner_inbox = owner_records.map(|records| {
            records
                .into_iter()
                .map(|record| {
                    let preview = review_book.as_ref().and_then(|book| book.preview(&record));
                    let mut result = dto(record);
                    result.review_preview = preview;
                    result
                })
                .collect()
        });
        serde_json::to_value(ManagedPolicyRequestsListResponse {
            policy: response(&active, phase, ctx, caller, self.1),
            own_requests,
            owner_inbox,
        })
        .map_err(|_| unavailable())
    }
}

pub(super) fn revision(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 19 {
        return None;
    }
    let value_parsed = value.parse::<i64>().ok()?;
    (value_parsed >= 0 && value_parsed.to_string() == value).then_some(value_parsed as u64)
}

impl CheckedIpcHandler for Submit {
    type Checked = Checked;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        principal(ctx)?;
        let payload: ManagedPolicyRequestsSubmitRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid managed request submission",
                )
            })?;
        let revision = revision(&payload.expected_revision).ok_or_else(|| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid managed policy revision",
            )
        })?;
        let address = ManagedRequestAddress::parse(&payload.address).ok_or_else(|| {
            error(
                IpcErrorCode::MalformedRequest,
                "an exact hostname or IP address is required",
            )
        })?;
        let reason = match payload.reason {
            ManagedRequestManualReasonDto::ManualAccessNeeded => {
                ManagedRequestManualReason::AccessNeeded
            }
            ManagedRequestManualReasonDto::ManualWorkStudy => {
                ManagedRequestManualReason::WorkOrStudy
            }
            ManagedRequestManualReasonDto::ManualUnavailable => {
                ManagedRequestManualReason::Unavailable
            }
            ManagedRequestManualReasonDto::ManualConnectionQuality => {
                ManagedRequestManualReason::ConnectionQuality
            }
        };
        let draft = ManagedRequestDraft::new(
            address,
            payload.desired_route,
            ManagedRequestReason::Manual(reason),
        )
        .ok_or_else(|| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid managed request draft",
            )
        })?;
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        snapshot_for_mutation(&conn)?;
        Ok(Checked { draft, revision })
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let caller = principal(ctx)?;
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        let active = snapshot_for_mutation(&conn)?;
        let result = if active.revision() == checked.revision {
            ManagedPolicyRequestsRepository::new(&conn)
                .submit(
                    caller,
                    &active,
                    &checked.draft,
                    crate::timed_window::now_ms(),
                )
                .map_err(|_| unavailable())?
        } else {
            SubmitManagedRequestOutcome::StalePolicy
        };
        serde_json::to_value(submit_response(result)).map_err(|_| unavailable())
    }
}

impl CheckedIpcHandler for Reject {
    type Checked = CheckedReject;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        let caller = principal(ctx)?;
        let payload: ManagedPolicyRequestsRejectRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid managed request rejection",
                )
            })?;
        let policy_revision = revision(&payload.expected_policy_revision).ok_or_else(|| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid managed policy revision",
            )
        })?;
        let request_id = self::revision(&payload.request_id)
            .filter(|id| *id > 0)
            .ok_or_else(|| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid managed request identity",
                )
            })? as i64;
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        let active = snapshot_for_mutation(&conn)?;
        if active.effective_owner() != Some(caller) {
            return Err(error(
                IpcErrorCode::Forbidden,
                "managed policy owner required",
            ));
        }
        Ok(CheckedReject {
            request_id,
            revision: policy_revision,
        })
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let caller = principal(ctx)?;
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        let active = snapshot_for_mutation(&conn)?;
        let outcome = if active.revision() == checked.revision {
            ManagedPolicyRequestDecisionsRepository::new(&conn)
                .reject(
                    caller,
                    &active,
                    checked.request_id,
                    crate::timed_window::now_ms(),
                )
                .map_err(|_| unavailable())?
        } else {
            ManagedRequestDecisionOutcome::StalePolicy
        };
        let (outcome, request) = match outcome {
            ManagedRequestDecisionOutcome::Decided(record) => (
                ManagedPolicyRequestsRejectOutcomeDto::Decided,
                Some(dto(record)),
            ),
            ManagedRequestDecisionOutcome::StalePolicy => {
                (ManagedPolicyRequestsRejectOutcomeDto::StalePolicy, None)
            }
            ManagedRequestDecisionOutcome::Busy => {
                (ManagedPolicyRequestsRejectOutcomeDto::Busy, None)
            }
            ManagedRequestDecisionOutcome::NotFound => {
                (ManagedPolicyRequestsRejectOutcomeDto::NotFound, None)
            }
            _ => return Err(unavailable()),
        };
        serde_json::to_value(ManagedPolicyRequestsRejectResponse { outcome, request })
            .map_err(|_| unavailable())
    }
}

impl CheckedIpcHandler for Approve {
    type Checked = CheckedApprove;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        let caller = principal(ctx)?;
        let payload: ManagedPolicyRequestsApproveRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid managed request approval",
                )
            })?;
        let policy_revision = revision(&payload.expected_policy_revision).ok_or_else(|| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid managed policy revision",
            )
        })?;
        let request_id = revision(&payload.request_id)
            .filter(|id| *id > 0)
            .ok_or_else(|| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid managed request identity",
                )
            })? as i64;
        if !payload.reviewed_base.is_empty()
            && (payload.reviewed_base.len() != 64
                || !payload.reviewed_base.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "invalid reviewed rule book",
            ));
        }
        let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
        let active = snapshot_for_mutation(&conn)?;
        if active.effective_owner() != Some(caller) {
            return Err(error(
                IpcErrorCode::Forbidden,
                "managed policy owner required",
            ));
        }
        Ok(CheckedApprove {
            request_id,
            revision: policy_revision,
            reviewed_base: payload.reviewed_base,
        })
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let caller = principal(ctx)?;
        let active = {
            let conn = crate::state_lock::lock_state(self.0.as_ref().ok_or_else(unavailable)?);
            snapshot_for_mutation(&conn)?
        };
        if active.effective_owner() != Some(caller) {
            return Err(error(
                IpcErrorCode::Forbidden,
                "managed policy owner required",
            ));
        }
        let outcome = if active.revision() != checked.revision {
            ManagedRequestDecisionOutcome::StalePolicy
        } else {
            let decisions = self.1.as_ref().ok_or_else(unavailable)?;
            decisions
                .approve_reviewed(
                    caller,
                    &active,
                    checked.request_id,
                    &checked.reviewed_base,
                    crate::timed_window::now_ms(),
                )
                .map_err(|_| unavailable())?
        };
        use ManagedPolicyRequestsApproveOutcomeDto as Dto;
        let (outcome, request) = match outcome {
            ManagedRequestDecisionOutcome::Decided(record) => (Dto::Decided, Some(dto(record))),
            ManagedRequestDecisionOutcome::Claimed(_)
            | ManagedRequestDecisionOutcome::InFlight(_) => (Dto::InFlight, None),
            ManagedRequestDecisionOutcome::Released => (Dto::Released, None),
            ManagedRequestDecisionOutcome::StalePolicy => (Dto::StalePolicy, None),
            ManagedRequestDecisionOutcome::StaleBook => (Dto::StaleBook, None),
            ManagedRequestDecisionOutcome::Busy => (Dto::Busy, None),
            ManagedRequestDecisionOutcome::Conflict => (Dto::Conflict, None),
            ManagedRequestDecisionOutcome::NotFound => (Dto::NotFound, None),
        };
        serde_json::to_value(ManagedPolicyRequestsApproveResponse { outcome, request })
            .map_err(|_| unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName, IPC_PROTOCOL_VERSION};
    use nrr_shared::ipc_transport::canonical_operation_class;
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use serde_json::{json, Value};

    fn state() -> Arc<Mutex<Connection>> {
        let conn = Connection::open_in_memory().expect("open");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate");
        Arc::new(Mutex::new(runner.into_connection()))
    }

    fn ctx(uid: u32, elevated: bool) -> IpcRequestContext {
        IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: elevated,
            caller_principal: Some(UserPrincipal::from_linux_uid(uid)),
            caller_pid: None,
        }
    }

    fn req(operation: IpcOperationName, payload: Value) -> IpcRequestEnvelope {
        IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "req".into(),
            correlation_id: None,
            operation,
            operation_class: canonical_operation_class(operation, &payload),
            confirmation_token: None,
            payload,
        }
    }

    fn submit(revision: &str) -> IpcRequestEnvelope {
        req(
            IpcOperationName::ManagedPolicyRequestsSubmit,
            json!({
                "expected-revision": revision,
                "address": "Example.test.",
                "desired-route": "secondary",
                "reason": "manual-access-needed",
            }),
        )
    }

    #[test]
    fn managed_policy_ipc_read_only_status_reflects_configuration_without_claiming_enforcement() {
        let state = state();
        let status = Status(Some(Arc::clone(&state)), Access::ReadOnly);
        let ordinary = ctx(1001, false);
        let request = req(IpcOperationName::ManagedPolicyStatusGet, json!({}));
        let initial: ManagedPolicyStatusResponse =
            serde_json::from_value(status.handle(&request, &ordinary).expect("initial status"))
                .expect("status DTO");
        assert!(!initial.enabled);
        assert!(!initial.configuration_supported);
        assert!(!initial.enforcement_confirmed);
        assert!(!initial.owner_selection_supported);
        let admin = ctx(1000, true);
        let editable = Status(Some(Arc::clone(&state)), Access::Selection);
        let capabilities = editable.handle(&request, &admin).expect("administrator");
        assert_eq!(capabilities["owner-selection-supported"], true);
        assert_eq!(capabilities["configuration-supported"], false);
        assert_eq!(capabilities["owner-candidate"], "unix:uid:1000");
        let mut windows = ctx(1000, true);
        let sid = "S-1-5-21-1-2-3-1001";
        windows.caller_principal = Some(UserPrincipal::from_windows_sid(sid).expect("sid"));
        assert_eq!(
            editable.handle(&request, &windows).expect("SID")["owner-candidate"],
            sid
        );
        for other in [ctx(0, true), ctx(1000, false)] {
            assert!(editable
                .handle(&request, &other)
                .expect("no shortcut")
                .get("owner-candidate")
                .is_none());
        }
        assert_eq!(
            editable.handle(&request, &ordinary).expect("ordinary")["owner-selection-supported"],
            false
        );
        let result: ManagedPolicyRequestsSubmitResponse = serde_json::from_value(
            Submit(Some(Arc::clone(&state)))
                .handle(&submit("0"), &ordinary)
                .expect("disabled mode"),
        )
        .expect("submit response");
        assert_eq!(result.outcome, ManagedPolicyRequestOutcomeDto::NotAllowed);
        let conn = crate::state_lock::lock_state(&state);
        let repo = ManagedPolicyRepository::new(&conn);
        let initial = repo.get().expect("initial");
        let next = ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1000)))
            .expect("configured");
        assert!(repo
            .compare_and_set(&initial, &next, 1)
            .expect("test owner config"));
        drop(conn);
        let managed: ManagedPolicyStatusResponse = serde_json::from_value(
            status
                .handle(&request, &ordinary)
                .expect("configured status"),
        )
        .expect("status DTO");
        assert!(managed.enabled);
        assert_eq!(managed.selected_owner.as_deref(), Some("unix:uid:1000"));
        assert!(!managed.caller_is_owner);
        assert!(!managed.enforcement_confirmed);
        let active = editable.handle(&request, &admin).expect("active");
        assert_eq!(active["owner-selection-supported"], false);
        assert!(active.get("owner-candidate").is_none());
    }

    #[test]
    fn managed_policy_ipc_submit_and_list_use_the_authenticated_participants() {
        let state = state();
        let conn = crate::state_lock::lock_state(&state);
        let repo = ManagedPolicyRepository::new(&conn);
        let initial = repo.get().expect("initial");
        let owner =
            ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1000)))
                .expect("owner");
        assert!(repo
            .compare_and_set(&initial, &owner, 1)
            .expect("configure test"));
        let active = repo.get().expect("current");
        drop(conn);
        let revision = active.revision().to_string();
        let sender = ctx(1001, false);
        let other_admin = ctx(1002, true);
        let handler = Submit(Some(Arc::clone(&state)));
        let mut forged = submit(&revision);
        forged.payload["requester"] = json!("unix:uid:1000");
        assert_eq!(
            handler
                .handle(&forged, &sender)
                .expect_err("forged author")
                .code,
            IpcErrorCode::MalformedRequest
        );
        forged.payload = submit(&revision).payload;
        forged.payload["evidence"] = json!("alternate-verified-http");
        assert_eq!(
            handler
                .handle(&forged, &sender)
                .expect_err("forged evidence")
                .code,
            IpcErrorCode::MalformedRequest
        );
        let stale: ManagedPolicyRequestsSubmitResponse =
            serde_json::from_value(handler.handle(&submit("0"), &sender).expect("stale"))
                .expect("response");
        assert_eq!(stale.outcome, ManagedPolicyRequestOutcomeDto::StalePolicy);
        let queued: ManagedPolicyRequestsSubmitResponse =
            serde_json::from_value(handler.handle(&submit(&revision), &sender).expect("submit"))
                .expect("response");
        assert_eq!(queued.outcome, ManagedPolicyRequestOutcomeDto::Queued);
        let record = queued.request.expect("record");
        assert_eq!(record.requester, "unix:uid:1001");
        assert_eq!(record.owner, "unix:uid:1000");
        assert_eq!(record.address, "example.test");
        let list = List(Some(state), Access::ReadOnly);
        let query = req(IpcOperationName::ManagedPolicyRequestsList, json!({}));
        let applicant: ManagedPolicyRequestsListResponse =
            serde_json::from_value(list.handle(&query, &sender).expect("applicant"))
                .expect("response");
        assert_eq!(applicant.own_requests, vec![record.clone()]);
        assert!(applicant.owner_inbox.is_none());
        let administrator: ManagedPolicyRequestsListResponse =
            serde_json::from_value(list.handle(&query, &other_admin).expect("other admin"))
                .expect("response");
        assert!(administrator.own_requests.is_empty());
        assert!(administrator.owner_inbox.is_none());
        let actual_owner: ManagedPolicyRequestsListResponse =
            serde_json::from_value(list.handle(&query, &ctx(1000, false)).expect("owner"))
                .expect("response");
        let inbox = actual_owner.owner_inbox.expect("owner inbox");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].id, record.id);
        let raw = list
            .handle(&query, &ctx(1000, false))
            .expect("owner preview");
        assert_eq!(raw["owner-inbox"][0]["review-preview"]["action"], "add");
        assert!(raw["owner-inbox"][0]["review-preview"]["base-revision"].is_string());
    }

    #[test]
    fn managed_request_reject_is_owner_epoch_scoped_and_repeatable() {
        let state = state();
        let owner = ctx(1000, false);
        let applicant = ctx(1001, false);
        let other_admin = ctx(1002, true);
        let active = {
            let conn = crate::state_lock::lock_state(&state);
            let repo = ManagedPolicyRepository::new(&conn);
            let current = repo.get().expect("initial");
            let managed = ManagedPolicyConfiguration::new(true, owner.caller_principal.clone())
                .expect("mode");
            assert!(repo
                .compare_and_set(&current, &managed, 1)
                .expect("test mode"));
            repo.get().expect("managed")
        };
        let revision = active.revision().to_string();
        let queued: ManagedPolicyRequestsSubmitResponse = serde_json::from_value(
            Submit(Some(Arc::clone(&state)))
                .handle(&submit(&revision), &applicant)
                .expect("queued"),
        )
        .expect("DTO");
        let id = queued.request.expect("record").id;
        let reject = |epoch: &str| {
            req(
                IpcOperationName::ManagedPolicyRequestsReject,
                json!({
                    "request-id": id,
                    "expected-policy-revision": epoch,
                }),
            )
        };
        let handler = Reject(Some(Arc::clone(&state)));
        for outsider in [&applicant, &other_admin] {
            assert_eq!(
                handler
                    .handle(&reject(&revision), outsider)
                    .expect_err("not the owner")
                    .code,
                IpcErrorCode::Forbidden
            );
        }
        let stale: ManagedPolicyRequestsRejectResponse =
            serde_json::from_value(handler.handle(&reject("0"), &owner).expect("stale"))
                .expect("DTO");
        assert_eq!(
            stale.outcome,
            ManagedPolicyRequestsRejectOutcomeDto::StalePolicy
        );
        let first = handler
            .handle(&reject(&revision), &owner)
            .expect("rejected");
        assert_eq!(
            handler.handle(&reject(&revision), &owner).expect("retry"),
            first
        );
        let decided: ManagedPolicyRequestsRejectResponse =
            serde_json::from_value(first).expect("DTO");
        assert_eq!(
            decided.outcome,
            ManagedPolicyRequestsRejectOutcomeDto::Decided
        );
        assert_eq!(decided.request.expect("record").status, "rejected");
        let conn = crate::state_lock::lock_state(&state);
        assert!(nrr_storage::revisions::RevisionsRepository::new(&conn)
            .revision_counts()
            .expect("no rule writer")
            .is_empty());
    }

    #[test]
    fn pending_managed_transition_reports_recovery_and_suspends_request_mutations() {
        use nrr_storage::managed_policy_transition::{
            BeginManagedPolicyTransition, ManagedPolicyTransitionRepository,
            ManagedTransitionManifest, ManagedTransitionSubject,
        };

        let state = state();
        let owner = ctx(1000, false);
        let applicant = ctx(1001, false);
        let administrator = UserPrincipal::from_linux_uid(0);
        let replacement = UserPrincipal::from_linux_uid(1002);
        let manifest = ManagedTransitionManifest::new(
            "test-v1".into(),
            vec![ManagedTransitionSubject {
                principal: replacement.clone(),
                previous_plan: vec![1],
                proposed_plan: vec![2],
            }],
        )
        .expect("manifest");
        let active = {
            let conn = crate::state_lock::lock_state(&state);
            let repo = ManagedPolicyRepository::new(&conn);
            let current = repo.get().expect("initial");
            let managed = ManagedPolicyConfiguration::new(true, owner.caller_principal.clone())
                .expect("mode");
            assert!(repo
                .compare_and_set(&current, &managed, 1)
                .expect("fixture"));
            repo.get().expect("managed")
        };
        let revision = active.revision().to_string();
        let status = Status(Some(Arc::clone(&state)), Access::ReadOnly);
        let list = List(Some(Arc::clone(&state)), Access::ReadOnly);
        let submit_handler = Submit(Some(Arc::clone(&state)));
        let reject_handler = Reject(Some(Arc::clone(&state)));
        let status_query = req(IpcOperationName::ManagedPolicyStatusGet, json!({}));
        let list_query = req(IpcOperationName::ManagedPolicyRequestsList, json!({}));
        let queued: ManagedPolicyRequestsSubmitResponse = serde_json::from_value(
            submit_handler
                .handle(&submit(&revision), &applicant)
                .expect("queued"),
        )
        .expect("DTO");
        let reject_query = req(
            IpcOperationName::ManagedPolicyRequestsReject,
            json!({
                "request-id": queued.request.expect("record").id,
                "expected-policy-revision": revision,
            }),
        );
        let initial = status.handle(&status_query, &owner).expect("stable status");
        assert_eq!(initial["recovery-required"], json!(false));
        assert!(initial.get("last-transition-phase").is_none());

        let id = {
            let conn = crate::state_lock::lock_state(&state);
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            let next = ManagedPolicyConfiguration::new(true, Some(replacement.clone()))
                .expect("replacement");
            let BeginManagedPolicyTransition::Prepared(record) = journal
                .prepare(&administrator, &active, &next, &manifest, 2)
                .expect("prepare")
            else {
                panic!("new transition");
            };
            record.id
        };
        let pending = status
            .handle(&status_query, &owner)
            .expect("pending status");
        assert_eq!(pending["recovery-required"], json!(true));
        assert_eq!(pending["last-transition-phase"], json!("prepared"));
        assert_eq!(pending["revision"], json!(revision));
        assert_eq!(pending["selected-owner"], json!("unix:uid:1000"));
        assert_eq!(pending["enforcement-confirmed"], json!(false));
        let inbox_before = list.handle(&list_query, &owner).expect("read-only inbox");
        assert_eq!(inbox_before["policy"], pending);
        assert_eq!(
            submit_handler
                .handle(&submit(&revision), &applicant)
                .expect_err("no new request during recovery")
                .code,
            IpcErrorCode::RecoveryRequired
        );
        assert_eq!(
            reject_handler
                .handle(&reject_query, &owner)
                .expect_err("no decision during recovery")
                .code,
            IpcErrorCode::RecoveryRequired
        );
        assert_eq!(
            list.handle(&list_query, &owner).expect("unchanged inbox"),
            inbox_before
        );

        {
            let conn = crate::state_lock::lock_state(&state);
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            assert!(journal.mark_guarded(id, 3).expect("fixture guard"));
            assert!(journal.begin_apply(id, 4).expect("fixture apply"));
            assert!(journal.mark_verified(id, 5).expect("fixture verification"));
            assert!(journal.commit(id, 6).expect("fixture publication"));
        }
        let committed = status
            .handle(&status_query, &owner)
            .expect("unretired commit");
        assert_eq!(committed["recovery-required"], json!(true));
        assert_eq!(committed["last-transition-phase"], json!("committed"));
        assert_eq!(committed["selected-owner"], json!("unix:uid:1002"));
        assert_eq!(committed["enforcement-confirmed"], json!(false));
        {
            let conn = crate::state_lock::lock_state(&state);
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            assert!(journal.finish(id).expect("fixture retirement"));
        }
        let final_status = status.handle(&status_query, &owner).expect("stable status");
        assert_eq!(final_status["recovery-required"], json!(false));
        assert!(final_status.get("last-transition-phase").is_none());
        assert_eq!(final_status["selected-owner"], json!("unix:uid:1002"));
        assert_eq!(final_status["enforcement-confirmed"], json!(false));

        // A crash after a restore also leaves the journal pending until the
        // guarded recovery retires that attempt. A mismatched durable
        // pointer must never be shown as a stable configuration.
        {
            let conn = crate::state_lock::lock_state(&state);
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            let current = ManagedPolicyRepository::new(&conn).get().expect("current");
            let BeginManagedPolicyTransition::Prepared(record) = journal
                .prepare(
                    &administrator,
                    &current,
                    &ManagedPolicyConfiguration::default(),
                    &manifest,
                    7,
                )
                .expect("prepare again")
            else {
                panic!("new transition");
            };
            assert!(journal
                .mark_restored(record.id, 8)
                .expect("fixture restore"));
        }
        let restored = status
            .handle(&status_query, &owner)
            .expect("unretired restore");
        assert_eq!(restored["recovery-required"], json!(true));
        assert_eq!(restored["last-transition-phase"], json!("restored"));
        assert_eq!(restored["selected-owner"], json!("unix:uid:1002"));
        {
            let conn = crate::state_lock::lock_state(&state);
            conn.execute(
                "UPDATE managed_policy_configuration SET revision = revision + 1 WHERE id = 1",
                [],
            )
            .expect("simulate inconsistent pointer");
        }
        for result in [
            status.handle(&status_query, &owner),
            list.handle(&list_query, &owner),
        ] {
            assert_eq!(
                result
                    .expect_err("damaged journal cannot establish status")
                    .code,
                IpcErrorCode::RecoveryRequired
            );
        }
    }
}
