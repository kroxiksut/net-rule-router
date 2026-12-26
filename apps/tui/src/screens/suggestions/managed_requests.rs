//! The separate review-only inbox. It never uses automatic-rule actions.

use super::{call, CallError};
use crate::backend::Reply;
use crate::i18n::{key, Key, Texts};
use crate::state::AppState;
use crate::view::ViewLine;
use crossterm::event::{KeyCode, KeyEvent};
use nrr_client_logic::managed_policy::managed_policy_view;
use nrr_ipc_client::IpcClient;
use nrr_shared::display_text::display_text;
use nrr_shared::ipc::IpcOperationName as Op;
use nrr_shared::ipc_payloads::{
    ManagedPolicyRequestDto, ManagedPolicyRequestOutcomeDto,
    ManagedPolicyRequestsApproveOutcomeDto, ManagedPolicyRequestsApproveRequest,
    ManagedPolicyRequestsApproveResponse, ManagedPolicyRequestsListRequest,
    ManagedPolicyRequestsListResponse, ManagedPolicyRequestsRejectOutcomeDto,
    ManagedPolicyRequestsRejectRequest, ManagedPolicyRequestsRejectResponse,
    ManagedPolicyRequestsSubmitRequest, ManagedPolicyRequestsSubmitResponse,
    ManagedRequestManualReasonDto, ManagedRequestReviewActionDto,
};
use nrr_shared::RouteRole;

pub(super) const TITLE: Key = key("managed-policy.requests.title", "Managed policy requests");
pub(super) const OPEN: Key = key(
    "managed-policy.requests.tui-open",
    "u: managed policy requests",
);
const HELP: Key = key(
    "managed-policy.requests.tui-help",
    "u: return to suggested addresses; r: refresh requests",
);
const HELP_SEND: Key = key("managed-policy.requests.tui-send", "a: enter a request");
const HELP_REJECT: Key = key(
    "managed-policy.requests.tui-reject",
    "d: decline a request by ID",
);
const HELP_APPROVE: Key = key(
    "managed-policy.requests.tui-approve",
    "v: approve a reviewed request by ID",
);
const APPROVE_INPUT: Key = key(
    "managed-policy.requests.tui-approve-input",
    "Enter the ID of the request whose preview you reviewed.",
);
const INPUT: Key = key(
    "managed-policy.requests.tui-input",
    "Enter hostname or IP, connection (p/s), and reason (1–4), separated by spaces.",
);
const REASONS: Key = key("managed-policy.requests.tui-reasons", "p: Main; s: Additional. 1: access needed; 2: work or study; 3: unavailable; 4: connection quality.");
const INVALID: Key = key(
    "managed-policy.requests.invalid-input",
    "Enter one hostname or IP, a connection and a reason.",
);
const DISABLED: Key = key(
    "managed-policy.requests.disabled",
    "Managed mode must be active to submit a request.",
);
const OWN: Key = key("managed-policy.requests.own", "Your requests");
const INBOX: Key = key("managed-policy.requests.inbox", "Requests addressed to you");
const EMPTY: Key = key("managed-policy.requests.empty", "No requests");
const ACCEPTANCE_UNAVAILABLE: Key = key(
    "managed-policy.requests.owner-acceptance-unavailable",
    "Approving requests is unavailable until applying the owner's routing rule can be confirmed.",
);
const ROW: Key = key(
    "managed-policy.requests.row",
    "{address} · {route} · {status} · {reason}",
);
const REQUESTER: Key = key(
    "managed-policy.requests.requester",
    "Requested by {requester}",
);
const REQUEST_ID: Key = key("managed-policy.requests.request-id", "Request ID: {id}");
const PREVIEW: Key = key("managed-policy.requests.preview.label", "Preview: {action}");
const PREVIEW_NOTE: Key = key(
    "managed-policy.requests.preview.note",
    "The preview covers exact rules only. Other rules may affect the final route.",
);
const REJECT_INPUT: Key = key(
    "managed-policy.requests.tui-decline-input",
    "Enter the request ID to decline.",
);

#[derive(Debug)]
enum RejectNote {
    Confirmed,
    StatusChanged(String),
    Stale,
    Busy,
    NotFound,
    NotPending,
    Approval(ManagedPolicyRequestsApproveOutcomeDto),
}

#[derive(Debug, Default)]
pub(super) struct ManagedRequests {
    pub open: bool,
    pub input: Option<String>,
    reject_input: bool,
    approve_input: bool,
    answer: Option<ManagedPolicyRequestsListResponse>,
    generation: u64,
    serial: u64,
    loading: bool,
    submitting: bool,
    failure: Option<CallError>,
    outcome: Option<ManagedPolicyRequestOutcomeDto>,
    decision_note: Option<RejectNote>,
    invalid: bool,
}

fn can_request(app: &AppState) -> bool {
    app.link.is_connected()
        && app.suggestions.managed_requests.generation == app.dns_connection_generation
        && managed_policy_view(
            app.suggestions
                .managed_requests
                .answer
                .as_ref()
                .map(|r| &r.policy),
        )
        .can_request
}

pub(super) fn toggle(app: &mut AppState) {
    let state = &mut app.suggestions.managed_requests;
    state.open = !state.open;
    state.input = None;
    state.reject_input = false;
    state.approve_input = false;
    app.scroll = 0;
    if state.open {
        load(app);
    } else {
        state.serial = state.serial.wrapping_add(1);
        state.answer = None;
        state.loading = false;
        state.submitting = false;
    }
}

pub(super) fn invalidate_for_status(
    app: &mut AppState,
    status: Option<&nrr_shared::ipc_payloads::ManagedPolicyStatusResponse>,
) {
    let previous = app.rules.managed_policy_status.as_ref();
    let changed = status != previous;
    let state = &mut app.suggestions.managed_requests;
    if changed {
        state.outcome = None;
        state.decision_note = None;
        state.invalid = false;
    }
    let stale_answer = state
        .answer
        .as_ref()
        .is_some_and(|answer| status != Some(&answer.policy));
    if stale_answer || (state.loading || state.submitting) && changed || status.is_none() {
        state.serial = state.serial.wrapping_add(1);
        state.answer = None;
        state.input = None;
        state.reject_input = false;
        state.approve_input = false;
        state.loading = false;
        state.submitting = false;
        state.outcome = None;
        state.decision_note = None;
        if state.open && status.is_some() {
            load(app);
        }
    }
}

pub(super) fn load(app: &mut AppState) {
    if !app.link.is_connected() {
        return;
    }
    let generation = app.dns_connection_generation;
    let state = &mut app.suggestions.managed_requests;
    if state.generation != generation {
        state.generation = generation;
        state.loading = false;
        state.submitting = false;
        state.input = None;
        state.reject_input = false;
        state.approve_input = false;
        state.outcome = None;
        state.decision_note = None;
    }
    if state.loading || state.submitting {
        return;
    }
    state.loading = true;
    state.serial = state.serial.wrapping_add(1);
    let serial = state.serial;
    state.answer = None;
    state.failure = None;
    app.outbox.push(Box::new(move |client: &dyn IpcClient| {
        let result = call::<ManagedPolicyRequestsListResponse>(
            client,
            Op::ManagedPolicyRequestsList,
            &ManagedPolicyRequestsListRequest {},
        );
        Reply::new(move |app| {
            if app.dns_connection_generation != generation
                || app.suggestions.managed_requests.serial != serial
            {
                return;
            }
            let state = &mut app.suggestions.managed_requests;
            state.loading = false;
            match result {
                Ok(answer) => {
                    state.answer = Some(answer.clone());
                    crate::screens::managed_policy::adopt(app, Some(answer.policy));
                }
                Err(error) => state.failure = Some(error),
            }
        })
    }));
}

fn parse(text: &str, revision: &str) -> Option<ManagedPolicyRequestsSubmitRequest> {
    let mut parts = text.split_whitespace();
    let address = parts.next()?;
    if address.len() > 1024 {
        return None;
    }
    let desired_route = match parts.next()? {
        "p" => RouteRole::Primary,
        "s" => RouteRole::Secondary,
        _ => return None,
    };
    let reason = match parts.next()? {
        "1" => ManagedRequestManualReasonDto::ManualAccessNeeded,
        "2" => ManagedRequestManualReasonDto::ManualWorkStudy,
        "3" => ManagedRequestManualReasonDto::ManualUnavailable,
        "4" => ManagedRequestManualReasonDto::ManualConnectionQuality,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(ManagedPolicyRequestsSubmitRequest {
        expected_revision: revision.to_owned(),
        address: address.to_owned(),
        desired_route,
        reason,
    })
}

fn submit(app: &mut AppState, text: &str) {
    if !can_request(app) {
        return;
    }
    let state = &mut app.suggestions.managed_requests;
    if state.submitting || state.loading {
        return;
    }
    let Some(answer) = state.answer.as_ref() else {
        return;
    };
    let Some(request) = parse(text, &answer.policy.revision) else {
        state.invalid = true;
        return;
    };
    state.invalid = false;
    state.failure = None;
    state.outcome = None;
    state.submitting = true;
    let generation = state.generation;
    let serial = state.serial;
    app.outbox.push(Box::new(move |client: &dyn IpcClient| {
        let result = call::<ManagedPolicyRequestsSubmitResponse>(
            client,
            Op::ManagedPolicyRequestsSubmit,
            &request,
        );
        Reply::new(move |app| {
            if app.dns_connection_generation != generation
                || app.suggestions.managed_requests.serial != serial
            {
                return;
            }
            let state = &mut app.suggestions.managed_requests;
            state.submitting = false;
            match result {
                Ok(response) => {
                    state.outcome = Some(response.outcome);
                    load(app);
                }
                Err(error) => state.failure = Some(error),
            }
        })
    }));
}

fn start_input(app: &mut AppState) {
    if can_request(app) && !app.suggestions.managed_requests.submitting {
        app.suggestions.managed_requests.reject_input = false;
        app.suggestions.managed_requests.approve_input = false;
        app.suggestions.managed_requests.input = Some(String::new());
    }
}

fn can_review(app: &AppState) -> bool {
    let state = &app.suggestions.managed_requests;
    app.link.is_connected()
        && state.generation == app.dns_connection_generation
        && state.answer.as_ref().is_some_and(|answer| {
            managed_policy_view(Some(&answer.policy)).mode == "managed"
                && !answer.policy.recovery_required
                && answer.policy.caller_is_owner
                && answer.owner_inbox.is_some()
        })
}

fn start_reject_input(app: &mut AppState) {
    if can_review(app) && !app.suggestions.managed_requests.submitting {
        app.suggestions.managed_requests.reject_input = true;
        app.suggestions.managed_requests.approve_input = false;
        app.suggestions.managed_requests.input = Some(String::new());
    }
}

fn can_approve(app: &AppState) -> bool {
    can_review(app)
        && app
            .suggestions
            .managed_requests
            .answer
            .as_ref()
            .is_some_and(|answer| {
                let view = managed_policy_view(Some(&answer.policy));
                view.configuration_supported && view.enforcement_confirmed
            })
}

fn start_approve_input(app: &mut AppState) {
    if can_approve(app) && !app.suggestions.managed_requests.submitting {
        app.suggestions.managed_requests.reject_input = false;
        app.suggestions.managed_requests.approve_input = true;
        app.suggestions.managed_requests.input = Some(String::new());
    }
}

fn approve(app: &mut AppState, id: &str) {
    if !can_approve(app) {
        return;
    }
    let state = &mut app.suggestions.managed_requests;
    if state.submitting || state.loading {
        return;
    }
    let Some(answer) = state.answer.as_ref() else {
        return;
    };
    let id = id.trim();
    let preview = answer.owner_inbox.as_ref().and_then(|records| {
        records
            .iter()
            .find(|record| {
                record.id == id
                    && record.status == "pending"
                    && record.owner_revision == answer.policy.revision
            })
            .and_then(|record| record.review_preview.as_ref())
    });
    let Some(preview) = preview.filter(|p| p.action != ManagedRequestReviewActionDto::Conflict)
    else {
        state.decision_note = Some(RejectNote::NotPending);
        return;
    };
    let request = ManagedPolicyRequestsApproveRequest {
        request_id: id.to_owned(),
        expected_policy_revision: answer.policy.revision.clone(),
        reviewed_base: preview.base_revision.clone(),
    };
    state.submitting = true;
    state.decision_note = None;
    state.outcome = None;
    state.failure = None;
    let generation = state.generation;
    let serial = state.serial;
    app.outbox.push(Box::new(move |client: &dyn IpcClient| {
        let result = call::<ManagedPolicyRequestsApproveResponse>(
            client,
            Op::ManagedPolicyRequestsApprove,
            &request,
        );
        Reply::new(move |app| {
            if app.dns_connection_generation != generation
                || app.suggestions.managed_requests.serial != serial
            {
                return;
            }
            let state = &mut app.suggestions.managed_requests;
            state.submitting = false;
            match result {
                Ok(response) => {
                    state.decision_note = Some(RejectNote::Approval(response.outcome));
                    load(app);
                }
                Err(error) => state.failure = Some(error),
            }
        })
    }));
}

fn reject(app: &mut AppState, id: &str) {
    if !can_review(app) {
        return;
    }
    let state = &mut app.suggestions.managed_requests;
    if state.submitting || state.loading {
        return;
    }
    let Some(answer) = state.answer.as_ref() else {
        return;
    };
    let id = id.trim();
    let pending = answer.owner_inbox.as_ref().is_some_and(|records| {
        records.iter().any(|record| {
            record.id == id
                && record.status == "pending"
                && record.owner_revision == answer.policy.revision
        })
    });
    if !pending {
        state.decision_note = Some(RejectNote::NotPending);
        return;
    }
    let request = ManagedPolicyRequestsRejectRequest {
        request_id: id.to_owned(),
        expected_policy_revision: answer.policy.revision.clone(),
    };
    state.submitting = true;
    state.outcome = None;
    state.decision_note = None;
    state.failure = None;
    let generation = state.generation;
    let serial = state.serial;
    app.outbox.push(Box::new(move |client: &dyn IpcClient| {
        let result = call::<ManagedPolicyRequestsRejectResponse>(
            client,
            Op::ManagedPolicyRequestsReject,
            &request,
        );
        Reply::new(move |app| {
            if app.dns_connection_generation != generation
                || app.suggestions.managed_requests.serial != serial
            {
                return;
            }
            let state = &mut app.suggestions.managed_requests;
            state.submitting = false;
            match result {
                Ok(response) => {
                    state.decision_note = Some(match response.outcome {
                        ManagedPolicyRequestsRejectOutcomeDto::Decided => match response.request {
                            Some(record)
                                if record.id == request.request_id
                                    && record.status == "rejected" =>
                            {
                                RejectNote::Confirmed
                            }
                            Some(record)
                                if record.id == request.request_id
                                    && matches!(
                                        record.status.as_str(),
                                        "accepted" | "expired" | "owner-changed"
                                    ) =>
                            {
                                RejectNote::StatusChanged(record.status)
                            }
                            _ => RejectNote::NotFound,
                        },
                        ManagedPolicyRequestsRejectOutcomeDto::StalePolicy => RejectNote::Stale,
                        ManagedPolicyRequestsRejectOutcomeDto::Busy => RejectNote::Busy,
                        ManagedPolicyRequestsRejectOutcomeDto::NotFound => RejectNote::NotFound,
                    });
                    load(app);
                }
                Err(error) => state.failure = Some(error),
            }
        })
    }));
}

pub(super) fn on_key(app: &mut AppState, key: KeyEvent) -> bool {
    let reject_input = app.suggestions.managed_requests.reject_input;
    let approve_input = app.suggestions.managed_requests.approve_input;
    if let Some(input) = app.suggestions.managed_requests.input.as_mut() {
        if input.len() >= 1050 && matches!(key.code, KeyCode::Char(_)) {
            return true;
        }
        match crate::screens::inspect::edit(input, key) {
            crate::screens::inspect::Edit::Typing => {}
            crate::screens::inspect::Edit::Done(text) => {
                app.suggestions.managed_requests.input = None;
                app.suggestions.managed_requests.reject_input = false;
                app.suggestions.managed_requests.approve_input = false;
                if approve_input {
                    approve(app, &text);
                } else if reject_input {
                    reject(app, &text);
                } else {
                    submit(app, &text);
                }
            }
            crate::screens::inspect::Edit::Cancelled => {
                app.suggestions.managed_requests.input = None;
                app.suggestions.managed_requests.reject_input = false;
                app.suggestions.managed_requests.approve_input = false;
            }
        }
        return true;
    }
    match key.code {
        KeyCode::Char('u') => toggle(app),
        KeyCode::Char('r') => load(app),
        KeyCode::Char('a') => start_input(app),
        KeyCode::Char('d') => start_reject_input(app),
        KeyCode::Char('v') => start_approve_input(app),
        KeyCode::Up => app.scroll = app.scroll.saturating_sub(1),
        KeyCode::Down => app.scroll = app.scroll.saturating_add(1),
        KeyCode::Home => app.scroll = 0,
        _ => return false,
    }
    true
}

pub(super) fn on_line(app: &mut AppState, line: &str) -> bool {
    if app.suggestions.managed_requests.input.take().is_some() {
        let reject_input = app.suggestions.managed_requests.reject_input;
        let approve_input = app.suggestions.managed_requests.approve_input;
        app.suggestions.managed_requests.reject_input = false;
        app.suggestions.managed_requests.approve_input = false;
        if !line.trim().is_empty() {
            if approve_input {
                approve(app, line);
            } else if reject_input {
                reject(app, line);
            } else {
                submit(app, line);
            }
        }
        return true;
    }
    match line.trim() {
        "u" => toggle(app),
        "r" => load(app),
        "a" => start_input(app),
        "d" => start_reject_input(app),
        "v" => start_approve_input(app),
        other => {
            if let Some(text) = other.strip_prefix("a ") {
                submit(app, text);
            } else if let Some(id) = other.strip_prefix("d ") {
                reject(app, id);
            } else if let Some(id) = other.strip_prefix("v ") {
                approve(app, id);
            } else {
                return false;
            }
        }
    }
    true
}

pub(super) fn prompt(app: &AppState) -> Option<Key> {
    app.suggestions.managed_requests.input.as_ref().map(|_| {
        if app.suggestions.managed_requests.approve_input {
            APPROVE_INPUT
        } else if app.suggestions.managed_requests.reject_input {
            REJECT_INPUT
        } else {
            INPUT
        }
    })
}

fn outcome_key(outcome: ManagedPolicyRequestOutcomeDto) -> Key {
    match outcome {
        ManagedPolicyRequestOutcomeDto::Queued => key(
            "managed-policy.requests.outcome.queued",
            "Request sent for review.",
        ),
        ManagedPolicyRequestOutcomeDto::Duplicate => key(
            "managed-policy.requests.outcome.duplicate",
            "This request is already awaiting review.",
        ),
        ManagedPolicyRequestOutcomeDto::StalePolicy => key(
            "managed-policy.requests.outcome.stale-policy",
            "The policy owner or mode changed. Refresh and review the request again.",
        ),
        ManagedPolicyRequestOutcomeDto::NotAllowed => key(
            "managed-policy.requests.outcome.not-allowed",
            "Requests cannot be submitted for the current policy and account.",
        ),
        ManagedPolicyRequestOutcomeDto::RequesterLimit => key(
            "managed-policy.requests.outcome.requester-limit",
            "You have reached the limit of requests awaiting review.",
        ),
        ManagedPolicyRequestOutcomeDto::QueueFull => key(
            "managed-policy.requests.outcome.queue-full",
            "The request queue is full. Try again after pending requests have been resolved.",
        ),
    }
}

fn record_lines(
    records: &[ManagedPolicyRequestDto],
    inbox: bool,
    texts: &Texts,
    lines: &mut Vec<ViewLine>,
) {
    if records.is_empty() {
        lines.push(ViewLine::text(texts.get(EMPTY)));
    }
    for record in records {
        let route = match record.desired_route {
            RouteRole::Primary => texts.get(key("route.primary", "Main")),
            RouteRole::Secondary => texts.get(key("route.secondary", "Additional")),
        };
        let status = texts.dynamic(
            &format!("managed-policy.requests.status.{}", record.status),
            &record.status,
        );
        let reason = texts.dynamic(
            &format!("managed-policy.requests.{}", record.reason),
            &record.reason,
        );
        lines.push(ViewLine::text(texts.fill(
            ROW,
            &[
                ("address", display_text(&record.address).into_owned()),
                ("route", route),
                ("status", status),
                ("reason", reason),
            ],
        )));
        if inbox {
            lines.push(ViewLine::text(texts.fill(
                REQUESTER,
                &[("requester", display_text(&record.requester).into_owned())],
            )));
            lines.push(ViewLine::text(texts.fill(
                REQUEST_ID,
                &[("id", display_text(&record.id).into_owned())],
            )));
            if record.status == "pending" {
                let action = match record.review_preview.as_ref().map(|preview| preview.action) {
                    Some(ManagedRequestReviewActionDto::Add) => {
                        key("managed-policy.requests.preview.add", "Add an exact rule")
                    }
                    Some(ManagedRequestReviewActionDto::Move) => key(
                        "managed-policy.requests.preview.move",
                        "Move the existing exact rule",
                    ),
                    Some(ManagedRequestReviewActionDto::AlreadyMatches) => key(
                        "managed-policy.requests.preview.already-matches",
                        "The exact rule already matches",
                    ),
                    Some(ManagedRequestReviewActionDto::Conflict) => key(
                        "managed-policy.requests.preview.conflict",
                        "An existing exact rule conflicts",
                    ),
                    None => key(
                        "managed-policy.requests.preview.unavailable",
                        "Preview unavailable",
                    ),
                };
                lines.push(ViewLine::text(
                    texts.fill(PREVIEW, &[("action", texts.get(action))]),
                ));
            }
        }
        if let Some(evidence) = &record.evidence {
            let label = texts.dynamic(
                &format!("managed-policy.requests.evidence.{evidence}"),
                evidence,
            );
            lines.push(ViewLine::text(
                label.replace(
                    "{status}",
                    &record
                        .http_status
                        .map(|s| s.to_string())
                        .unwrap_or_default(),
                ),
            ));
        }
    }
}

pub(super) fn lines(app: &AppState, texts: &Texts) -> Vec<ViewLine> {
    let state = &app.suggestions.managed_requests;
    let mut lines = vec![ViewLine::text(texts.get(HELP))];
    if let Some(input) = &state.input {
        if state.approve_input {
            lines.push(ViewLine::text(texts.get(APPROVE_INPUT)));
        } else if state.reject_input {
            lines.push(ViewLine::text(texts.get(REJECT_INPUT)));
        } else {
            lines.push(ViewLine::text(texts.get(INPUT)));
            lines.push(ViewLine::text(texts.get(REASONS)));
        }
        lines.push(ViewLine::text(input.clone()));
    }
    if state.invalid {
        lines.push(ViewLine::text(texts.get(INVALID)));
    }
    if let Some(error) = &state.failure {
        lines.push(ViewLine::text(error.text(texts)));
    }
    if let Some(outcome) = state.outcome {
        lines.push(ViewLine::text(texts.get(outcome_key(outcome))));
    }
    if let Some(note) = &state.decision_note {
        let message = match note {
            RejectNote::Confirmed => texts.get(key(
                "managed-policy.requests.reject-confirmed",
                "The service confirmed the request was declined.",
            )),
            RejectNote::StatusChanged(status) => texts.fill(
                key(
                    "managed-policy.requests.reject-status-changed",
                    "The request is now {status}.",
                ),
                &[(
                    "status",
                    texts.dynamic(&format!("managed-policy.requests.status.{status}"), status),
                )],
            ),
            RejectNote::Stale => {
                texts.get(outcome_key(ManagedPolicyRequestOutcomeDto::StalePolicy))
            }
            RejectNote::Busy => texts.get(key(
                "managed-policy.requests.reject-busy",
                "A decision is already in progress.",
            )),
            RejectNote::NotFound => texts.get(key(
                "managed-policy.requests.reject-not-found",
                "The request is no longer available.",
            )),
            RejectNote::NotPending => texts.get(key(
                "managed-policy.requests.reject-not-pending",
                "This request is not awaiting your decision.",
            )),
            RejectNote::Approval(outcome) => {
                use ManagedPolicyRequestsApproveOutcomeDto as Outcome;
                let (slug, fallback) = match outcome {
                    Outcome::Decided => (
                        "decided",
                        "The service recorded the decision. Refresh to see the request status.",
                    ),
                    Outcome::InFlight => ("in-flight", "The decision is awaiting confirmation."),
                    Outcome::Released => (
                        "released",
                        "The approval was not applied. Review the request again.",
                    ),
                    Outcome::StalePolicy => (
                        "stale-policy",
                        "The policy changed. Review the request again.",
                    ),
                    Outcome::StaleBook => (
                        "stale-book",
                        "The rules changed. Review the updated preview.",
                    ),
                    Outcome::Busy => ("busy", "A decision is already in progress."),
                    Outcome::Conflict => {
                        ("conflict", "The request conflicts with an existing rule.")
                    }
                    Outcome::NotFound => ("not-found", "The request is no longer available."),
                };
                texts.dynamic(
                    &format!("managed-policy.requests.approve-result.{slug}"),
                    fallback,
                )
            }
        };
        lines.push(ViewLine::text(message));
    }
    if !app.link.is_connected()
        || state.generation != app.dns_connection_generation
        || state.answer.is_none()
    {
        lines.push(ViewLine::text(
            texts.get(crate::screens::managed_policy::UNKNOWN),
        ));
        return lines;
    }
    let Some(answer) = &state.answer else {
        return lines;
    };
    let view = managed_policy_view(Some(&answer.policy));
    lines.push(ViewLine::text(
        texts.get(crate::screens::managed_policy::mode_key(view.mode)),
    ));
    if view.recovery_required {
        lines.push(ViewLine::text(
            texts.get(crate::screens::managed_policy::RECOVERY_REQUIRED),
        ));
    }
    if view.can_request {
        lines.push(ViewLine::text(texts.get(HELP_SEND)));
    }
    if can_review(app) {
        lines.push(ViewLine::text(texts.get(HELP_REJECT)));
    }
    if can_approve(app) {
        lines.push(ViewLine::text(texts.get(HELP_APPROVE)));
    }
    if view.mode == "independent" && !view.recovery_required {
        lines.push(ViewLine::text(texts.get(DISABLED)));
    }
    lines.push(ViewLine::text(texts.get(OWN)));
    record_lines(&answer.own_requests, false, texts, &mut lines);
    if let Some(inbox) = &answer.owner_inbox {
        lines.push(ViewLine::text(texts.get(INBOX)));
        if !can_approve(app) {
            lines.push(ViewLine::text(texts.get(ACCEPTANCE_UNAVAILABLE)));
        }
        if !inbox.is_empty() {
            lines.push(ViewLine::text(texts.get(PREVIEW_NOTE)));
        }
        record_lines(inbox, true, texts, &mut lines);
    }
    lines
}
