//! Only the typed observation operations available to the automation profile.
//! No caller-selected endpoint, principal, operation or raw payload.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use nrr_shared::ipc::{IpcOperationName, IPC_CONTRACT_REVISION};
use nrr_shared::ipc_payloads::CtlSecuritySummaryResponse;
use nrr_shared::ipc_payloads::{
    ContractNegotiateClientKind, CtlConnectionPreviewRequest, CtlConnectionPreviewResponse,
    CtlConnectionProposeRequest, CtlConnectionProposeResponse, CtlDiagnosticEventsRequest,
    CtlDiagnosticEventsResponse, CtlRulesPreviewRequest, CtlRulesPreviewResponse,
    CtlSnapshotInterfacesResponse, DnsObservationGetResponse, DnsObservationStartRequest,
    DnsObservationStatus, DnsObservationTicket, MutationConfirmResponse, OperationStatusRequest,
    OperationStatusResponse, RulesListRequest, RulesListResponse, SnapshotInterfacesRequest,
};
use nrr_shared::ipc_payloads::{
    CtlSecurityAckPreview, CtlSecurityAckRequest, CtlSecurityAlertsResponse,
};
use nrr_shared::ipc_transport::IpcErrorCode;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::protocol::{
    build_contract_negotiate_as, build_request_envelope, interpret_negotiate_response,
    NegotiateParse, CLIENT_PROTOCOL_VERSION,
};
use crate::wire::{read_frame, write_frame, WireError};

fn preview_error_label(response: &Value) -> &'static str {
    match (
        response.pointer("/error/code").and_then(Value::as_str),
        response.pointer("/error/message").and_then(Value::as_str),
    ) {
        (Some("precondition_failed"), Some("preview.adapter-unavailable")) => "adapter-unavailable",
        (Some("precondition_failed"), Some("security status requires review")) => {
            "security-review-required"
        }
        (Some("precondition_failed"), Some("adapter is already assigned to the other role")) => {
            "adapter-already-assigned"
        }
        (Some("precondition_failed"), Some("rules changed elsewhere")) => "rules-changed",
        (Some("precondition_failed"), Some("interactive review required")) => {
            "interactive-review-required"
        }
        (Some("precondition_failed"), Some("alert is no longer active")) => {
            "alert-no-longer-active"
        }
        (Some("precondition_failed"), Some("stored rules cannot be safely edited")) => {
            "rules-edit-unavailable"
        }
        (Some("forbidden" | "unauthorized"), _) => "access-denied",
        _ => "preview-unavailable",
    }
}

fn negotiate(io: &mut (impl Read + Write)) -> Option<()> {
    let request =
        build_contract_negotiate_as(CLIENT_PROTOCOL_VERSION, ContractNegotiateClientKind::Ctl);
    write_frame(io, &request).ok()?;
    let response: Value = read_frame(io).ok()?;
    if response.get("request-id").and_then(Value::as_str) != Some("handshake-1") {
        return None;
    }
    match interpret_negotiate_response(&response) {
        NegotiateParse::Ok(info) if info.contract_revision == IPC_CONTRACT_REVISION => Some(()),
        _ => None,
    }
}

fn negotiate_preview(io: &mut (impl Read + Write)) -> Result<(), &'static str> {
    negotiate_as(io, ContractNegotiateClientKind::Ctl)
}

fn negotiate_as(
    io: &mut (impl Read + Write),
    kind: ContractNegotiateClientKind,
) -> Result<(), &'static str> {
    negotiate_with_denial(io, kind, "ipc-handshake-access-denied")
}

fn negotiate_security_read(io: &mut (impl Read + Write)) -> Result<(), &'static str> {
    // Only a matching refusal from the service is an authorization decision.
    // A local pipe read can independently fail with Win32 ERROR_ACCESS_DENIED.
    negotiate_with_denial(io, ContractNegotiateClientKind::Ctl, "access-denied")
}

fn negotiate_with_denial(
    io: &mut (impl Read + Write),
    kind: ContractNegotiateClientKind,
    denial: &'static str,
) -> Result<(), &'static str> {
    let request = build_contract_negotiate_as(CLIENT_PROTOCOL_VERSION, kind);
    write_frame(io, &request).map_err(|_| "ipc-handshake-write")?;
    let response: Value = read_frame(io).map_err(handshake_read_error)?;
    if response.get("request-id").and_then(Value::as_str) != Some("handshake-1") {
        return Err("ipc-handshake-response");
    }
    match response.get("ok").and_then(Value::as_bool) {
        Some(false) => {
            let code = response
                .pointer("/error/code")
                .and_then(|value| serde_json::from_value::<IpcErrorCode>(value.clone()).ok());
            return Err(match code {
                Some(IpcErrorCode::Forbidden | IpcErrorCode::Unauthorized) => denial,
                Some(IpcErrorCode::InvalidVersion) => "ipc-handshake-version",
                _ => "ipc-handshake-rejected",
            });
        }
        Some(true) => {}
        None => return Err("ipc-handshake-response"),
    }
    match interpret_negotiate_response(&response) {
        NegotiateParse::Ok(info) if info.contract_revision == IPC_CONTRACT_REVISION => Ok(()),
        NegotiateParse::Ok(_) => Err("ipc-handshake-version"),
        _ => Err("ipc-handshake-response"),
    }
}

fn handshake_read_error(error: WireError) -> &'static str {
    match error {
        WireError::Io(error) => {
            #[cfg(windows)]
            let win32_code = error.raw_os_error().map(|code| {
                let unsigned = code as u32;
                if unsigned & 0xFFFF_0000 == 0x8007_0000 {
                    (unsigned & 0xFFFF) as i32
                } else {
                    code
                }
            });
            #[cfg(windows)]
            match win32_code {
                Some(233) => return "ipc-handshake-pipe-disconnected",
                Some(232) => return "ipc-handshake-pipe-closing",
                Some(995) => return "ipc-handshake-io-aborted",
                Some(6) => return "ipc-handshake-invalid-handle",
                Some(5) => return "ipc-handshake-access-denied",
                Some(121) => return "ipc-handshake-timeout",
                Some(0) => return "ipc-handshake-win32-zero",
                Some(2) => return "ipc-handshake-file-not-found",
                Some(87) => return "ipc-handshake-invalid-parameter",
                Some(109) => return "ipc-handshake-closed",
                Some(231) => return "ipc-handshake-pipe-busy",
                Some(234) => return "ipc-handshake-more-data",
                Some(1223) => return "ipc-handshake-cancelled",
                _ => {}
            }
            match error.kind() {
                std::io::ErrorKind::UnexpectedEof => "ipc-handshake-eof",
                std::io::ErrorKind::TimedOut => "ipc-handshake-timeout",
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset => {
                    "ipc-handshake-closed"
                }
                _ => "ipc-handshake-io",
            }
        }
        _ => "ipc-handshake-frame",
    }
}

fn read_reply<T: DeserializeOwned>(
    io: &mut (impl Read + Write),
    operation: IpcOperationName,
    payload: Value,
) -> Option<T> {
    negotiate(io)?;
    exchange_reply(io, operation, "ctl-observation-1", payload).ok()
}

fn exchange_reply<T: DeserializeOwned>(
    io: &mut (impl Read + Write),
    operation: IpcOperationName,
    id: &str,
    payload: Value,
) -> Result<T, DnsObservationError> {
    write_frame(io, &build_request_envelope(operation, id, payload))
        .map_err(|_| DnsObservationError::Unavailable)?;
    let response: Value = read_frame(io).map_err(|_| DnsObservationError::Unavailable)?;
    if response.get("request-id").and_then(Value::as_str) != Some(id) {
        return Err(DnsObservationError::Unavailable);
    }
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = response
            .pointer("/error/code")
            .and_then(|value| serde_json::from_value::<IpcErrorCode>(value.clone()).ok());
        return Err(match code {
            Some(IpcErrorCode::BusyConflict) => DnsObservationError::Busy,
            Some(IpcErrorCode::Unauthorized | IpcErrorCode::Forbidden) => {
                DnsObservationError::Denied
            }
            _ => DnsObservationError::Unavailable,
        });
    }
    serde_json::from_value(
        response
            .get("payload")
            .ok_or(DnsObservationError::Unavailable)?
            .clone(),
    )
    .map_err(|_| DnsObservationError::Unavailable)
}

/// A bounded observation failure, without raw request or transport details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsObservationError {
    Unavailable,
    Busy,
    Denied,
    Timeout,
    Invalidated,
}

/// One budget for authentication, a possible 30 s service cooldown and the check.
pub const DNS_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(50);

fn dns_exchange<T: DeserializeOwned>(
    io: &mut (impl Read + Write),
    deadline: Instant,
    operation: IpcOperationName,
    id: &str,
    payload: Value,
) -> Result<T, DnsObservationError> {
    if Instant::now() >= deadline {
        return Err(DnsObservationError::Timeout);
    }
    let reply = exchange_reply(io, operation, id, payload);
    if Instant::now() >= deadline {
        return Err(DnsObservationError::Timeout);
    }
    reply
}

fn observe_dns(
    io: &mut (impl Read + Write),
    deadline: Instant,
) -> Result<DnsObservationGetResponse, DnsObservationError> {
    negotiate(io).ok_or(DnsObservationError::Unavailable)?;
    let start = serde_json::to_value(DnsObservationStartRequest {})
        .map_err(|_| DnsObservationError::Unavailable)?;
    let mut invalidated: Option<DnsObservationTicket> = None;
    let mut restarts = 0_u8;
    let mut poll = 0_u32;
    let mut attempt = 0_u32;
    loop {
        let id = if attempt == 0 {
            "ctl-dns-start".to_owned()
        } else {
            format!("ctl-dns-start-{attempt}")
        };
        attempt += 1;
        // A busy service has not issued us a ticket. Never join another check.
        let ticket: DnsObservationTicket = match dns_exchange(
            io,
            deadline,
            IpcOperationName::DnsObservationStart,
            &id,
            start.clone(),
        ) {
            Err(DnsObservationError::Busy) => {
                let reason = if invalidated.is_some() {
                    DnsObservationError::Invalidated
                } else {
                    DnsObservationError::Busy
                };
                wait_dns_retry(deadline, reason)?;
                continue;
            }
            result => result?,
        };
        if ticket.instance_id.is_empty()
            || ticket.check_id == 0
            || invalidated.as_ref().is_some_and(|old| {
                old.instance_id != ticket.instance_id || old.check_id >= ticket.check_id
            })
        {
            return Err(DnsObservationError::Unavailable);
        }
        match poll_dns(io, deadline, &ticket, &mut poll) {
            Err(DnsObservationError::Invalidated) if restarts < 2 => {
                invalidated = Some(ticket);
                restarts += 1;
                wait_dns_retry(deadline, DnsObservationError::Invalidated)?;
            }
            result => return result,
        }
    }
}

fn poll_dns(
    io: &mut (impl Read + Write),
    deadline: Instant,
    ticket: &DnsObservationTicket,
    poll: &mut u32,
) -> Result<DnsObservationGetResponse, DnsObservationError> {
    let payload = serde_json::to_value(ticket).map_err(|_| DnsObservationError::Unavailable)?;
    loop {
        let response: DnsObservationGetResponse = dns_exchange(
            io,
            deadline,
            IpcOperationName::DnsObservationGet,
            &format!("ctl-dns-poll-{poll}"),
            payload.clone(),
        )?;
        *poll += 1;
        if response.ticket != *ticket {
            return Err(DnsObservationError::Unavailable);
        }
        match response.status {
            DnsObservationStatus::Complete if response.readiness.is_some() => return Ok(response),
            DnsObservationStatus::Complete => return Err(DnsObservationError::Unavailable),
            DnsObservationStatus::Invalidated => return Err(DnsObservationError::Invalidated),
            DnsObservationStatus::Pending => {
                std::thread::sleep(
                    Duration::from_millis(500)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
    }
}

fn wait_dns_retry(
    deadline: Instant,
    reason: DnsObservationError,
) -> Result<(), DnsObservationError> {
    let delay = Duration::from_secs(1);
    if deadline.saturating_duration_since(Instant::now()) <= delay {
        return Err(reason);
    }
    std::thread::sleep(delay);
    if Instant::now() >= deadline {
        return Err(reason);
    }
    Ok(())
}

fn interfaces(io: &mut (impl Read + Write)) -> Option<CtlSnapshotInterfacesResponse> {
    read_reply(
        io,
        IpcOperationName::SnapshotInterfacesGet,
        serde_json::to_value(SnapshotInterfacesRequest::default()).ok()?,
    )
}

fn rules(io: &mut (impl Read + Write)) -> Option<RulesListResponse> {
    read_reply(
        io,
        IpcOperationName::RulesList,
        serde_json::to_value(RulesListRequest::default()).ok()?,
    )
}

fn diagnostic_events(
    io: &mut (impl Read + Write),
    request: CtlDiagnosticEventsRequest,
) -> Option<CtlDiagnosticEventsResponse> {
    read_reply(
        io,
        IpcOperationName::CtlDiagnosticEventsList,
        serde_json::to_value(request).ok()?,
    )
}

fn negotiate_security_observation(io: &mut (impl Read + Write)) -> Result<(), DnsObservationError> {
    negotiate_security_read(io).map_err(|error| match error {
        "access-denied" => DnsObservationError::Denied,
        _ => DnsObservationError::Unavailable,
    })
}

fn security_summary(
    io: &mut (impl Read + Write),
) -> Result<CtlSecuritySummaryResponse, DnsObservationError> {
    negotiate_security_observation(io)?;
    exchange_reply(
        io,
        IpcOperationName::CtlSecuritySummary,
        "ctl-observation-1",
        serde_json::json!({}),
    )
}

fn security_alerts(
    io: &mut (impl Read + Write),
) -> Result<CtlSecurityAlertsResponse, DnsObservationError> {
    negotiate_security_observation(io)?;
    exchange_reply(
        io,
        IpcOperationName::CtlSecurityAlertsList,
        "ctl-observation-1",
        serde_json::json!({}),
    )
}

fn security_ack_preview(
    io: &mut (impl Read + Write),
    request: CtlSecurityAckRequest,
) -> Result<CtlSecurityAckPreview, &'static str> {
    negotiate_security_read(io)?;
    let payload = serde_json::to_value(request).map_err(|_| "preview-unavailable")?;
    const ID: &str = "ctl-security-preview-1";
    write_frame(
        io,
        &build_request_envelope(IpcOperationName::CtlSecurityAckPreview, ID, payload),
    )
    .map_err(|_| "preview-unavailable")?;
    let reply: Value = read_frame(io).map_err(|_| "preview-unavailable")?;
    if reply.get("request-id").and_then(Value::as_str) != Some(ID) {
        return Err("preview-unavailable");
    }
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(preview_error_label(&reply));
    }
    let response: CtlSecurityAckPreview =
        serde_json::from_value(reply.get("payload").ok_or("preview-unavailable")?.clone())
            .map_err(|_| "preview-unavailable")?;
    if response.confirmation_token.is_empty() || response.confirmation_token.len() > 128 {
        return Err("preview-unavailable");
    }
    Ok(response)
}

fn security_ack_confirm(io: &mut (impl Read + Write), token: &str) -> Result<(), &'static str> {
    if token.is_empty() || token.len() > 128 {
        return Err("invalid-token");
    }
    negotiate_as(io, ContractNegotiateClientKind::CtlSecurityWriter)?;
    let id = "ctl-security-confirm-1";
    let request = build_request_envelope(
        IpcOperationName::CtlSecurityAckConfirm,
        id,
        serde_json::json!({"_envelope_confirmation_token": token}),
    );
    write_frame(io, &request).map_err(|_| "confirmation-result-unknown")?;
    let reply: Value = read_frame(io).map_err(|_| "confirmation-result-unknown")?;
    if reply.get("request-id").and_then(Value::as_str) != Some(id) {
        return Err("confirmation-result-unknown");
    }
    if reply.get("ok").and_then(Value::as_bool) == Some(false) {
        let code = reply
            .pointer("/error/code")
            .and_then(|value| serde_json::from_value::<IpcErrorCode>(value.clone()).ok());
        return match code {
            Some(
                IpcErrorCode::ConfirmationUnknown
                | IpcErrorCode::ConfirmationExpired
                | IpcErrorCode::PreconditionFailed
                | IpcErrorCode::Forbidden,
            ) => Err("confirmation-rejected"),
            _ => Err("confirmation-result-unknown"),
        };
    }
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err("confirmation-result-unknown");
    }
    let response: MutationConfirmResponse = serde_json::from_value(
        reply
            .get("payload")
            .ok_or("confirmation-result-unknown")?
            .clone(),
    )
    .map_err(|_| "confirmation-result-unknown")?;
    if response.operation_id.is_empty() || response.operation_id.len() > 128 {
        return Err("confirmation-result-unknown");
    }
    let status: OperationStatusResponse = exchange_reply(
        io,
        IpcOperationName::OperationStatusGet,
        "ctl-security-status-1",
        serde_json::to_value(OperationStatusRequest {
            operation_id: response.operation_id,
        })
        .map_err(|_| "confirmation-result-unknown")?,
    )
    .map_err(|_| "confirmation-result-unknown")?;
    match status.state.as_str() {
        "completed" if status.error.is_none() => Ok(()),
        "failed"
            if status
                .error
                .as_ref()
                .is_some_and(|error| error.code == "confirmation-result-unknown") =>
        {
            Err("confirmation-result-unknown")
        }
        "failed" => Err("operation-failed"),
        _ => Err("confirmation-result-unknown"),
    }
}

fn connection_preview(
    io: &mut (impl Read + Write),
    request: CtlConnectionPreviewRequest,
) -> Result<CtlConnectionPreviewResponse, &'static str> {
    const ID: &str = "ctl-observation-1";
    negotiate_preview(io)?;
    let payload = serde_json::to_value(request).map_err(|_| "preview-unavailable")?;
    write_frame(
        io,
        &build_request_envelope(IpcOperationName::CtlConnectionPreview, ID, payload),
    )
    .map_err(|_| "preview-unavailable")?;
    let response: Value = read_frame(io).map_err(|_| "preview-unavailable")?;
    if response.get("request-id").and_then(Value::as_str) != Some(ID) {
        return Err("preview-unavailable");
    }
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(preview_error_label(&response));
    }
    serde_json::from_value(
        response
            .get("payload")
            .ok_or("preview-unavailable")?
            .clone(),
    )
    .map_err(|_| "preview-unavailable")
}

fn rules_preview(
    io: &mut (impl Read + Write),
    request: CtlRulesPreviewRequest,
) -> Result<CtlRulesPreviewResponse, &'static str> {
    const ID: &str = "ctl-rules-preview-1";
    negotiate_preview(io)?;
    let payload = serde_json::to_value(request).map_err(|_| "preview-unavailable")?;
    write_frame(
        io,
        &build_request_envelope(IpcOperationName::CtlRulesPreview, ID, payload),
    )
    .map_err(|_| "preview-unavailable")?;
    let response: Value = read_frame(io).map_err(|_| "preview-unavailable")?;
    if response.get("request-id").and_then(Value::as_str) != Some(ID) {
        return Err("preview-unavailable");
    }
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(preview_error_label(&response));
    }
    let preview: CtlRulesPreviewResponse = serde_json::from_value(
        response
            .get("payload")
            .ok_or("preview-unavailable")?
            .clone(),
    )
    .map_err(|_| "preview-unavailable")?;
    if preview.confirmation_token.is_empty() || preview.confirmation_token.len() > 128 {
        return Err("preview-unavailable");
    }
    Ok(preview)
}

fn connection_propose(
    io: &mut (impl Read + Write),
    request: CtlConnectionProposeRequest,
) -> Result<CtlConnectionProposeResponse, &'static str> {
    const ID: &str = "ctl-connection-propose-1";
    negotiate_preview(io)?;
    let payload = serde_json::to_value(request).map_err(|_| "preview-unavailable")?;
    write_frame(
        io,
        &build_request_envelope(IpcOperationName::CtlConnectionPropose, ID, payload),
    )
    .map_err(|_| "preview-unavailable")?;
    let response: Value = read_frame(io).map_err(|_| "preview-unavailable")?;
    if response.get("request-id").and_then(Value::as_str) != Some(ID) {
        return Err("preview-unavailable");
    }
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(preview_error_label(&response));
    }
    let preview: CtlConnectionProposeResponse = serde_json::from_value(
        response
            .get("payload")
            .ok_or("preview-unavailable")?
            .clone(),
    )
    .map_err(|_| "preview-unavailable")?;
    if preview.confirmation_token.is_empty() || preview.confirmation_token.len() > 128 {
        return Err("preview-unavailable");
    }
    Ok(preview)
}

fn rules_confirm(io: &mut (impl Read + Write), token: &str) -> Result<(), &'static str> {
    if token.is_empty() || token.len() > 128 {
        return Err("invalid-token");
    }
    negotiate_as(io, ContractNegotiateClientKind::CtlRulesWriter)?;
    let request_id = "ctl-rules-confirm-1";
    let request = build_request_envelope(
        IpcOperationName::CtlRulesConfirm,
        request_id,
        serde_json::json!({"_envelope_confirmation_token": token}),
    );
    write_frame(io, &request).map_err(|_| "confirmation-result-unknown")?;
    let reply: Value = read_frame(io).map_err(|_| "confirmation-result-unknown")?;
    if reply.get("request-id").and_then(Value::as_str) != Some(request_id) {
        return Err("confirmation-result-unknown");
    }
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        if reply.get("ok").and_then(Value::as_bool) != Some(false) {
            return Err("confirmation-result-unknown");
        }
        let code = reply
            .pointer("/error/code")
            .and_then(|value| serde_json::from_value::<IpcErrorCode>(value.clone()).ok());
        return match code {
            Some(IpcErrorCode::ConfirmationUnknown | IpcErrorCode::ConfirmationExpired) => {
                Err("confirmation-rejected")
            }
            _ => Err("confirmation-result-unknown"),
        };
    }
    let response: MutationConfirmResponse = serde_json::from_value(
        reply
            .get("payload")
            .ok_or("confirmation-result-unknown")?
            .clone(),
    )
    .map_err(|_| "confirmation-result-unknown")?;
    if response.operation_id.is_empty() || response.operation_id.len() > 128 {
        return Err("confirmation-result-unknown");
    }
    let status: OperationStatusResponse = exchange_reply(
        io,
        IpcOperationName::OperationStatusGet,
        "ctl-rules-status-1",
        serde_json::to_value(OperationStatusRequest {
            operation_id: response.operation_id,
        })
        .map_err(|_| "confirmation-result-unknown")?,
    )
    .map_err(|_| "confirmation-result-unknown")?;
    match status.state.as_str() {
        "completed" if status.error.is_none() => Ok(()),
        "completed" => Err("confirmation-result-unknown"),
        "failed" => Err("operation-failed"),
        _ => Err("operation-pending"),
    }
}

fn connection_confirm(io: &mut (impl Read + Write), token: &str) -> Result<(), &'static str> {
    if token.is_empty() || token.len() > 128 {
        return Err("invalid-token");
    }
    negotiate_as(io, ContractNegotiateClientKind::CtlConnectionWriter)?;
    let request_id = "ctl-connection-confirm-1";
    let request = build_request_envelope(
        IpcOperationName::CtlConnectionConfirm,
        request_id,
        serde_json::json!({"_envelope_confirmation_token": token}),
    );
    write_frame(io, &request).map_err(|_| "confirmation-result-unknown")?;
    let reply: Value = read_frame(io).map_err(|_| "confirmation-result-unknown")?;
    if reply.get("request-id").and_then(Value::as_str) != Some(request_id) {
        return Err("confirmation-result-unknown");
    }
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        if reply.get("ok").and_then(Value::as_bool) != Some(false) {
            return Err("confirmation-result-unknown");
        }
        let code = reply
            .pointer("/error/code")
            .and_then(|value| serde_json::from_value::<IpcErrorCode>(value.clone()).ok());
        return match code {
            Some(IpcErrorCode::ConfirmationUnknown | IpcErrorCode::ConfirmationExpired) => {
                Err("confirmation-rejected")
            }
            _ => Err("confirmation-result-unknown"),
        };
    }
    let response: MutationConfirmResponse = serde_json::from_value(
        reply
            .get("payload")
            .ok_or("confirmation-result-unknown")?
            .clone(),
    )
    .map_err(|_| "confirmation-result-unknown")?;
    if response.operation_id.is_empty() || response.operation_id.len() > 128 {
        return Err("confirmation-result-unknown");
    }
    let status: OperationStatusResponse = exchange_reply(
        io,
        IpcOperationName::OperationStatusGet,
        "ctl-connection-status-1",
        serde_json::to_value(OperationStatusRequest {
            operation_id: response.operation_id,
        })
        .map_err(|_| "confirmation-result-unknown")?,
    )
    .map_err(|_| "confirmation-result-unknown")?;
    match status.state.as_str() {
        "completed" if status.error.is_none() => Ok(()),
        "completed" => Err("confirmation-result-unknown"),
        "failed" => Err("operation-failed"),
        _ => Err("operation-pending"),
    }
}

#[cfg(windows)]
fn with_verified_service<T>(
    deadline: Instant,
    query: impl FnOnce(&mut crate::browser_probe::DeadlineIo<crate::transport::PipeIo>) -> Option<T>,
) -> Option<T> {
    let handle = crate::transport::connect().ok()?;
    let result = if crate::transport::browser_impostor_reason(handle).is_none() {
        crate::browser_probe::deadline_pipe_until(handle, deadline)
            .and_then(|mut io| query(&mut io))
    } else {
        None
    };
    let verified = crate::transport::browser_impostor_reason(handle).is_none();
    crate::transport::close_pipe(handle);
    result.filter(|_| verified)
}

#[cfg(windows)]
pub fn read_interfaces() -> Option<CtlSnapshotInterfacesResponse> {
    with_verified_service(Instant::now() + Duration::from_secs(2), interfaces)
}

#[cfg(windows)]
pub fn read_rules() -> Option<RulesListResponse> {
    with_verified_service(Instant::now() + Duration::from_secs(2), rules)
}

#[cfg(windows)]
pub fn read_security_summary() -> Option<CtlSecuritySummaryResponse> {
    read_security_summary_detailed().ok()
}

#[cfg(windows)]
pub fn read_security_summary_detailed() -> Result<CtlSecuritySummaryResponse, DnsObservationError> {
    with_verified_service(Instant::now() + Duration::from_secs(5), |io| {
        Some(security_summary(io))
    })
    .unwrap_or(Err(DnsObservationError::Unavailable))
}

#[cfg(windows)]
pub fn read_security_alerts() -> Result<CtlSecurityAlertsResponse, DnsObservationError> {
    with_verified_service(Instant::now() + Duration::from_secs(5), |io| {
        Some(security_alerts(io))
    })
    .unwrap_or(Err(DnsObservationError::Unavailable))
}

#[cfg(windows)]
pub fn preview_security_ack(
    request: CtlSecurityAckRequest,
) -> Result<CtlSecurityAckPreview, &'static str> {
    with_verified_service(Instant::now() + Duration::from_secs(5), |io| {
        Some(security_ack_preview(io, request))
    })
    .unwrap_or(Err("preview-unavailable"))
}

#[cfg(windows)]
pub fn confirm_security_ack(token: &str) -> Result<(), &'static str> {
    with_verified_service(Instant::now() + Duration::from_secs(5), |io| {
        Some(security_ack_confirm(io, token))
    })
    .unwrap_or(Err("confirmation-result-unknown"))
}

#[cfg(windows)]
pub fn read_diagnostic_events(
    request: CtlDiagnosticEventsRequest,
) -> Option<CtlDiagnosticEventsResponse> {
    with_verified_service(Instant::now() + Duration::from_secs(5), |io| {
        diagnostic_events(io, request)
    })
}

#[cfg(windows)]
pub fn preview_connection(
    request: CtlConnectionPreviewRequest,
) -> Result<CtlConnectionPreviewResponse, &'static str> {
    let handle = crate::transport::connect().map_err(|_| "ipc-connect-unavailable")?;
    let result = if crate::transport::browser_impostor_reason(handle).is_none() {
        crate::browser_probe::deadline_pipe_until(handle, Instant::now() + Duration::from_secs(5))
            .map(|mut io| connection_preview(&mut io, request))
            .unwrap_or(Err("ipc-transport-unavailable"))
    } else {
        Err("ipc-server-identity-unverified")
    };
    let verified = crate::transport::browser_impostor_reason(handle).is_none();
    crate::transport::close_pipe(handle);
    if verified {
        result
    } else {
        Err("ipc-server-identity-unverified")
    }
}

#[cfg(windows)]
pub fn preview_rules(
    request: CtlRulesPreviewRequest,
) -> Result<CtlRulesPreviewResponse, &'static str> {
    let handle = crate::transport::connect().map_err(|_| "ipc-connect-unavailable")?;
    let result = if crate::transport::browser_impostor_reason(handle).is_none() {
        crate::browser_probe::deadline_pipe_until(handle, Instant::now() + Duration::from_secs(5))
            .map(|mut io| rules_preview(&mut io, request))
            .unwrap_or(Err("ipc-transport-unavailable"))
    } else {
        Err("ipc-server-identity-unverified")
    };
    let verified = crate::transport::browser_impostor_reason(handle).is_none();
    crate::transport::close_pipe(handle);
    if verified {
        result
    } else {
        Err("ipc-server-identity-unverified")
    }
}

#[cfg(windows)]
pub fn propose_connection(
    request: CtlConnectionProposeRequest,
) -> Result<CtlConnectionProposeResponse, &'static str> {
    let handle = crate::transport::connect().map_err(|_| "ipc-connect-unavailable")?;
    let result = if crate::transport::browser_impostor_reason(handle).is_none() {
        crate::browser_probe::deadline_pipe_until(handle, Instant::now() + Duration::from_secs(5))
            .map(|mut io| connection_propose(&mut io, request))
            .unwrap_or(Err("ipc-transport-unavailable"))
    } else {
        Err("ipc-server-identity-unverified")
    };
    let verified = crate::transport::browser_impostor_reason(handle).is_none();
    crate::transport::close_pipe(handle);
    if verified {
        result
    } else {
        Err("ipc-server-identity-unverified")
    }
}

#[cfg(windows)]
pub fn confirm_rules(token: &str) -> Result<(), &'static str> {
    let handle = crate::transport::connect().map_err(|_| "confirmation-unavailable")?;
    let result = if crate::transport::browser_impostor_reason(handle).is_none() {
        crate::browser_probe::deadline_pipe_until(handle, Instant::now() + Duration::from_secs(5))
            .map(|mut io| rules_confirm(&mut io, token))
            .unwrap_or(Err("confirmation-unavailable"))
    } else {
        Err("confirmation-unavailable")
    };
    let verified = crate::transport::browser_impostor_reason(handle).is_none();
    crate::transport::close_pipe(handle);
    if verified {
        result
    } else {
        Err("confirmation-result-unknown")
    }
}

#[cfg(windows)]
pub fn confirm_connection(token: &str) -> Result<(), &'static str> {
    let handle = crate::transport::connect().map_err(|_| "confirmation-unavailable")?;
    let result = if crate::transport::browser_impostor_reason(handle).is_none() {
        crate::browser_probe::deadline_pipe_until(handle, Instant::now() + Duration::from_secs(5))
            .map(|mut io| connection_confirm(&mut io, token))
            .unwrap_or(Err("confirmation-unavailable"))
    } else {
        Err("confirmation-unavailable")
    };
    let verified = crate::transport::browser_impostor_reason(handle).is_none();
    crate::transport::close_pipe(handle);
    if verified {
        result
    } else {
        Err("confirmation-result-unknown")
    }
}

#[cfg(windows)]
pub fn check_dns() -> Result<DnsObservationGetResponse, DnsObservationError> {
    let deadline = Instant::now() + DNS_OBSERVATION_TIMEOUT;
    with_verified_service(deadline, |io| Some(observe_dns(io, deadline)))
        .ok_or(DnsObservationError::Unavailable)?
}

#[cfg(target_os = "linux")]
fn with_verified_stream<T, F: FnMut() -> bool>(
    stream: std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
    peer_alive: F,
    query: impl FnOnce(&mut crate::browser_probe_unix::DeadlineStream<F>) -> Option<T>,
) -> Option<T> {
    let mut io = crate::browser_probe_unix::DeadlineStream {
        stream,
        deadline,
        peer_alive,
    };
    let result = query(&mut io);
    result.filter(|_| io.remaining().is_ok() && (io.peer_alive)())
}

#[cfg(target_os = "linux")]
pub fn read_interfaces_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
    peer_alive: impl FnMut() -> bool,
) -> Option<CtlSnapshotInterfacesResponse> {
    with_verified_stream(stream, deadline, peer_alive, interfaces)
}

#[cfg(target_os = "linux")]
pub fn read_rules_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
    peer_alive: impl FnMut() -> bool,
) -> Option<RulesListResponse> {
    with_verified_stream(stream, deadline, peer_alive, rules)
}

#[cfg(target_os = "linux")]
pub fn read_security_summary_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
) -> Option<CtlSecuritySummaryResponse> {
    read_security_summary_verified_detailed(stream, deadline, peer_alive).ok()
}

#[cfg(target_os = "linux")]
pub fn read_security_summary_verified_detailed(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
) -> Result<CtlSecuritySummaryResponse, DnsObservationError> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(security_summary(io))
    })
    .unwrap_or(Err(DnsObservationError::Unavailable))
}

#[cfg(target_os = "linux")]
pub fn read_security_alerts_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
) -> Result<CtlSecurityAlertsResponse, DnsObservationError> {
    with_verified_stream(stream, deadline, peer_alive, |io| Some(security_alerts(io)))
        .unwrap_or(Err(DnsObservationError::Unavailable))
}

#[cfg(target_os = "linux")]
pub fn preview_security_ack_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    request: CtlSecurityAckRequest,
) -> Result<CtlSecurityAckPreview, &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(security_ack_preview(io, request))
    })
    .unwrap_or(Err("preview-unavailable"))
}

#[cfg(target_os = "linux")]
pub fn confirm_security_ack_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    token: &str,
) -> Result<(), &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(security_ack_confirm(io, token))
    })
    .unwrap_or(Err("confirmation-result-unknown"))
}

#[cfg(target_os = "linux")]
pub fn read_diagnostic_events_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    request: CtlDiagnosticEventsRequest,
) -> Option<CtlDiagnosticEventsResponse> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        diagnostic_events(io, request)
    })
}

#[cfg(target_os = "linux")]
pub fn preview_connection_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    request: CtlConnectionPreviewRequest,
) -> Result<CtlConnectionPreviewResponse, &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(connection_preview(io, request))
    })
    .unwrap_or(Err("preview-unavailable"))
}

#[cfg(target_os = "linux")]
pub fn preview_rules_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    request: CtlRulesPreviewRequest,
) -> Result<CtlRulesPreviewResponse, &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(rules_preview(io, request))
    })
    .unwrap_or(Err("preview-unavailable"))
}

#[cfg(target_os = "linux")]
pub fn propose_connection_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    request: CtlConnectionProposeRequest,
) -> Result<CtlConnectionProposeResponse, &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(connection_propose(io, request))
    })
    .unwrap_or(Err("preview-unavailable"))
}

#[cfg(target_os = "linux")]
pub fn confirm_rules_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    token: &str,
) -> Result<(), &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(rules_confirm(io, token))
    })
    .unwrap_or(Err("confirmation-result-unknown"))
}

#[cfg(target_os = "linux")]
pub fn confirm_connection_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    token: &str,
) -> Result<(), &'static str> {
    with_verified_stream(stream, deadline, peer_alive, |io| {
        Some(connection_confirm(io, token))
    })
    .unwrap_or(Err("confirmation-result-unknown"))
}

#[cfg(target_os = "linux")]
pub fn check_dns_verified(
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
) -> Result<DnsObservationGetResponse, DnsObservationError> {
    let deadline = deadline.min(Instant::now() + DNS_OBSERVATION_TIMEOUT);
    let mut io = crate::browser_probe_unix::DeadlineStream {
        stream,
        deadline,
        peer_alive,
    };
    let result = observe_dns(&mut io, deadline);
    if !(io.peer_alive)() {
        return Err(DnsObservationError::Unavailable);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    #[test]
    fn preview_reports_handshake_failure_without_exposing_wire_data() {
        let mut io = exchange(IPC_CONTRACT_REVISION + 1, "ctl-observation-1", Value::Null);
        let request = CtlConnectionPreviewRequest {
            role: nrr_shared::RouteRole::Primary,
            adapter_id: "adapter".into(),
            expected_policy_fingerprint: None,
        };
        assert_eq!(
            connection_preview(&mut io, request).err(),
            Some("ipc-handshake-version")
        );
    }

    #[test]
    fn preview_handshake_reports_fixed_read_and_rejection_errors() {
        let mut io = Exchange {
            incoming: Cursor::new(Vec::new()),
            outgoing: Vec::new(),
        };
        assert_eq!(negotiate_preview(&mut io), Err("ipc-handshake-eof"));
        let mut reply = Vec::new();
        write_frame(
            &mut reply,
            &serde_json::json!({"request-id": "handshake-1", "ok": false, "error": {"message": "private detail"}}),
        )
        .expect("reply");
        io.incoming = Cursor::new(reply);
        assert_eq!(negotiate_preview(&mut io), Err("ipc-handshake-rejected"));
        assert_eq!(
            handshake_read_error(WireError::Io(io::ErrorKind::TimedOut.into())),
            "ipc-handshake-timeout"
        );
        assert_eq!(
            handshake_read_error(WireError::Decode("private".into())),
            "ipc-handshake-frame"
        );
        #[cfg(windows)]
        assert_eq!(
            handshake_read_error(WireError::Io(io::Error::from_raw_os_error(233))),
            "ipc-handshake-pipe-disconnected"
        );
        #[cfg(windows)]
        assert_eq!(
            handshake_read_error(WireError::Io(io::Error::from_raw_os_error(
                0x8007_00E9_u32 as i32
            ))),
            "ipc-handshake-pipe-disconnected"
        );
        #[cfg(windows)]
        assert_eq!(
            handshake_read_error(WireError::Io(io::Error::from_raw_os_error(0))),
            "ipc-handshake-win32-zero"
        );
    }

    #[test]
    fn handshake_classifies_only_matching_standard_rejections_without_wire_details() {
        for (response, expected) in [
            (
                serde_json::json!({"request-id":"handshake-1","ok":false,"error":{"code":IpcErrorCode::Forbidden,"message":"private detail"}}),
                "ipc-handshake-access-denied",
            ),
            (
                serde_json::json!({"request-id":"handshake-1","ok":false,"error":{"code":IpcErrorCode::Unauthorized,"message":"private detail"}}),
                "ipc-handshake-access-denied",
            ),
            (
                serde_json::json!({"request-id":"handshake-1","ok":false,"error":{"code":IpcErrorCode::InvalidVersion,"message":"private detail"}}),
                "ipc-handshake-version",
            ),
            (
                serde_json::json!({"request-id":"handshake-1","ok":false,"error":{"code":"future_private_code","message":"private detail"}}),
                "ipc-handshake-rejected",
            ),
            (
                serde_json::json!({"request-id":"other","ok":false,"error":{"code":IpcErrorCode::Forbidden,"message":"private detail"}}),
                "ipc-handshake-response",
            ),
            (
                serde_json::json!({"request-id":"handshake-1","error":{"code":IpcErrorCode::Forbidden}}),
                "ipc-handshake-response",
            ),
        ] {
            let mut reply = Vec::new();
            write_frame(&mut reply, &response).expect("reply");
            let mut io = Exchange {
                incoming: Cursor::new(reply),
                outgoing: Vec::new(),
            };
            assert_eq!(negotiate_preview(&mut io), Err(expected));
        }
    }

    #[test]
    fn preview_failure_does_not_hide_unavailable_adapter_or_echo_untrusted_messages() {
        let response = serde_json::json!({"error": {"code": "precondition_failed", "message": "preview.adapter-unavailable"}});
        assert_eq!(preview_error_label(&response), "adapter-unavailable");
        let hostile = serde_json::json!({"error": {"code": "precondition_failed", "message": "private or attacker-controlled detail"}});
        assert_eq!(preview_error_label(&hostile), "preview-unavailable");
        let wrong_code = serde_json::json!({"error": {"code": "internal", "message": "preview.adapter-unavailable"}});
        assert_eq!(preview_error_label(&wrong_code), "preview-unavailable");
    }

    #[test]
    fn preview_propagates_only_the_fixed_error_from_the_matching_reply() {
        let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-observation-1", Value::Null);
        let bytes = io.incoming.get_mut();
        let mut cursor = Cursor::new(bytes.as_slice());
        let _: Value = read_frame(&mut cursor).expect("handshake response");
        let handshake_end = cursor.position() as usize;
        bytes.truncate(handshake_end);
        write_frame(
            bytes,
            &serde_json::json!({
                "request-id": "ctl-observation-1", "ok": false,
                "error": {"code": "precondition_failed", "message": "preview.adapter-unavailable"}
            }),
        )
        .expect("preview error response");
        let request = CtlConnectionPreviewRequest {
            role: nrr_shared::RouteRole::Secondary,
            adapter_id: "adapter".into(),
            expected_policy_fingerprint: None,
        };
        assert_eq!(
            connection_preview(&mut io, request).err(),
            Some("adapter-unavailable")
        );
    }

    struct Exchange {
        incoming: Cursor<Vec<u8>>,
        outgoing: Vec<u8>,
    }

    impl Read for Exchange {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(buf)
        }
    }

    impl Write for Exchange {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.outgoing.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn exchange(revision: u32, reply_id: &str, payload: Value) -> Exchange {
        let mut bytes = Vec::new();
        write_frame(
            &mut bytes,
            &serde_json::json!({
                "request-id": "handshake-1", "ok": true, "payload": {
                    "server-version": CLIENT_PROTOCOL_VERSION,
                    "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
                    "session-id": "test",
                    "contract-revision": revision
                }
            }),
        )
        .expect("handshake frame");
        write_frame(
            &mut bytes,
            &serde_json::json!({
                "request-id": reply_id, "ok": true, "payload": payload
            }),
        )
        .expect("observation frame");
        Exchange {
            incoming: Cursor::new(bytes),
            outgoing: Vec::new(),
        }
    }

    #[test]
    fn security_reads_preserve_denial_only_for_a_matching_negative_handshake() {
        for (id, ok, code, denied) in [
            ("handshake-1", Some(false), "forbidden", true),
            ("handshake-1", Some(false), "unauthorized", true),
            ("other", Some(false), "forbidden", false),
            ("handshake-1", None, "forbidden", false),
            ("handshake-1", Some(false), "internal", false),
        ] {
            let make_io = || {
                let mut reply = Vec::new();
                write_frame(
                    &mut reply,
                    &serde_json::json!({
                        "request-id": id, "ok": ok,
                        "error": {"code": code, "message": "private detail"}
                    }),
                )
                .expect("handshake");
                Exchange {
                    incoming: Cursor::new(reply),
                    outgoing: Vec::new(),
                }
            };
            let expected = if denied {
                DnsObservationError::Denied
            } else {
                DnsObservationError::Unavailable
            };
            assert_eq!(security_summary(&mut make_io()).err(), Some(expected));
            assert_eq!(security_alerts(&mut make_io()).err(), Some(expected));
            let mut io = make_io();
            let request = CtlSecurityAckRequest {
                alert_id: "fixture".into(),
            };
            let error = security_ack_preview(&mut io, request).err();
            assert_eq!(error == Some("access-denied"), denied);
            let mut sent = Cursor::new(io.outgoing);
            let _: Value = read_frame(&mut sent).expect("handshake only");
            assert_eq!(sent.position() as usize, sent.get_ref().len());
        }
    }

    #[test]
    fn security_alerts_preserve_only_authenticated_denials() {
        for (code, expected) in [
            ("forbidden", DnsObservationError::Denied),
            ("internal", DnsObservationError::Unavailable),
        ] {
            let mut io = exchange(IPC_CONTRACT_REVISION, "ignored", serde_json::json!({}));
            let mut cursor = Cursor::new(io.incoming.get_ref().clone());
            let _: Value = read_frame(&mut cursor).expect("handshake");
            let offset = cursor.position() as usize;
            io.incoming.get_mut().truncate(offset);
            write_frame(io.incoming.get_mut(), &serde_json::json!({"request-id":"ctl-observation-1","ok":false,"error":{"code":code}})).expect("error frame");
            assert!(matches!(security_alerts(&mut io), Err(actual) if actual == expected));
        }
    }

    #[test]
    fn security_ack_uses_its_own_profile_and_waits_for_completion() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "ctl-security-confirm-1",
            serde_json::json!({"operation-id":"op-1"}),
        );
        write_frame(
            io.incoming.get_mut(),
            &serde_json::json!({
                "request-id":"ctl-security-status-1", "ok":true, "payload":{"state":"completed"}
            }),
        )
        .expect("status frame");
        assert_eq!(security_ack_confirm(&mut io, "token-1"), Ok(()));
        let mut sent = Cursor::new(io.outgoing);
        let handshake: Value = read_frame(&mut sent).expect("handshake");
        assert_eq!(handshake["payload"]["client-kind"], "ctl-security-writer");
        let confirm: Value = read_frame(&mut sent).expect("confirm");
        assert_eq!(confirm["operation"], "ctl.security.ack.confirm");
        let status: Value = read_frame(&mut sent).expect("status");
        assert_eq!(status["operation"], "operation.status.get");
    }

    #[test]
    fn security_ack_never_reports_success_when_confirmation_reply_is_lost() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "another-request",
            serde_json::json!({}),
        );
        assert_eq!(
            security_ack_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn security_ack_reports_unknown_when_state_committed_without_completion_audit() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "ctl-security-confirm-1",
            serde_json::json!({"operation-id":"op-1"}),
        );
        write_frame(
            io.incoming.get_mut(),
            &serde_json::json!({
                "request-id":"ctl-security-status-1", "ok":true,
                "payload":{"state":"failed", "error":{
                    "code":"confirmation-result-unknown", "message":"completion unavailable"
                }}
            }),
        )
        .expect("status frame");
        assert_eq!(
            security_ack_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn rules_confirm_promotes_token_and_checks_terminal_status() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "ctl-rules-confirm-1",
            serde_json::json!({"operation-id":"op-1"}),
        );
        write_frame(
            io.incoming.get_mut(),
            &serde_json::json!({
                "request-id":"ctl-rules-status-1", "ok":true,
                "payload":{"state":"completed"}
            }),
        )
        .expect("status frame");
        assert!(rules_confirm(&mut io, "token-1").is_ok());
        let mut sent = Cursor::new(io.outgoing);
        let handshake: Value = read_frame(&mut sent).expect("handshake");
        assert_eq!(handshake["payload"]["client-kind"], "ctl-rules-writer");
        let confirm: Value = read_frame(&mut sent).expect("confirm");
        assert_eq!(confirm["operation"], "ctl.rules.confirm");
        assert_eq!(confirm["confirmation-token"], "token-1");
        assert_eq!(confirm["payload"], serde_json::json!({}));
        let status: Value = read_frame(&mut sent).expect("status");
        assert_eq!(status["operation"], "operation.status.get");
        assert_eq!(status["payload"]["operation-id"], "op-1");
    }

    #[test]
    fn connection_confirm_promotes_token_and_checks_terminal_status() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "ctl-connection-confirm-1",
            serde_json::json!({"operation-id":"op-1"}),
        );
        write_frame(
            io.incoming.get_mut(),
            &serde_json::json!({
                "request-id":"ctl-connection-status-1", "ok":true,
                "payload":{"state":"completed"}
            }),
        )
        .expect("status frame");
        assert!(connection_confirm(&mut io, "token-1").is_ok());
        let mut sent = Cursor::new(io.outgoing);
        let handshake: Value = read_frame(&mut sent).expect("handshake");
        assert_eq!(handshake["payload"]["client-kind"], "ctl-connection-writer");
        let confirm: Value = read_frame(&mut sent).expect("confirm");
        assert_eq!(confirm["operation"], "ctl.connection.confirm");
        assert_eq!(confirm["confirmation-token"], "token-1");
        assert_eq!(confirm["payload"], serde_json::json!({}));
        let status: Value = read_frame(&mut sent).expect("status");
        assert_eq!(status["operation"], "operation.status.get");
        assert_eq!(status["payload"]["operation-id"], "op-1");
    }

    #[test]
    fn rules_confirm_reports_unknown_result_when_status_reply_is_lost() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "ctl-rules-confirm-1",
            serde_json::json!({"operation-id":"op-1"}),
        );
        assert_eq!(
            rules_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn initial_connection_review_keeps_install_default_protection() {
        let first =
            serde_json::json!({"mode":"prefer-primary","leak-protection-at-least":"everything"});
        let payload = serde_json::json!({
            "role":"primary", "adapter-id":"adapter-1", "current-adapter-id":null,
            "policy-fingerprint":"a".repeat(64), "requires-review":true,
            "first-policy":first,
        });
        let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-observation-1", payload.clone());
        let result = connection_preview(
            &mut io,
            CtlConnectionPreviewRequest {
                role: nrr_shared::RouteRole::Primary,
                adapter_id: "adapter-1".into(),
                expected_policy_fingerprint: None,
            },
        )
        .expect("preview");
        assert_eq!(
            serde_json::to_value(result).expect("preview json")["first-policy"],
            first
        );

        let mut proposal = payload;
        proposal["confirmation-token"] = serde_json::json!("token-1");
        let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-connection-propose-1", proposal);
        let result = connection_propose(
            &mut io,
            CtlConnectionProposeRequest {
                role: nrr_shared::RouteRole::Primary,
                adapter_id: "adapter-1".into(),
                expected_policy_fingerprint: "a".repeat(64),
                unbind: false,
            },
        )
        .expect("proposal");
        assert_eq!(
            serde_json::to_value(result).expect("proposal json")["first-policy"],
            first
        );
    }
    #[test]
    fn connection_confirm_never_reports_failed_operation_as_success() {
        for (state, error, expected) in [
            ("failed", serde_json::Value::Null, "operation-failed"),
            (
                "completed",
                serde_json::json!({"code":"failed"}),
                "confirmation-result-unknown",
            ),
        ] {
            let mut io = exchange(
                IPC_CONTRACT_REVISION,
                "ctl-connection-confirm-1",
                serde_json::json!({"operation-id":"op-1"}),
            );
            write_frame(
                io.incoming.get_mut(),
                &serde_json::json!({
                    "request-id":"ctl-connection-status-1", "ok":true,
                    "payload":{"state":state, "error":error}
                }),
            )
            .expect("status frame");
            assert_eq!(connection_confirm(&mut io, "token-1"), Err(expected));
        }
    }
    #[test]
    fn connection_confirm_reports_unknown_result_when_status_reply_is_lost() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "ctl-connection-confirm-1",
            serde_json::json!({"operation-id":"op-1"}),
        );
        assert_eq!(
            connection_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn rules_confirm_distinguishes_explicit_spent_token_from_lost_reply() {
        let mut io = exchange(IPC_CONTRACT_REVISION, "unused", Value::Null);
        let mut incoming = Cursor::new(io.incoming.into_inner());
        let handshake: Value = read_frame(&mut incoming).expect("handshake");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &handshake).expect("handshake frame");
        write_frame(
            &mut bytes,
            &serde_json::json!({
                "request-id":"ctl-rules-confirm-1", "ok":false,
                "error":{"code": IpcErrorCode::ConfirmationUnknown, "message":"untrusted detail"}
            }),
        )
        .expect("rejection frame");
        io.incoming = Cursor::new(bytes);
        assert_eq!(
            rules_confirm(&mut io, "token-1"),
            Err("confirmation-rejected")
        );
    }

    #[test]
    fn connection_confirm_distinguishes_explicit_spent_token_from_lost_reply() {
        let mut io = exchange(IPC_CONTRACT_REVISION, "unused", Value::Null);
        let mut incoming = Cursor::new(io.incoming.into_inner());
        let handshake: Value = read_frame(&mut incoming).expect("handshake");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &handshake).expect("handshake frame");
        write_frame(
            &mut bytes,
            &serde_json::json!({
                "request-id":"ctl-connection-confirm-1", "ok":false,
                "error":{"code": IpcErrorCode::ConfirmationUnknown, "message":"untrusted detail"}
            }),
        )
        .expect("rejection frame");
        io.incoming = Cursor::new(bytes);
        assert_eq!(
            connection_confirm(&mut io, "token-1"),
            Err("confirmation-rejected")
        );
    }

    #[test]
    fn rules_confirm_never_trusts_rejection_for_another_request() {
        let mut io = exchange(IPC_CONTRACT_REVISION, "other-request", Value::Null);
        assert_eq!(
            rules_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn rules_confirm_never_trusts_a_rejection_without_explicit_failure() {
        let mut io = exchange(IPC_CONTRACT_REVISION, "unused", Value::Null);
        let mut incoming = Cursor::new(io.incoming.into_inner());
        let handshake: Value = read_frame(&mut incoming).expect("handshake");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &handshake).expect("handshake frame");
        write_frame(
            &mut bytes,
            &serde_json::json!({
                "request-id":"ctl-rules-confirm-1",
                "error":{"code": IpcErrorCode::ConfirmationUnknown}
            }),
        )
        .expect("malformed frame");
        io.incoming = Cursor::new(bytes);
        assert_eq!(
            rules_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn connection_confirm_never_trusts_a_rejection_without_explicit_failure() {
        let mut io = exchange(IPC_CONTRACT_REVISION, "unused", Value::Null);
        let mut incoming = Cursor::new(io.incoming.into_inner());
        let handshake: Value = read_frame(&mut incoming).expect("handshake");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &handshake).expect("handshake frame");
        write_frame(
            &mut bytes,
            &serde_json::json!({
                "request-id":"ctl-connection-confirm-1",
                "error":{"code": IpcErrorCode::ConfirmationUnknown}
            }),
        )
        .expect("malformed frame");
        io.incoming = Cursor::new(bytes);
        assert_eq!(
            connection_confirm(&mut io, "token-1"),
            Err("confirmation-result-unknown")
        );
    }

    #[test]
    fn incompatible_service_never_receives_an_automation_observation() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION.saturating_add(1),
            "ctl-observation-1",
            Value::Null,
        );
        assert!(interfaces(&mut io).is_none());
        let mut outgoing = Cursor::new(io.outgoing);
        let request: Value = read_frame(&mut outgoing).expect("handshake");
        assert_eq!(
            request["operation"],
            IpcOperationName::ContractNegotiate.slug()
        );
        assert_eq!(outgoing.position() as usize, outgoing.get_ref().len());
    }

    #[test]
    fn another_requests_reply_cannot_be_used_as_the_rules_snapshot() {
        let mut io = exchange(
            IPC_CONTRACT_REVISION,
            "other-request",
            serde_json::json!({
                "rows": [], "supported-rule-types": []
            }),
        );
        assert!(rules(&mut io).is_none());
    }

    #[test]
    fn dns_completion_for_another_ticket_is_rejected() {
        let ticket = serde_json::json!({"instance-id": "instance", "check-id": 1});
        let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-dns-start", ticket);
        write_frame(io.incoming.get_mut(), &serde_json::json!({
            "request-id": "ctl-dns-poll-0", "ok": true, "payload": {
                "ticket": {"instance-id": "instance", "check-id": 2},
                "status": "complete", "readiness": {"listener": "ready", "redirect": "ready", "upstream": "ready"},
                "secondary-readiness": true
            }
        })).expect("wrong ticket reply");
        assert!(matches!(
            observe_dns(&mut io, Instant::now() + Duration::from_secs(2)),
            Err(DnsObservationError::Unavailable)
        ));
    }

    fn busy_dns_start() -> Exchange {
        let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-dns-start", Value::Null);
        let bytes = io.incoming.get_mut();
        let mut cursor = Cursor::new(bytes.as_slice());
        let _: Value = read_frame(&mut cursor).expect("handshake response");
        let handshake_end = cursor.position() as usize;
        bytes.truncate(handshake_end);
        write_frame(
            bytes,
            &serde_json::json!({
                "request-id": "ctl-dns-start", "ok": false,
                "error": {"code": "busy_conflict", "message": "private service detail"}
            }),
        )
        .expect("busy response");
        io
    }

    #[test]
    fn dns_start_reports_busy_without_exposing_service_error_details() {
        let mut io = busy_dns_start();
        assert_eq!(
            observe_dns(&mut io, Instant::now() + Duration::from_millis(100)).err(),
            Some(DnsObservationError::Busy)
        );
    }

    fn dns_reply(io: &mut Exchange, id: &str, payload: Value) {
        write_frame(
            io.incoming.get_mut(),
            &serde_json::json!({
                "request-id": id, "ok": true, "payload": payload
            }),
        )
        .expect("DNS reply");
    }

    #[test]
    fn dns_busy_then_invalidated_requires_a_fresh_completed_ticket() {
        let mut io = busy_dns_start();
        let old = serde_json::json!({"instance-id":"instance","check-id":7});
        let new = serde_json::json!({"instance-id":"instance","check-id":9});
        dns_reply(&mut io, "ctl-dns-start-1", old.clone());
        dns_reply(
            &mut io,
            "ctl-dns-poll-0",
            serde_json::json!({
                "ticket":old, "status":"invalidated", "readiness":null, "secondary-readiness":null
            }),
        );
        dns_reply(&mut io, "ctl-dns-start-2", new.clone());
        dns_reply(
            &mut io,
            "ctl-dns-poll-1",
            serde_json::json!({
                "ticket":new, "status":"complete", "readiness":{"listener":"ready","redirect":"ready","upstream":"ready"}, "secondary-readiness":true
            }),
        );
        let result =
            observe_dns(&mut io, Instant::now() + Duration::from_secs(5)).expect("fresh check");
        assert_eq!(result.ticket.check_id, 9);
        let mut sent = Cursor::new(io.outgoing);
        let frames: Vec<Value> = (0..6)
            .map(|_| read_frame(&mut sent).expect("sent frame"))
            .collect();
        assert_eq!(frames[3]["payload"], old);
        assert_eq!(frames[5]["payload"], new);
    }

    #[test]
    fn dns_invalidated_rejects_replayed_or_replaced_service_ticket_before_polling() {
        for ticket in [
            serde_json::json!({"instance-id":"instance","check-id":7}),
            serde_json::json!({"instance-id":"instance","check-id":6}),
            serde_json::json!({"instance-id":"other","check-id":9}),
        ] {
            let old = serde_json::json!({"instance-id":"instance","check-id":7});
            let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-dns-start", old.clone());
            dns_reply(
                &mut io,
                "ctl-dns-poll-0",
                serde_json::json!({
                    "ticket":old, "status":"invalidated", "readiness":null, "secondary-readiness":null
                }),
            );
            dns_reply(&mut io, "ctl-dns-start-1", ticket);
            assert_eq!(
                observe_dns(&mut io, Instant::now() + Duration::from_secs(3)).err(),
                Some(DnsObservationError::Unavailable)
            );
            let mut sent = Cursor::new(io.outgoing);
            for _ in 0..4 {
                let _: Value = read_frame(&mut sent).expect("expected frame");
            }
            assert_eq!(sent.position() as usize, sent.get_ref().len());
        }
    }

    #[test]
    fn dns_wait_returns_only_the_matching_completed_observation() {
        let ticket = serde_json::json!({"instance-id": "instance", "check-id": 7});
        let mut io = exchange(IPC_CONTRACT_REVISION, "ctl-dns-start", ticket.clone());
        write_frame(io.incoming.get_mut(), &serde_json::json!({
            "request-id": "ctl-dns-poll-0", "ok": true, "payload": {
                "ticket": ticket.clone(), "status": "pending", "readiness": null, "secondary-readiness": null
            }
        })).expect("pending reply");
        write_frame(io.incoming.get_mut(), &serde_json::json!({
            "request-id": "ctl-dns-poll-1", "ok": true, "payload": {
                "ticket": ticket, "status": "complete", "readiness": {"listener": "unchecked", "redirect": "ready", "upstream": "unchecked"},
                "secondary-readiness": false
            }
        })).expect("complete reply");
        let observed = observe_dns(&mut io, Instant::now() + Duration::from_secs(2))
            .expect("completed observation");
        assert_eq!(observed.ticket.check_id, 7);
        assert_eq!(observed.secondary_readiness, Some(false));
        assert_eq!(
            observed.readiness.expect("reported readiness").redirect,
            "ready"
        );
    }
    trait SummaryErrorForTest {
        fn error_for_test(self) -> Option<DnsObservationError>;
    }
    impl<T> SummaryErrorForTest for Option<T> {
        fn error_for_test(self) -> Option<DnsObservationError> {
            self.is_none().then_some(DnsObservationError::Unavailable)
        }
    }
    impl<T> SummaryErrorForTest for Result<T, DnsObservationError> {
        fn error_for_test(self) -> Option<DnsObservationError> {
            self.err()
        }
    }

    #[test]
    fn security_summary_distinguishes_denial_from_service_failure() {
        for (code, expected) in [
            ("forbidden", DnsObservationError::Denied),
            ("internal", DnsObservationError::Unavailable),
        ] {
            let mut io = exchange(IPC_CONTRACT_REVISION, "ignored", serde_json::json!({}));
            let mut cursor = Cursor::new(io.incoming.get_ref().clone());
            let _: Value = read_frame(&mut cursor).expect("handshake");
            let offset = cursor.position() as usize;
            io.incoming.get_mut().truncate(offset);
            write_frame(io.incoming.get_mut(), &serde_json::json!({"request-id":"ctl-observation-1","ok":false,"error":{"code":code,"message":"private diagnostic must not escape"}})).expect("error frame");
            assert_eq!(security_summary(&mut io).error_for_test(), Some(expected));
        }
    }
}
