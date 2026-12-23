//! `LogsList` handler — paginated read of operational log entries via
//! [`DiagnosticsFacade::list_log_entries`].

use std::sync::Arc;

use nrr_diagnostics::facade::service::DiagnosticsFacade;

use crate::ipc::{
    HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext, IpcRequestEnvelope,
};
use crate::ipc_handlers::payloads::{LogsListRequest, LogsListResponse};
use nrr_shared::diagnostics_dto::{DiagnosticsAudience, LogEntryFilter};
use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::ipc_payloads::{
    CtlDiagnosticEvent, CtlDiagnosticEventKind, CtlDiagnosticEventsRequest,
    CtlDiagnosticEventsResponse,
};
use nrr_shared::pagination::{PageCursor, PaginationParams};

const CTL_EVENT_PAGE_SIZE: u32 = 50;

pub struct CtlDiagnosticEventsHandler {
    pub diagnostics: Arc<dyn DiagnosticsFacade>,
}

pub struct CtlSecuritySummaryHandler {
    pub diagnostics: Arc<dyn DiagnosticsFacade>,
}

fn ctl_security_summary(
    status: nrr_shared::diagnostics_dto::DiagnosticsStatusDto,
) -> nrr_shared::ipc_payloads::CtlSecuritySummaryResponse {
    let live = !status.stale
        && status.origin == nrr_shared::diagnostics_dto::DiagnosticsDataOrigin::Service;
    let security = status.security_status;
    nrr_shared::ipc_payloads::CtlSecuritySummaryResponse {
        alerts_readable: live.then_some(security.alerts_readable),
        // A boolean cannot distinguish an unreadable source from a broken chain.
        audit_chain_ok: None,
        active_alert_count: (live && security.alerts_readable)
            .then_some(security.active_alert_count),
    }
}

impl IpcHandler for CtlSecuritySummaryHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        if ctx.client_profile != IpcClientProfile::CtlReadOnly || ctx.caller_stored().is_empty() {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "identified automation caller required".into(),
                diagnostics_id: None,
            });
        }
        if request.payload != serde_json::json!({}) {
            return Err(IpcError {
                code: IpcErrorCode::MalformedRequest,
                message: "invalid security summary request".into(),
                diagnostics_id: None,
            });
        }
        let audience = DiagnosticsAudience::Principal(ctx.caller_stored().to_owned());
        let response = ctl_security_summary(self.diagnostics.get_status(&audience));
        serde_json::to_value(response).map_err(|_| IpcError {
            code: IpcErrorCode::Internal,
            message: "security summary serialization failed".into(),
            diagnostics_id: None,
        })
    }
}

#[cfg(test)]
mod ctl_security_summary_tests {
    use super::*;
    use nrr_shared::diagnostics_dto::{DiagnosticsDataOrigin, DiagnosticsStatusDto};

    #[test]
    fn unreadable_and_stale_security_data_never_claim_a_healthy_state() {
        let mut status = DiagnosticsStatusDto::unavailable();
        let summary = ctl_security_summary(status.clone());
        assert_eq!(summary.audit_chain_ok, None);
        assert_eq!(summary.active_alert_count, None);
        status.origin = DiagnosticsDataOrigin::Service;
        status.stale = false;
        status.security_status.alerts_readable = false;
        status.security_status.active_alert_count = 0;
        let summary = ctl_security_summary(status.clone());
        assert_eq!(summary.alerts_readable, Some(false));
        assert_eq!(summary.active_alert_count, None);
        status.security_status.alerts_readable = true;
        status.security_status.active_alert_count = 4;
        status.security_status.audit_chain_ok = true;
        let summary = ctl_security_summary(status);
        assert_eq!(summary.active_alert_count, Some(4));
        assert_eq!(summary.audit_chain_ok, None);
        let json = serde_json::to_string(&summary).expect("bounded summary serializes");
        assert!(!json.contains("alert-id"));
        assert!(!json.contains("principal"));
    }

    #[test]
    fn bool_only_audit_source_never_claims_verified_or_broken_chain() {
        let mut status = DiagnosticsStatusDto::unavailable();
        status.origin = DiagnosticsDataOrigin::Service;
        status.stale = false;
        for observed in [false, true] {
            status.security_status.audit_chain_ok = observed;
            assert_eq!(
                ctl_security_summary(status.clone()).audit_chain_ok,
                None,
                "the boolean source cannot distinguish a read error from chain damage"
            );
        }
    }
}

fn valid_event_cursor(cursor: &PageCursor) -> bool {
    cursor.as_str().len() <= 128
        && cursor.parse().is_some_and(|(_, id)| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn public_event_kind(key: &str) -> Option<CtlDiagnosticEventKind> {
    use CtlDiagnosticEventKind::*;
    Some(match key {
        "diag.event.network-change-notification" => NetworkChanged,
        "diag.event.dns-readiness-network-invalidated" => DnsNetworkInvalidated,
        "diag.event.dns-readiness-clock-invalidated" => DnsClockInvalidated,
        "diag.event.dns-automatic-recheck-started" => DnsAutomaticRecheckStarted,
        "diag.event.dns-recheck-network-changed" => DnsRecheckNetworkChanged,
        "diag.event.dns-recheck-network-watch-unavailable" => DnsNetworkWatchUnavailable,
        _ => return None,
    })
}

impl IpcHandler for CtlDiagnosticEventsHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        if ctx.client_profile != IpcClientProfile::CtlReadOnly || ctx.caller_stored().is_empty() {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "identified automation caller required".into(),
                diagnostics_id: None,
            });
        }
        let invalid = || IpcError {
            code: IpcErrorCode::MalformedRequest,
            message: "invalid diagnostic events request".into(),
            diagnostics_id: None,
        };
        if !request.payload.is_object() {
            return Err(invalid());
        }
        let req: CtlDiagnosticEventsRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| invalid())?;
        if req
            .cursor
            .as_ref()
            .is_some_and(|cursor| !valid_event_cursor(cursor))
        {
            return Err(invalid());
        }
        // Even an elevated automation client gets only the caller's audience.
        let audience = DiagnosticsAudience::Principal(ctx.caller_stored().to_owned());
        let page = self
            .diagnostics
            .list_log_entries(
                &LogEntryFilter {
                    category: Some("service".into()),
                    ..Default::default()
                },
                &PaginationParams {
                    cursor: req.cursor,
                    page_size: CTL_EVENT_PAGE_SIZE,
                },
                &audience,
            )
            .map_err(|_| IpcError {
                code: IpcErrorCode::Internal,
                message: "diagnostic summaries unavailable".into(),
                diagnostics_id: None,
            })?;
        if page.items.len() > CTL_EVENT_PAGE_SIZE as usize
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|cursor| !valid_event_cursor(cursor))
        {
            return Err(IpcError {
                code: IpcErrorCode::Internal,
                message: "invalid diagnostic page".into(),
                diagnostics_id: None,
            });
        }
        let items = page
            .items
            .iter()
            .filter_map(|entry| {
                public_event_kind(&entry.message_key).map(|kind| CtlDiagnosticEvent {
                    created_at: entry.created_at,
                    kind,
                })
            })
            .collect();
        serde_json::to_value(CtlDiagnosticEventsResponse {
            items,
            next_cursor: page.next_cursor,
            stale: page.stale,
        })
        .map_err(|_| IpcError {
            code: IpcErrorCode::Internal,
            message: "diagnostic summaries unavailable".into(),
            diagnostics_id: None,
        })
    }
}

pub struct LogsListHandler {
    diagnostics: Arc<dyn DiagnosticsFacade>,
}

impl LogsListHandler {
    pub fn new(diagnostics: Arc<dyn DiagnosticsFacade>) -> Self {
        Self { diagnostics }
    }
}

impl IpcHandler for LogsListHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let req: LogsListRequest = if request.payload.is_null() {
            LogsListRequest::default()
        } else {
            serde_json::from_value(request.payload.clone()).map_err(|e| IpcError {
                code: IpcErrorCode::MalformedRequest,
                message: format!("logs.list payload invalid: {e}"),
                diagnostics_id: None,
            })?
        };

        let page: LogsListResponse = self
            .diagnostics
            .list_log_entries(&req.filter, &req.pagination, &ctx.diagnostics_audience())
            .map_err(|e| IpcError {
                code: IpcErrorCode::Internal,
                message: format!("logs.list facade error: {e}"),
                diagnostics_id: None,
            })?;

        serde_json::to_value(page).map_err(|e| IpcError {
            code: IpcErrorCode::Internal,
            message: format!("logs.list response serialisation failed: {e}"),
            diagnostics_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcOperationClass, IPC_PROTOCOL_VERSION};
    use crate::ipc_handlers::test_fakes::FakeDiagnostics;
    use nrr_diagnostics::facade::dto::LogEntryDto;
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};

    fn ctx() -> IpcRequestContext {
        IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: None,
            caller_pid: None,
        }
    }

    fn req(payload: serde_json::Value) -> IpcRequestEnvelope {
        IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "r-ll".into(),
            correlation_id: None,
            operation: IpcOperationName::SnapshotDiagnosticsGet, // op id is irrelevant to handler
            operation_class: IpcOperationClass::ReadSnapshot,
            confirmation_token: None,
            payload,
        }
    }

    fn entry(id: &str) -> LogEntryDto {
        LogEntryDto {
            event_id: id.into(),
            created_at: 0,
            level: "info".into(),
            category: "service".into(),
            kind: "service.started".into(),
            message_key: "diag.service.started.summary".into(),
            message: String::new(),
            has_payload: false,
            correlation_summary: Vec::new(),
            args: Default::default(),
        }
    }

    #[test]
    fn returns_log_page_from_facade() {
        let diag = Arc::new(FakeDiagnostics::with_logs(vec![entry("e-1"), entry("e-2")]));
        let h = LogsListHandler::new(diag);
        let resp = h.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        let parsed: LogsListResponse = serde_json::from_value(resp).unwrap();
        assert_eq!(parsed.items.len(), 2);
    }

    #[test]
    fn automation_event_page_uses_only_caller_scope_and_fixed_summaries() {
        let mut allowed = entry("evt-1");
        allowed.message_key = "diag.event.dns-readiness-network-invalidated".into();
        allowed.message = "private payload".into();
        allowed
            .args
            .insert("address".into(), "private address".into());
        let diag = Arc::new(FakeDiagnostics::with_logs(vec![allowed, entry("evt-2")]));
        let handler = CtlDiagnosticEventsHandler {
            diagnostics: diag.clone(),
        };
        let mut caller = ctx();
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        caller.caller_is_elevated = true;
        caller.caller_principal = Some(crate::UserPrincipal::from_linux_uid(1000));
        let result = handler
            .handle(&req(serde_json::json!({})), &caller)
            .expect("summary page");
        assert_eq!(result["items"].as_array().expect("items").len(), 1);
        assert_eq!(result["items"][0]["kind"], "dns-network-invalidated");
        assert!(!result.to_string().contains("private"));
        assert_eq!(
            *diag.last_audience.lock().expect("audience"),
            Some(DiagnosticsAudience::Principal(
                caller.caller_stored().to_owned()
            ))
        );
        assert_eq!(
            diag.last_log_call
                .lock()
                .expect("page request")
                .as_ref()
                .expect("call")
                .1
                .page_size,
            CTL_EVENT_PAGE_SIZE
        );
        let next = PageCursor::from_position(10, "evt-1");
        handler
            .handle(&req(serde_json::json!({"cursor": next})), &caller)
            .expect("next page");
        assert_eq!(
            diag.last_log_call
                .lock()
                .expect("page request")
                .as_ref()
                .expect("call")
                .1
                .cursor
                .as_ref(),
            Some(&next)
        );
        assert!(handler
            .handle(&req(serde_json::json!({"principal":"other"})), &caller)
            .is_err());
        assert!(handler
            .handle(&req(serde_json::json!({"page-size":99999})), &caller)
            .is_err());
        assert!(handler
            .handle(&req(serde_json::json!({"cursor":"malformed"})), &caller)
            .is_err());
        caller.caller_principal = None;
        assert!(handler
            .handle(&req(serde_json::json!({})), &caller)
            .is_err());
    }

    #[test]
    fn security_summary_stays_on_each_caller_and_rejects_foreign_payloads() {
        let diag = Arc::new(FakeDiagnostics::healthy());
        let handler = CtlSecuritySummaryHandler {
            diagnostics: diag.clone(),
        };
        for uid in [1000, 1001] {
            let mut caller = ctx();
            caller.client_profile = IpcClientProfile::CtlReadOnly;
            caller.caller_is_elevated = true;
            caller.caller_principal = Some(crate::UserPrincipal::from_linux_uid(uid));
            let result = handler
                .handle(&req(serde_json::json!({})), &caller)
                .expect("caller summary");
            assert_eq!(result.as_object().expect("object").len(), 3);
            assert_eq!(
                *diag.last_audience.lock().expect("audience"),
                Some(DiagnosticsAudience::Principal(
                    caller.caller_stored().to_owned()
                ))
            );
            assert!(handler
                .handle(&req(serde_json::json!({"principal":"other"})), &caller)
                .is_err());
            assert!(handler
                .handle(&req(serde_json::json!(null)), &caller)
                .is_err());
        }
    }

    #[test]
    fn security_summary_does_not_certify_an_unreadable_audit_directory() {
        use crate::production_diagnostics::ProductionDiagnosticsFacade;
        use nrr_diagnostics::audit::alert::InMemorySecurityAlertsRepository;
        let temp = tempfile::TempDir::new().expect("temporary directory");
        let not_a_directory = temp.path().join("audit");
        std::fs::write(&not_a_directory, b"not a directory").expect("fixture file");
        let facade = ProductionDiagnosticsFacade::new(
            temp.path(),
            &not_a_directory,
            None,
            Arc::new(InMemorySecurityAlertsRepository::new()),
            None,
        );
        let handler = CtlSecuritySummaryHandler {
            diagnostics: Arc::new(facade),
        };
        let mut caller = ctx();
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        caller.caller_principal = Some(crate::UserPrincipal::from_linux_uid(1000));
        let result = handler
            .handle(&req(serde_json::json!({})), &caller)
            .expect("summary");
        assert!(
            result["audit-chain-ok"].is_null(),
            "an unreadable audit source cannot establish integrity"
        );
    }

    #[test]
    fn passes_filter_and_pagination_through_to_facade() {
        let diag = Arc::new(FakeDiagnostics::with_logs(vec![entry("e-1")]));
        let h = LogsListHandler::new(diag.clone());
        let payload = serde_json::json!({
            "filter": { "level_min": "warn" },
            "pagination": { "cursor": null, "page_size": 25 },
        });
        let _ = h.handle(&req(payload), &ctx()).unwrap();
        let last = diag.last_log_call.lock().unwrap().clone().unwrap();
        assert_eq!(last.0.level_min.as_deref(), Some("warn"));
        assert_eq!(last.1.page_size, 25);
    }

    #[test]
    fn rejects_garbage_payload() {
        let h = LogsListHandler::new(Arc::new(FakeDiagnostics::healthy()));
        let err = h
            .handle(&req(serde_json::json!("nope")), &ctx())
            .expect_err("must reject");
        assert_eq!(err.code, IpcErrorCode::MalformedRequest);
    }
}
