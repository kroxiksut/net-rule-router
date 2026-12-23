use std::sync::Arc;

use crate::dns_compatibility::DnsCompatibilityCenter;
use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};
use nrr_shared::ipc_payloads::{
    DnsCompatibilityRecheckRequest, DnsObservationStartRequest, DnsObservationTicket,
};

pub struct DnsObservationHandler {
    pub center: Arc<DnsCompatibilityCenter>,
}

pub struct DnsObservationGetHandler {
    pub center: Arc<DnsCompatibilityCenter>,
}

fn validate_observation_caller(ctx: &IpcRequestContext) -> Result<(), IpcError> {
    if ctx.caller_stored().is_empty()
        || ctx.client_profile != nrr_shared::ipc::IpcClientProfile::CtlReadOnly
    {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "DNS observation requires an identified automation caller".to_owned(),
            diagnostics_id: None,
        });
    }
    Ok(())
}

fn invalid_observation_request() -> IpcError {
    IpcError {
        code: IpcErrorCode::MalformedRequest,
        message: "invalid DNS observation request".to_owned(),
        diagnostics_id: None,
    }
}

impl CheckedIpcHandler for DnsObservationHandler {
    type Checked = DnsObservationStartRequest;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        validate_observation_caller(ctx)?;
        if request.operation != nrr_shared::ipc::IpcOperationName::DnsObservationStart
            || !request.payload.is_object()
        {
            return Err(invalid_observation_request());
        }
        serde_json::from_value(request.payload.clone()).map_err(|_| invalid_observation_request())
    }

    fn execute(
        &self,
        _checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let ticket = self
            .center
            .request_observation(ctx.caller_stored())
            .ok_or_else(|| IpcError {
                code: IpcErrorCode::BusyConflict,
                message: "DNS observation unavailable or cooling down".to_owned(),
                diagnostics_id: None,
            })?;
        serde_json::to_value(ticket).map_err(|_| IpcError {
            code: IpcErrorCode::Internal,
            message: "DNS observation response could not be encoded".to_owned(),
            diagnostics_id: None,
        })
    }
}

impl IpcHandler for DnsObservationGetHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        validate_observation_caller(ctx)?;
        if request.operation != nrr_shared::ipc::IpcOperationName::DnsObservationGet
            || !request.payload.is_object()
        {
            return Err(invalid_observation_request());
        }
        let ticket: DnsObservationTicket = serde_json::from_value(request.payload.clone())
            .map_err(|_| invalid_observation_request())?;
        let observation = self
            .center
            .observation_status(ctx.caller_stored(), &ticket)
            .ok_or_else(|| IpcError {
                code: IpcErrorCode::PreconditionFailed,
                message: "DNS observation ticket unavailable".to_owned(),
                diagnostics_id: None,
            })?;
        serde_json::to_value(observation).map_err(|_| IpcError {
            code: IpcErrorCode::Internal,
            message: "DNS observation response could not be encoded".to_owned(),
            diagnostics_id: None,
        })
    }
}

pub struct DnsCompatibilityRecheckHandler {
    center: Arc<DnsCompatibilityCenter>,
}

impl DnsCompatibilityRecheckHandler {
    pub fn new(center: Arc<DnsCompatibilityCenter>) -> Self {
        Self { center }
    }
}

impl CheckedIpcHandler for DnsCompatibilityRecheckHandler {
    type Checked = DnsCompatibilityRecheckRequest;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        if ctx.caller_stored().is_empty() {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "DNS compatibility checks require an identified caller".to_owned(),
                diagnostics_id: None,
            });
        }
        if !request.payload.is_object() {
            return Err(IpcError {
                code: IpcErrorCode::MalformedRequest,
                message: "DNS compatibility checks require an object payload".to_owned(),
                diagnostics_id: None,
            });
        }
        serde_json::from_value(request.payload.clone()).map_err(|error| IpcError {
            code: IpcErrorCode::MalformedRequest,
            message: format!("invalid DNS compatibility check: {error}"),
            diagnostics_id: None,
        })
    }

    fn execute(
        &self,
        _checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        if !self.center.request_recheck(ctx.caller_stored()) {
            return Err(IpcError {
                code: IpcErrorCode::BusyConflict,
                message: "a DNS compatibility check is running or cooling down".to_owned(),
                diagnostics_id: None,
            });
        }
        serde_json::to_value(self.center.snapshot(
            Some(ctx.caller_stored()),
            crate::dns_compatibility::now_ms(),
        ))
        .map_err(|error| IpcError {
            code: IpcErrorCode::Internal,
            message: format!("DNS compatibility response could not be encoded: {error}"),
            diagnostics_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcOperationClass, IPC_PROTOCOL_VERSION};
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};
    use serde_json::json;

    fn context(identified: bool) -> IpcRequestContext {
        IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: identified.then(|| crate::UserPrincipal::from_linux_uid(1000)),
            caller_pid: None,
        }
    }

    fn request(payload: serde_json::Value) -> IpcRequestEnvelope {
        IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "dns-check".to_owned(),
            correlation_id: None,
            operation: IpcOperationName::DnsCompatibilityRecheck,
            operation_class: IpcOperationClass::DiagnosticAction,
            confirmation_token: None,
            payload,
        }
    }

    #[test]
    fn a_peer_cannot_check_another_user_or_supply_a_profile_path() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let handler = DnsCompatibilityRecheckHandler::new(Arc::clone(&center));
        for payload in [
            json!({"sid":"another-user"}),
            json!({"path":"/another/profile"}),
            json!([]),
        ] {
            let result = handler.precheck(&request(payload), &context(true));
            assert!(matches!(
                result,
                Err(IpcError {
                    code: IpcErrorCode::MalformedRequest,
                    ..
                })
            ));
        }
        let state = center.snapshot(Some(context(true).caller_stored()), 0);
        assert!(state.last_checked_ms.is_none());
        assert!(!state.recovery_pending);
    }

    #[test]
    fn an_unidentified_peer_cannot_trigger_dns_recovery() {
        let handler =
            DnsCompatibilityRecheckHandler::new(Arc::new(DnsCompatibilityCenter::default()));
        assert!(matches!(
            handler.precheck(&request(json!({})), &context(false)),
            Err(IpcError {
                code: IpcErrorCode::Forbidden,
                ..
            })
        ));
    }

    #[test]
    fn observation_admits_only_identified_automation_and_an_empty_start_request() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let handler = DnsObservationHandler {
            center: Arc::clone(&center),
        };
        let mut start = request(json!({}));
        start.operation = IpcOperationName::DnsObservationStart;
        assert!(matches!(
            handler.precheck(&start, &context(true)),
            Err(IpcError {
                code: IpcErrorCode::Forbidden,
                ..
            })
        ));
        let mut ctl = context(false);
        ctl.client_profile = IpcClientProfile::CtlReadOnly;
        assert!(matches!(
            handler.precheck(&start, &ctl),
            Err(IpcError {
                code: IpcErrorCode::Forbidden,
                ..
            })
        ));
        ctl.caller_principal = context(true).caller_principal;
        for payload in [json!([]), json!({"sid": "other"}), json!({"recover": true})] {
            start.payload = payload;
            assert!(matches!(
                handler.precheck(&start, &ctl),
                Err(IpcError {
                    code: IpcErrorCode::MalformedRequest,
                    ..
                })
            ));
        }
        assert!(
            !center
                .snapshot(Some(ctl.caller_stored()), 0)
                .recovery_pending
        );
    }
}
