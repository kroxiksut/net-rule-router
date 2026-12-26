//! `SnapshotInterfacesGet` handler — returns the latest adapter
//! snapshot. Backed by [`AdaptersSnapshotProvider`] so tests can stub
//! without spinning up Windows.

use std::sync::Arc;

use crate::ipc::{
    HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext, IpcRequestEnvelope,
};
use crate::ipc_handlers::payloads::SnapshotInterfacesRequest;
use crate::ipc_handlers::providers::{
    AdaptersSnapshotProvider, FailClosedStateProbe, RoutePolicyProvider,
};

pub struct SnapshotInterfacesHandler {
    adapters: Arc<dyn AdaptersSnapshotProvider>,
    /// Optional Fail-Closed probe. When wired, the
    /// handler composes per-SID `SecondaryRouteStateDto` after the
    /// adapter enumeration and injects it into the response so the
    /// GUI banner gets a fresh value on every snapshot read. `None`
    /// keeps the banner hidden.
    fail_closed_probe: Option<Arc<dyn FailClosedStateProbe>>,
    route_policy: Option<Arc<dyn RoutePolicyProvider>>,
}

impl SnapshotInterfacesHandler {
    pub fn new(adapters: Arc<dyn AdaptersSnapshotProvider>) -> Self {
        Self {
            adapters,
            fail_closed_probe: None,
            route_policy: None,
        }
    }

    /// Chainable wiring for the Fail-Closed probe. Production callers
    /// thread the `ProductionFailClosedProbe` here; test code that
    /// doesn't care about the banner can omit this entirely.
    pub fn with_fail_closed_probe(mut self, probe: Arc<dyn FailClosedStateProbe>) -> Self {
        self.fail_closed_probe = Some(probe);
        self
    }

    pub fn with_route_policy(mut self, policy: Arc<dyn RoutePolicyProvider>) -> Self {
        self.route_policy = Some(policy);
        self
    }
}

impl IpcHandler for SnapshotInterfacesHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let req: SnapshotInterfacesRequest = if request.payload.is_null() {
            SnapshotInterfacesRequest::default()
        } else {
            serde_json::from_value(request.payload.clone()).map_err(|e| IpcError {
                code: IpcErrorCode::MalformedRequest,
                message: format!("snapshot.interfaces.get payload invalid: {e}"),
                diagnostics_id: None,
            })?
        };

        if matches!(
            ctx.client_profile,
            nrr_shared::ipc::IpcClientProfile::CtlReadOnly
                | nrr_shared::ipc::IpcClientProfile::CtlRulesWriter
                | nrr_shared::ipc::IpcClientProfile::CtlConnectionWriter
                | nrr_shared::ipc::IpcClientProfile::CtlAutomation
        ) && (ctx.caller_stored().is_empty() || req.force_refresh)
        {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "automation requires an identified caller and a cached interface snapshot"
                    .to_owned(),
                diagnostics_id: None,
            });
        }

        let mut resp = self
            .adapters
            .adapters_snapshot_for(req.force_refresh, ctx.caller_stored());
        if let Some(probe) = &self.fail_closed_probe {
            resp.secondary = probe.probe(ctx.caller_stored(), &resp.adapters);
        }
        let is_ctl = matches!(
            ctx.client_profile,
            nrr_shared::ipc::IpcClientProfile::CtlReadOnly
                | nrr_shared::ipc::IpcClientProfile::CtlRulesWriter
                | nrr_shared::ipc::IpcClientProfile::CtlConnectionWriter
                | nrr_shared::ipc::IpcClientProfile::CtlAutomation
        );
        let mut saved_policy_fingerprint = None;
        let saved_bindings = if is_ctl {
            use nrr_shared::ipc_payloads::{CtlSavedBinding, CtlSavedBindings};
            let binding = |value: nrr_shared::ipc_payloads::RouteBindingDto| CtlSavedBinding {
                stable_id: value.stable_id,
                known_stable_ids: value.known_stable_ids,
                display_name: Some(value.display_name),
                user_confirmed: Some(value.user_confirmed),
            };
            Some(match self.route_policy.as_ref() {
                Some(policy) => match policy.get_for_sid(ctx.caller_stored()) {
                    Some(value) => {
                        saved_policy_fingerprint =
                            crate::ipc_handlers::route_policy_update::policy_fingerprint(&value);
                        CtlSavedBindings::Present {
                            primary: value.primary.map(binding),
                            secondary: value.secondary.map(binding),
                        }
                    }
                    None if policy.policy_absent_for_sid(ctx.caller_stored()) == Some(true) => {
                        CtlSavedBindings::Absent
                    }
                    None => CtlSavedBindings::Unavailable,
                },
                None => CtlSavedBindings::Unavailable,
            })
        } else {
            None
        };
        serde_json::to_value(nrr_shared::ipc_payloads::CtlSnapshotInterfacesResponse {
            snapshot: resp,
            saved_bindings,
            saved_policy_fingerprint,
        })
        .map_err(|e| IpcError {
            code: IpcErrorCode::Internal,
            message: format!("snapshot.interfaces.get response serialisation failed: {e}"),
            diagnostics_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcOperationClass, IPC_PROTOCOL_VERSION};
    use crate::ipc_handlers::payloads::{AdapterEntry, SnapshotInterfacesResponse};
    use crate::ipc_handlers::test_fakes::FakeAdapters;
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};
    use std::sync::atomic::Ordering;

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
            request_id: "r-si".into(),
            correlation_id: None,
            operation: IpcOperationName::SnapshotInterfacesGet,
            operation_class: IpcOperationClass::ReadSnapshot,
            confirmation_token: None,
            payload,
        }
    }

    #[test]
    fn automation_binding_projection_is_scoped_and_hidden_from_gui() {
        use crate::ipc_handlers::providers::RoutePolicyProvider;
        use nrr_shared::ipc_payloads::RoutePolicyDto;
        struct AbsentPolicy;
        impl RoutePolicyProvider for AbsentPolicy {
            fn get_for_sid(&self, sid: &str) -> Option<RoutePolicyDto> {
                assert_eq!(sid, "S-1-5-21-1-2-3-1000");
                None
            }
            fn policy_absent_for_sid(&self, sid: &str) -> Option<bool> {
                assert_eq!(sid, "S-1-5-21-1-2-3-1000");
                Some(true)
            }
        }
        let handler = SnapshotInterfacesHandler::new(Arc::new(FakeAdapters::empty()))
            .with_route_policy(Arc::new(AbsentPolicy));
        let gui = handler
            .handle(&req(serde_json::json!({})), &ctx())
            .expect("gui snapshot");
        assert!(gui.get("saved-bindings").is_none());
        let mut caller = ctx();
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        caller.caller_principal =
            crate::UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1000").ok();
        let ctl = handler
            .handle(&req(serde_json::json!({})), &caller)
            .expect("ctl snapshot");
        assert_eq!(ctl["saved-bindings"]["status"], "absent");
    }
    #[test]
    fn automation_binding_projection_identifies_exactly_reconstructible_policy() {
        use nrr_shared::ipc_payloads::{
            BehaviorModeDto, BindingSourceDto, LeakProtectionDto, RoutePolicyDto,
        };
        struct SavedPolicy;
        impl RoutePolicyProvider for SavedPolicy {
            fn get_for_sid(&self, _: &str) -> Option<RoutePolicyDto> {
                serde_json::from_value(serde_json::json!({
                    "primary": {"stable-id":"adapter", "display-name":"Ethernet",
                        "user-confirmed":true, "known-stable-ids":[]},
                    "mode": BehaviorModeDto::PreferPrimary,
                    "leak-protection": LeakProtectionDto::Off,
                    "binding-source": BindingSourceDto::UserAssigned
                }))
                .ok()
            }
        }
        let handler = SnapshotInterfacesHandler::new(Arc::new(FakeAdapters::empty()))
            .with_route_policy(Arc::new(SavedPolicy));
        let mut caller = ctx();
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        caller.caller_principal = Some(crate::UserPrincipal::from_linux_uid(1000));
        let result = handler
            .handle(&req(serde_json::json!({})), &caller)
            .expect("snapshot");
        assert_eq!(result["saved-bindings"]["primary"]["user-confirmed"], true);
        assert_eq!(
            result["saved-bindings"]["primary"]["display-name"],
            "Ethernet"
        );
        let policy = SavedPolicy.get_for_sid("").expect("policy fixture");
        assert_eq!(
            result["saved-policy-fingerprint"],
            crate::ipc_handlers::route_policy_update::policy_fingerprint(&policy)
                .expect("fingerprint")
        );
    }
    #[test]
    fn returns_adapters_from_provider() {
        let provider = Arc::new(FakeAdapters::with_one(AdapterEntry {
            persistent_id: "pid-1".into(),
            adapter_name: "Wi-Fi".into(),
            ipv6_if_index: 12,
            physical_address: Some("aa:bb:cc:dd:ee:ff".into()),
            name: "Wireless LAN".into(),
            interface_description: "Dual Band Wireless".into(),
            interface_type: "ieee80211".into(),
            oper_status: "up".into(),
            usable: true,
        }));
        let h = SnapshotInterfacesHandler::new(provider);
        let resp = h.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        let parsed: SnapshotInterfacesResponse = serde_json::from_value(resp).unwrap();
        assert_eq!(parsed.data_source, "windows-live");
        assert_eq!(parsed.adapters.len(), 1);
        assert_eq!(parsed.adapters[0].persistent_id, "pid-1");
    }

    #[test]
    fn automation_cannot_refresh_interfaces_or_read_without_an_owner() {
        let provider = Arc::new(FakeAdapters::empty());
        let h = SnapshotInterfacesHandler::new(provider.clone());
        let mut caller = IpcRequestContext {
            client_profile: IpcClientProfile::CtlReadOnly,
            ..ctx()
        };
        assert!(h.handle(&req(serde_json::json!({})), &caller).is_err());
        caller.caller_principal = Some(crate::UserPrincipal::from_linux_uid(1000));
        assert!(h
            .handle(&req(serde_json::json!({ "force-refresh": true })), &caller)
            .is_err());
        assert!(!provider.last_force_refresh.load(Ordering::Relaxed));
        assert!(h.handle(&req(serde_json::json!({})), &caller).is_ok());
    }

    #[test]
    fn force_refresh_flag_is_propagated_to_provider() {
        let provider = Arc::new(FakeAdapters::with_one(AdapterEntry {
            persistent_id: "pid-1".into(),
            adapter_name: "Wi-Fi".into(),
            ipv6_if_index: 12,
            physical_address: None,
            name: "Wireless LAN".into(),
            interface_description: "".into(),
            interface_type: "ieee80211".into(),
            oper_status: "up".into(),
            usable: true,
        }));
        let h = SnapshotInterfacesHandler::new(provider.clone());
        let _ = h
            .handle(&req(serde_json::json!({ "force-refresh": true })), &ctx())
            .unwrap();
        assert!(provider.last_force_refresh.load(Ordering::Relaxed));

        let _ = h.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        assert!(!provider.last_force_refresh.load(Ordering::Relaxed));
    }

    #[test]
    fn null_payload_is_treated_as_default_request() {
        let provider = Arc::new(FakeAdapters::empty());
        let h = SnapshotInterfacesHandler::new(provider);
        let resp = h.handle(&req(serde_json::Value::Null), &ctx()).unwrap();
        let _: SnapshotInterfacesResponse = serde_json::from_value(resp).unwrap();
    }

    #[test]
    fn rejects_garbage_payload() {
        let provider = Arc::new(FakeAdapters::empty());
        let h = SnapshotInterfacesHandler::new(provider);
        let err = h
            .handle(&req(serde_json::json!("not an object")), &ctx())
            .expect_err("must reject");
        assert_eq!(err.code, IpcErrorCode::MalformedRequest);
    }
}
