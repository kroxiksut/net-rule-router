//! `ServiceHealthGet` handler — returns the top-level service state, worst
//! severity, active revision id and the per-component breakdown the aggregator
//! keeps, so "degraded" always names which component is degraded.

use std::sync::Arc;

use crate::fake_ip::FakeIpDatapathStatus;
use crate::ipc::{
    HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext, IpcRequestEnvelope,
};
use crate::ipc_handlers::payloads::{
    FakeIpDatapathDto, FakeIpFailureDto, HealthComponentResponse, ServiceHealthRequest,
    ServiceHealthResponse,
};
use crate::managers::{HealthReporter, PolicyManager};
use crate::state::{ServiceHealthSeverity, ServiceRuntimeState};

/// Instant, non-blocking probe over the live fake-IP controller. The
/// closure must stay as cheap as `FakeIpController::datapath_status`
/// (one short-lived mutex lock, no I/O): `service.health.get` rides the
/// side channel, so anything heavier here would stall the GUI's health
/// polling.
pub type FakeIpDatapathProbe = Arc<dyn Fn() -> FakeIpDatapathStatus + Send + Sync>;

pub fn service_state_slug(state: ServiceRuntimeState) -> &'static str {
    match state {
        ServiceRuntimeState::Starting => "starting",
        ServiceRuntimeState::Running => "running",
        ServiceRuntimeState::Degraded => "degraded",
        ServiceRuntimeState::RecoveryRequired => "recovery-required",
        ServiceRuntimeState::Disabled => "disabled",
        ServiceRuntimeState::Stopping => "stopping",
        ServiceRuntimeState::Stopped => "stopped",
    }
}

pub fn severity_slug(severity: ServiceHealthSeverity) -> &'static str {
    match severity {
        ServiceHealthSeverity::Ok => "ok",
        ServiceHealthSeverity::Warning => "warning",
        ServiceHealthSeverity::Degraded => "degraded",
        ServiceHealthSeverity::Blocking => "blocking",
        ServiceHealthSeverity::Unknown => "unknown",
    }
}

/// Build a wire-format `ServiceHealthResponse` from the trait surface
/// available today. Reused by [`SnapshotInitialHandler`] so the
/// composer's "health" sub-payload is byte-identical with what
/// `ServiceHealthGet` would return.
///
/// `principal` is the caller's stored SID (empty for a caller the transport
/// cannot name). The active revision is scoped to it: rules live per-SID, and
/// the baseline-only answer told every user with their own rules applied that
/// nothing was being applied at all.
pub fn build_service_health_response(
    health: &dyn HealthReporter,
    policy: &dyn PolicyManager,
    fake_ip_datapath: Option<&FakeIpDatapathProbe>,
    principal: &str,
) -> ServiceHealthResponse {
    let active_revision_id = policy
        .current_revision_for(principal)
        .map(|r| r.revision_id);
    ServiceHealthResponse {
        service_state: service_state_slug(health.current_state()).into(),
        worst_severity: severity_slug(health.worst_severity()).into(),
        active_revision_id,
        components: health
            .components()
            .into_iter()
            .map(|(component, severity, message)| HealthComponentResponse {
                component: component.to_owned(),
                severity: severity_slug(severity).to_owned(),
                // An empty message says nothing; omit the field instead of
                // sending a blank line for the GUI to render.
                message: (!message.is_empty()).then_some(message),
            })
            .collect(),
        fake_ip_datapath: fake_ip_datapath.map(|probe| fake_ip_datapath_to_dto(probe())),
    }
}

/// Project the controller's status onto the wire DTO. `zombies` is
/// saturated into `u32` — the count is bounded by live threads in
/// practice, so the clamp can never fire outside of pathological input.
pub(crate) fn fake_ip_datapath_to_dto(status: FakeIpDatapathStatus) -> FakeIpDatapathDto {
    FakeIpDatapathDto {
        desired: status.desired,
        running: status.running,
        zombies: u32::try_from(status.zombies).unwrap_or(u32::MAX),
        last_failure: status.last_failure.map(fake_ip_failure_to_dto),
    }
}

fn fake_ip_failure_to_dto(failure: crate::fake_ip::FakeIpBuildFailure) -> FakeIpFailureDto {
    use crate::fake_ip::FakeIpBuildFailure;

    let (code, collision) = match failure {
        FakeIpBuildFailure::Unavailable => ("driver-unavailable", None),
        FakeIpBuildFailure::Transient => ("transient", None),
        FakeIpBuildFailure::PoolInspectFailed => ("pool-inspect-failed", None),
        FakeIpBuildFailure::PoolCollision(collision) => ("pool-collision", Some(collision)),
        FakeIpBuildFailure::TunOpenFailed => ("tun-open-failed", None),
    };
    FakeIpFailureDto {
        code: code.to_owned(),
        family: collision.map(|c| c.family.to_owned()),
        network: collision.map(|c| c.local.network.to_string()),
        prefix_len: collision.map(|c| c.local.prefix_len),
        interface_index: collision.and_then(|c| c.local.interface_index),
        next_hop: collision
            .and_then(|c| c.local.next_hop)
            .map(|ip| ip.to_string()),
        metric: collision.and_then(|c| c.local.metric),
    }
}

pub struct ServiceHealthHandler {
    health: Arc<dyn HealthReporter>,
    policy: Arc<dyn PolicyManager>,
    /// `None` (degraded boot / tests) omits the wire field entirely, so
    /// clients cannot mistake "probe not wired" for "datapath down".
    fake_ip_datapath: Option<FakeIpDatapathProbe>,
}

impl ServiceHealthHandler {
    pub fn new(health: Arc<dyn HealthReporter>, policy: Arc<dyn PolicyManager>) -> Self {
        Self {
            health,
            policy,
            fake_ip_datapath: None,
        }
    }

    /// Attach the live fake-IP datapath probe so the health payload
    /// carries the `fake-ip-datapath` field.
    #[must_use]
    pub fn with_fake_ip_datapath_probe(mut self, probe: FakeIpDatapathProbe) -> Self {
        self.fake_ip_datapath = Some(probe);
        self
    }
}

impl IpcHandler for ServiceHealthHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        // Allow `null` and `{}` interchangeably so very-early clients
        // that ship an empty payload don't get a confusing 400.
        if !request.payload.is_null() {
            let _: ServiceHealthRequest =
                serde_json::from_value(request.payload.clone()).map_err(|e| IpcError {
                    code: IpcErrorCode::MalformedRequest,
                    message: format!("service.health.get payload invalid: {e}"),
                    diagnostics_id: None,
                })?;
        }

        let resp = build_service_health_response(
            self.health.as_ref(),
            self.policy.as_ref(),
            self.fake_ip_datapath.as_ref(),
            ctx.caller_stored(),
        );
        serde_json::to_value(resp).map_err(|e| IpcError {
            code: IpcErrorCode::Internal,
            message: format!("service.health.get response serialisation failed: {e}"),
            diagnostics_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcOperationClass, IPC_PROTOCOL_VERSION};
    use crate::ipc_handlers::test_fakes::{FakeHealth, FakePolicy};
    use crate::state::ActiveRevisionState;
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};

    fn ctx() -> IpcRequestContext {
        IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: true,
            caller_principal: None,
            caller_pid: None,
        }
    }

    fn req(payload: serde_json::Value) -> IpcRequestEnvelope {
        IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "r-sh".into(),
            correlation_id: None,
            operation: IpcOperationName::ServiceHealthGet,
            operation_class: IpcOperationClass::ReadSnapshot,
            confirmation_token: None,
            payload,
        }
    }

    fn h(
        state: ServiceRuntimeState,
        severity: ServiceHealthSeverity,
        revision: Option<ActiveRevisionState>,
    ) -> ServiceHealthHandler {
        ServiceHealthHandler::new(
            Arc::new(FakeHealth { state, severity }),
            Arc::new(FakePolicy { revision }),
        )
    }

    #[test]
    fn returns_state_and_severity_slugs() {
        let h = h(
            ServiceRuntimeState::Degraded,
            ServiceHealthSeverity::Warning,
            None,
        );
        let resp = h.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        let parsed: ServiceHealthResponse = serde_json::from_value(resp).unwrap();
        assert_eq!(parsed.service_state, "degraded");
        assert_eq!(parsed.worst_severity, "warning");
        assert!(parsed.active_revision_id.is_none());
        // This reporter tracks no components; the empty list is its answer, not
        // a hard-coded one (see the aggregator test below).
        assert!(parsed.components.is_empty());
        // No probe wired -> the field is omitted, not fabricated.
        assert!(parsed.fake_ip_datapath.is_none());
    }

    /// Rules live per-SID: a user whose own revision is active must not be told
    /// that nothing is applied just because the shared baseline is empty. That
    /// wrong answer reached the tray icon and its menu header.
    #[test]
    fn active_revision_is_scoped_to_the_calling_principal() {
        use crate::health::HealthAggregator;
        use crate::policy_loader::PolicyLoadResult;
        use nrr_domain::user_principal::UserPrincipal;

        struct PerSidPolicy;
        impl PolicyManager for PerSidPolicy {
            fn load_active(&self) -> crate::state::ServicePolicyState {
                crate::state::ServicePolicyState::NoState
            }
            // The baseline has nothing active.
            fn current_revision(&self) -> Option<ActiveRevisionState> {
                None
            }
            fn current_revision_for(&self, principal: &str) -> Option<ActiveRevisionState> {
                (!principal.is_empty()).then(|| ActiveRevisionState {
                    revision_id: "rev-own".into(),
                    provenance: "gui-rules-edit".into(),
                    rule_count: 0,
                    behavior_mode: String::new(),
                    content_hash_hex: "hash".into(),
                    activated_at_iso: String::new(),
                })
            }
        }

        let health = Arc::new(HealthAggregator::new());
        health.record_policy(&PolicyLoadResult::NoActiveRevision);
        let handler = ServiceHealthHandler::new(health, Arc::new(PerSidPolicy));

        let mut named = ctx();
        named.caller_principal = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").ok();
        let resp = handler.handle(&req(serde_json::json!({})), &named).unwrap();
        let parsed: ServiceHealthResponse = serde_json::from_value(resp).unwrap();
        assert_eq!(parsed.active_revision_id.as_deref(), Some("rev-own"));
        let policy = parsed
            .components
            .iter()
            .find(|c| c.component == "policy")
            .unwrap();
        assert_eq!(policy.severity, "ok");
        let message = policy.message.as_deref().unwrap();
        assert!(
            message.contains("baseline") && message.contains("startup"),
            "{message}"
        );
        assert!(!message.contains("first run"), "{message}");

        // A caller the transport cannot name still gets the baseline answer.
        let resp = handler.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        let parsed: ServiceHealthResponse = serde_json::from_value(resp).unwrap();
        assert!(parsed.active_revision_id.is_none());
    }

    /// A "degraded" answer that cannot say WHICH component is degraded leaves
    /// the GUI (and whoever reads a bug report) with nowhere to go, so the real
    /// aggregator's breakdown has to reach the wire.
    #[test]
    fn the_aggregators_component_breakdown_reaches_the_wire() {
        use crate::health::{HealthAggregator, HealthComponent};

        let aggregator = HealthAggregator::new();
        aggregator.clear_lifecycle_override();
        aggregator.record(
            HealthComponent::Storage,
            ServiceHealthSeverity::Ok,
            "state db open",
        );
        aggregator.record(
            HealthComponent::Ipc,
            ServiceHealthSeverity::Blocking,
            "pipe bind failed",
        );

        let handler = ServiceHealthHandler::new(
            Arc::new(aggregator),
            Arc::new(FakePolicy { revision: None }),
        );
        let resp = handler.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        let parsed: ServiceHealthResponse = serde_json::from_value(resp).unwrap();

        assert_eq!(parsed.worst_severity, "blocking");
        let ipc = parsed
            .components
            .iter()
            .find(|c| c.component == "ipc")
            .expect("the failing component must be named");
        assert_eq!(ipc.severity, "blocking");
        assert_eq!(ipc.message.as_deref(), Some("pipe bind failed"));
        assert!(parsed.components.iter().any(|c| c.component == "storage"));
    }

    #[test]
    fn surfaces_fake_ip_datapath_outage_from_probe() {
        // The GUI's "toggle says ON but the datapath is dead" signal:
        // desired=true + running=false must ride the health payload.
        let probe: FakeIpDatapathProbe = Arc::new(|| FakeIpDatapathStatus {
            desired: true,
            running: false,
            zombies: 1,
            last_failure: Some(crate::fake_ip::FakeIpBuildFailure::PoolCollision(
                nrr_platform_api::fake_ip::PoolCollision {
                    family: "ipv4",
                    local: nrr_platform_api::fake_ip::LocalSubnet::with_route(
                        "198.18.4.0".parse().unwrap(),
                        24,
                        12,
                        "192.0.2.1".parse().unwrap(),
                        7,
                    ),
                },
            )),
        });
        let h = h(
            ServiceRuntimeState::Running,
            ServiceHealthSeverity::Ok,
            None,
        )
        .with_fake_ip_datapath_probe(probe);
        let resp = h.handle(&req(serde_json::json!({})), &ctx()).unwrap();
        // Pin the wire key spelling (kebab-case) before typed parsing.
        assert_eq!(resp["fake-ip-datapath"]["desired"], true);
        assert_eq!(resp["fake-ip-datapath"]["running"], false);
        assert_eq!(resp["fake-ip-datapath"]["zombies"], 1);
        assert_eq!(
            resp["fake-ip-datapath"]["last-failure"]["code"],
            "pool-collision"
        );
        assert_eq!(
            resp["fake-ip-datapath"]["last-failure"]["network"],
            "198.18.4.0"
        );
        assert_eq!(resp["fake-ip-datapath"]["last-failure"]["prefix-len"], 24);
        assert_eq!(
            resp["fake-ip-datapath"]["last-failure"]["interface-index"],
            12
        );
        assert_eq!(
            resp["fake-ip-datapath"]["last-failure"]["next-hop"],
            "192.0.2.1"
        );
        assert_eq!(resp["fake-ip-datapath"]["last-failure"]["metric"], 7);
        let parsed: ServiceHealthResponse = serde_json::from_value(resp).unwrap();
        let datapath = parsed.fake_ip_datapath.expect("probe wired");
        assert!(datapath.desired);
        assert!(!datapath.running);
        assert_eq!(datapath.zombies, 1);
    }

    #[test]
    fn surfaces_active_revision_id_when_policy_loaded() {
        let revision = ActiveRevisionState {
            revision_id: "rev-abc-123".into(),
            provenance: "import".into(),
            rule_count: 17,
            behavior_mode: "prefer-primary".into(),
            content_hash_hex: "0".repeat(64),
            activated_at_iso: "2026-05-04T00:00:00Z".into(),
        };
        let h = h(
            ServiceRuntimeState::Running,
            ServiceHealthSeverity::Ok,
            Some(revision),
        );
        let resp = h.handle(&req(serde_json::Value::Null), &ctx()).unwrap();
        let parsed: ServiceHealthResponse = serde_json::from_value(resp).unwrap();
        assert_eq!(parsed.active_revision_id.as_deref(), Some("rev-abc-123"));
    }

    #[test]
    fn rejects_non_object_payload() {
        let h = h(
            ServiceRuntimeState::Running,
            ServiceHealthSeverity::Ok,
            None,
        );
        let err = h
            .handle(&req(serde_json::json!("not an object")), &ctx())
            .expect_err("must reject");
        assert_eq!(err.code, IpcErrorCode::MalformedRequest);
    }
}
