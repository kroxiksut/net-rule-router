//! `RoutePolicyUpdate` handler.
//!
//! Atomically writes the caller's per-SID route policy (primary +
//! secondary bindings + behavior mode + leak protection) to
//! `nrr_service_state.db`. Validation runs server-side: a placeholder
//! `stable_id` and leak protection `sites` under the additional default route
//! are refused here, and the writer holds the rest (primary ≠ secondary).
//!
//! User-scoped class (`UserScopedConfiguration` in `IpcOperationClass`):
//! flows through the mutation queue (single-writer invariant) and is
//! audited before execution, but does not require an elevated client.

use std::sync::{Arc, Mutex};

use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};
use crate::ipc_handlers::payloads::RoutePolicyUpdateRequest;
use crate::ipc_handlers::providers::{
    AdaptersSnapshotProvider, RoutePolicyApplyTrigger, RoutePolicyProvider, RoutePolicyWriteError,
    RoutePolicyWriter,
};

use nrr_diagnostics::facade::service::DiagnosticsFacade;
use nrr_shared::diagnostics_dto::DiagnosticsAudience;
use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::ipc_payloads::{
    CtlConnectionPreviewRequest, CtlConnectionPreviewResponse, RoutePolicyDto,
};
use nrr_shared::RouteRole;
use sha2::{Digest, Sha256};

/// A separate read-only preview; no policy writer, operation token or apply trigger.
pub struct CtlConnectionPreviewHandler {
    pub policy: Arc<dyn RoutePolicyProvider>,
    pub adapters: Arc<dyn AdaptersSnapshotProvider>,
    pub diagnostics: Arc<dyn DiagnosticsFacade>,
}

/// A proposal extends the read-only preview with a bounded, single-use token.
pub struct CtlConnectionProposeHandler {
    pub preview: CtlConnectionPreviewHandler,
    pub tokens: Arc<crate::ipc_handlers::mutation_token_store::MutationTokenStore>,
}

impl IpcHandler for CtlConnectionProposeHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        use nrr_shared::ipc::IpcOperationName;
        use nrr_shared::ipc_payloads::{CtlConnectionProposeRequest, CtlConnectionProposeResponse};
        if !matches!(
            ctx.client_profile,
            IpcClientProfile::CtlReadOnly
                | IpcClientProfile::CtlRulesWriter
                | IpcClientProfile::CtlConnectionWriter
        ) {
            return Err(preview_error(
                IpcErrorCode::Forbidden,
                "identified automation caller required",
            ));
        }
        let mut body: CtlConnectionProposeRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| {
                preview_error(
                    IpcErrorCode::MalformedRequest,
                    "invalid connection proposal",
                )
            })?;
        let preview: CtlConnectionPreviewResponse = if body.unbind {
            if !body.adapter_id.is_empty() || ctx.caller_stored().is_empty() {
                return Err(preview_error(
                    IpcErrorCode::MalformedRequest,
                    "invalid connection proposal",
                ));
            }
            let security = self
                .preview
                .diagnostics
                .get_status(&DiagnosticsAudience::Principal(
                    ctx.caller_stored().to_owned(),
                ))
                .security_status;
            if !security.alerts_readable
                || !security.audit_chain_ok
                || security.active_alert_count != 0
            {
                return Err(preview_error(
                    IpcErrorCode::PreconditionFailed,
                    "security status requires review",
                ));
            }
            let policy = self
                .preview
                .policy
                .get_for_sid(ctx.caller_stored())
                .ok_or_else(|| {
                    preview_error(
                        IpcErrorCode::PreconditionFailed,
                        "connection preview unavailable or stale",
                    )
                })?;
            let fingerprint = policy_fingerprint(&policy).ok_or_else(|| {
                preview_error(IpcErrorCode::Internal, "connection preview unavailable")
            })?;
            if !body.expected_policy_fingerprint.is_empty()
                && fingerprint != body.expected_policy_fingerprint
            {
                return Err(preview_error(
                    IpcErrorCode::PreconditionFailed,
                    "connection preview unavailable or stale",
                ));
            }
            let current = match body.role {
                RouteRole::Primary => &policy.primary,
                RouteRole::Secondary => &policy.secondary,
            };
            let current = current.as_ref().ok_or_else(|| {
                preview_error(
                    IpcErrorCode::PreconditionFailed,
                    "connection is not assigned",
                )
            })?;
            if self
                .preview
                .policy
                .get_for_sid(ctx.caller_stored())
                .as_ref()
                != Some(&policy)
            {
                return Err(preview_error(
                    IpcErrorCode::PreconditionFailed,
                    "connection preview unavailable or stale",
                ));
            }
            CtlConnectionPreviewResponse {
                role: body.role,
                adapter_id: String::new(),
                current_adapter_id: Some(current.stable_id.clone()),
                policy_fingerprint: fingerprint,
                first_policy: None,
                requires_review: true,
            }
        } else {
            let mut preview_request = request.clone();
            preview_request.payload = serde_json::json!({
                "role": body.role,
                "adapter-id": body.adapter_id,
                "expected-policy-fingerprint": body.expected_policy_fingerprint,
            });
            let mut read_ctx = ctx.clone();
            read_ctx.client_profile = IpcClientProfile::CtlReadOnly;
            serde_json::from_value(self.preview.handle(&preview_request, &read_ctx)?).map_err(
                |_| preview_error(IpcErrorCode::Internal, "connection preview unavailable"),
            )?
        };
        // The confirmation always compares the exact policy shown in the
        // proposal, even when the caller did not already know its fingerprint.
        body.expected_policy_fingerprint = preview.policy_fingerprint.clone();
        let token = self.tokens.issue(
            IpcOperationName::CtlConnectionPropose,
            crate::ipc_handlers::mutation_token_store::StoredMutation::confirmation_of(
                serde_json::to_value(&body).map_err(|_| {
                    preview_error(IpcErrorCode::Internal, "connection proposal unavailable")
                })?,
                ctx.caller_stored(),
                ctx.caller_is_elevated,
            ),
            crate::boot_clock::BootInstant::now()
                + crate::ipc_handlers::mutation_token_store::DEFAULT_MUTATION_TOKEN_TTL,
        );
        serde_json::to_value(CtlConnectionProposeResponse {
            role: preview.role,
            adapter_id: preview.adapter_id,
            unbind: body.unbind,
            current_adapter_id: preview.current_adapter_id,
            policy_fingerprint: preview.policy_fingerprint,
            first_policy: preview.first_policy,
            confirmation_token: token,
            requires_review: preview.requires_review,
        })
        .map_err(|_| preview_error(IpcErrorCode::Internal, "connection proposal unavailable"))
    }
}

/// Confirmation is scoped to the caller and repeats the security and adapter
/// checks before asking the writer to compare and save under its storage lock.
pub struct CtlConnectionConfirmHandler {
    pub writer: Arc<dyn RoutePolicyWriter>,
    pub adapters: Arc<dyn AdaptersSnapshotProvider>,
    pub diagnostics: Arc<dyn DiagnosticsFacade>,
    pub tokens: Arc<crate::ipc_handlers::mutation_token_store::MutationTokenStore>,
    pub operations: Arc<crate::ipc_handlers::operation_status_store::OperationStatusStore>,
    pub apply_trigger: Option<Arc<dyn RoutePolicyApplyTrigger>>,
}

impl CtlConnectionConfirmHandler {
    fn check_security(&self, ctx: &IpcRequestContext) -> Result<(), IpcError> {
        let audience = DiagnosticsAudience::Principal(ctx.caller_stored().to_owned());
        let security = self.diagnostics.get_status(&audience).security_status;
        if !security.alerts_readable || !security.audit_chain_ok || security.active_alert_count != 0
        {
            return Err(preview_error(
                IpcErrorCode::PreconditionFailed,
                "security status requires review",
            ));
        }
        Ok(())
    }
}

impl CheckedIpcHandler for CtlConnectionConfirmHandler {
    type Checked = nrr_shared::ipc_payloads::CtlConnectionProposeRequest;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};
        if ctx.client_profile != IpcClientProfile::CtlConnectionWriter
            || ctx.caller_stored().is_empty()
            || request.payload != serde_json::json!({})
        {
            return Err(preview_error(
                IpcErrorCode::Forbidden,
                "identified automation caller and empty confirmation required",
            ));
        }
        self.check_security(ctx)?;
        let token = request.confirmation_token.as_deref().ok_or_else(|| {
            preview_error(
                IpcErrorCode::PreconditionFailed,
                "confirmation token required",
            )
        })?;
        let stored = self
            .tokens
            .consume_for(
                token,
                IpcOperationName::CtlConnectionPropose,
                ctx.caller_stored(),
                crate::boot_clock::BootInstant::now(),
            )
            .map_err(IpcError::from)?;
        serde_json::from_value(stored.payload)
            .map_err(|_| preview_error(IpcErrorCode::Internal, "connection proposal unavailable"))
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        use crate::ipc_handlers::operation_status_store::{owner_of, OperationError};
        use std::time::Instant;
        self.check_security(ctx)?;
        let body = checked.into_inner();
        let binding = if body.unbind {
            if !body.adapter_id.is_empty() {
                return Err(preview_error(
                    IpcErrorCode::MalformedRequest,
                    "invalid connection proposal",
                ));
            }
            None
        } else {
            let snapshot = self
                .adapters
                .adapters_snapshot_for(false, ctx.caller_stored());
            let mut candidates = snapshot
                .adapters
                .iter()
                .filter(|adapter| adapter.persistent_id == body.adapter_id);
            let binding = match candidates.next() {
                Some(adapter)
                    if adapter.usable
                        && candidates.next().is_none()
                        && matches!(
                            snapshot.data_source.as_str(),
                            "windows-live" | "linux-live"
                        ) =>
                {
                    nrr_shared::ipc_payloads::RouteBindingDto {
                        stable_id: adapter.persistent_id.clone(),
                        display_name: adapter.name.clone(),
                        user_confirmed: true,
                        known_stable_ids: Vec::new(),
                    }
                }
                _ => {
                    return Err(preview_error(
                        IpcErrorCode::PreconditionFailed,
                        "preview.adapter-unavailable",
                    ))
                }
            };
            Some(binding)
        };
        let operation_id = self.operations.enqueue_for(owner_of(ctx));
        let result = if let Some(binding) = binding {
            self.writer.assign_reviewed_connection(
                ctx.caller_stored(),
                body.role,
                &binding,
                &body.expected_policy_fingerprint,
            )
        } else {
            self.writer.unbind_reviewed_connection(
                ctx.caller_stored(),
                body.role,
                &body.expected_policy_fingerprint,
            )
        };
        match result {
            Ok(true) => {
                if let Some(trigger) = &self.apply_trigger {
                    trigger.on_policy_changed(ctx.caller_stored());
                }
                self.operations
                    .complete(&operation_id, serde_json::json!({}), Instant::now());
            }
            result => {
                let code = if matches!(result, Ok(false)) {
                    "connection-policy-stale"
                } else {
                    "connection-assignment-failed"
                };
                self.operations.fail(
                    &operation_id,
                    OperationError {
                        code: code.into(),
                        message: "connection assignment was not completed".into(),
                        args: Default::default(),
                    },
                    Instant::now(),
                );
            }
        }
        serde_json::to_value(nrr_shared::ipc_payloads::MutationConfirmResponse { operation_id })
            .map_err(|_| preview_error(IpcErrorCode::Internal, "connection assignment unavailable"))
    }
}

pub(crate) fn policy_fingerprint(policy: &RoutePolicyDto) -> Option<String> {
    // This field is calculated from the active rule book and is not stored in
    // the connection policy. Rule changes must not invalidate its revision.
    let mut stored = policy.clone();
    stored.doh_lockdown_effective = false;
    let bytes = serde_json::to_vec(&stored).ok()?;
    Some(format!("{:x}", Sha256::digest(bytes)))
}

pub(crate) fn absent_policy_fingerprint(
    first: &nrr_shared::ipc_payloads::FirstPolicyDto,
) -> Option<String> {
    let bytes = serde_json::to_vec(first).ok()?;
    let mut digest = Sha256::new();
    digest.update(b"nrr-ctl:absent-route-policy:v2\0");
    digest.update(bytes);
    Some(format!("{:x}", digest.finalize()))
}
fn preview_error(code: IpcErrorCode, message: &'static str) -> IpcError {
    IpcError {
        code,
        message: message.into(),
        diagnostics_id: None,
    }
}

impl IpcHandler for CtlConnectionPreviewHandler {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        if ctx.client_profile != IpcClientProfile::CtlReadOnly || ctx.caller_stored().is_empty() {
            return Err(preview_error(
                IpcErrorCode::Forbidden,
                "identified automation caller required",
            ));
        }
        let invalid = || {
            preview_error(
                IpcErrorCode::MalformedRequest,
                "invalid connection preview request",
            )
        };
        let unavailable = || {
            preview_error(
                IpcErrorCode::PreconditionFailed,
                "connection preview unavailable or stale",
            )
        };
        if !request.payload.is_object() {
            return Err(invalid());
        }
        let req: CtlConnectionPreviewRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| invalid())?;
        if req.adapter_id.is_empty()
            || req.adapter_id.len() > 512
            || req.adapter_id.chars().any(char::is_control)
            || req
                .expected_policy_fingerprint
                .as_ref()
                .is_some_and(|value| {
                    value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        {
            return Err(invalid());
        }
        let caller = ctx.caller_stored();
        let audience = DiagnosticsAudience::Principal(caller.to_owned());
        let security = self.diagnostics.get_status(&audience).security_status;
        if !security.alerts_readable || !security.audit_chain_ok || security.active_alert_count != 0
        {
            return Err(preview_error(
                IpcErrorCode::PreconditionFailed,
                "security status requires review",
            ));
        }
        let policy = self.policy.get_for_sid(caller);
        let (fingerprint, first_policy) = match policy.as_ref() {
            Some(policy) => (policy_fingerprint(policy).ok_or_else(unavailable)?, None),
            None if self.policy.policy_absent_for_sid(caller) == Some(true) => {
                let first = self.policy.first_policy().ok_or_else(unavailable)?;
                (
                    absent_policy_fingerprint(&first).ok_or_else(unavailable)?,
                    Some(first),
                )
            }
            None => return Err(unavailable()),
        };
        if req
            .expected_policy_fingerprint
            .as_ref()
            .is_some_and(|value| value != &fingerprint)
        {
            return Err(unavailable());
        }
        let snapshot = self.adapters.adapters_snapshot_for(false, caller);
        if !matches!(snapshot.data_source.as_str(), "windows-live" | "linux-live") {
            return Err(unavailable());
        }
        let mut candidates = snapshot
            .adapters
            .iter()
            .filter(|adapter| adapter.persistent_id == req.adapter_id);
        if !candidates.next().is_some_and(|adapter| adapter.usable) || candidates.next().is_some() {
            return Err(preview_error(
                IpcErrorCode::PreconditionFailed,
                "preview.adapter-unavailable",
            ));
        }
        let (current, other) = match (req.role, policy.as_ref()) {
            (RouteRole::Primary, Some(policy)) => {
                (policy.primary.as_ref(), policy.secondary.as_ref())
            }
            (RouteRole::Secondary, Some(policy)) => {
                (policy.secondary.as_ref(), policy.primary.as_ref())
            }
            (_, None) => (None, None),
        };
        if other.is_some_and(|binding| {
            binding.stable_id.eq_ignore_ascii_case(&req.adapter_id)
                || binding
                    .known_stable_ids
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case(&req.adapter_id))
        }) {
            return Err(preview_error(
                IpcErrorCode::PreconditionFailed,
                "adapter is already assigned to the other role",
            ));
        }
        let unchanged = match policy.as_ref() {
            Some(policy) => self.policy.get_for_sid(caller).as_ref() == Some(policy),
            None => {
                self.policy.policy_absent_for_sid(caller) == Some(true)
                    && self.policy.first_policy() == first_policy
            }
        };
        if !unchanged {
            return Err(unavailable());
        }
        serde_json::to_value(CtlConnectionPreviewResponse {
            role: req.role,
            adapter_id: req.adapter_id,
            current_adapter_id: current.map(|binding| binding.stable_id.clone()),
            policy_fingerprint: fingerprint,
            first_policy,
            requires_review: true,
        })
        .map_err(|_| preview_error(IpcErrorCode::Internal, "connection preview unavailable"))
    }
}

pub struct RoutePolicyUpdateHandler {
    writer: Arc<dyn RoutePolicyWriter>,
    /// Fired after a successful write so a routing-active caller's WFP
    /// filters recompile immediately. `None` (no orchestrator / WFP
    /// unavailable) ⇒ persist-only.
    apply_trigger: Option<Arc<dyn RoutePolicyApplyTrigger>>,
    /// Held across "read the stored row, lay the request over it, write": the
    /// mutation queue admits several at once, and two partial updates racing
    /// here would each write over the other's field.
    write_gate: Mutex<()>,
}

impl RoutePolicyUpdateHandler {
    pub fn new(
        writer: Arc<dyn RoutePolicyWriter>,
        apply_trigger: Option<Arc<dyn RoutePolicyApplyTrigger>>,
    ) -> Self {
        Self {
            writer,
            apply_trigger,
            write_gate: Mutex::new(()),
        }
    }
}

impl CheckedIpcHandler for RoutePolicyUpdateHandler {
    /// The request with any `apply-only` fields laid over the stored row.
    type Checked = RoutePolicyUpdateRequest;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        if ctx.caller_stored().is_empty() {
            return Err(IpcError {
                code: IpcErrorCode::Internal,
                message:
                    "caller SID unavailable; transport must populate IpcRequestContext.caller_stored()"
                        .into(),
                diagnostics_id: None,
            });
        }

        let payload = apply_only_over_stored(request.payload.clone(), || {
            self.writer.stored_for_sid(ctx.caller_stored())
        })?;
        let req: RoutePolicyUpdateRequest =
            serde_json::from_value(payload).map_err(|e| malformed(format!("{e}")))?;

        // The placeholder rows a GUI shows when no live enumeration arrived name
        // no adapter of this machine. Refused here rather than in the GUI: a
        // stored binding to one produces an apply that silently changes nothing,
        // and the check belongs where every client passes.
        if let Some(stable_id) =
            placeholder_binding(&req, || self.writer.stored_for_sid(ctx.caller_stored()))
        {
            return Err(map_write_error(RoutePolicyWriteError::PlaceholderAdapter {
                stable_id,
            }));
        }

        if sites_under_additional_route(&req) {
            return Err(map_write_error(RoutePolicyWriteError::SitesNeedsMainRoute));
        }

        if !nrr_shared::ipc_payloads::is_valid_kill_switch_protocols(req.kill_switch_protocols) {
            return Err(map_write_error(
                RoutePolicyWriteError::InvalidKillSwitchProtocols {
                    bits: req.kill_switch_protocols,
                },
            ));
        }
        Ok(req)
    }

    fn execute(
        &self,
        req: Prechecked<Self::Checked>,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let _gate = self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Laid over the row as it is now, not as the precheck saw it.
        let req = match request.payload.get("apply-only") {
            Some(list) if list.as_array().is_some_and(|l| !l.is_empty()) => {
                let merged = apply_only_over_stored(request.payload.clone(), || {
                    self.writer.stored_for_sid(ctx.caller_stored())
                })?;
                let merged: RoutePolicyUpdateRequest =
                    serde_json::from_value(merged).map_err(|e| malformed(format!("{e}")))?;
                // The row may have changed since the precheck merged over it.
                if sites_under_additional_route(&merged) {
                    return Err(map_write_error(RoutePolicyWriteError::SitesNeedsMainRoute));
                }
                merged
            }
            _ => req.into_inner(),
        };
        match self.writer.update_for_sid(ctx.caller_stored(), &req) {
            Ok(dto) => {
                // The policy is durably written; trigger a mid-session WFP
                // recompile for this SID (no-op when it isn't routing-active,
                // or when no orchestrator is wired). Best-effort: errors are
                // logged inside the trigger, never surfaced — the write
                // already succeeded.
                if let Some(trigger) = self.apply_trigger.as_ref() {
                    trigger.on_policy_changed(ctx.caller_stored());
                }
                serde_json::to_value(dto).map_err(|e| IpcError {
                    code: IpcErrorCode::Internal,
                    message: format!("route.policy.update response serialisation failed: {e}"),
                    diagnostics_id: None,
                })
            }
            Err(e) => Err(map_write_error(e)),
        }
    }
}

fn malformed(detail: String) -> IpcError {
    IpcError {
        code: IpcErrorCode::MalformedRequest,
        message: format!("route.policy.update payload invalid: {detail}"),
        diagnostics_id: None,
    }
}

/// Most unknown keys a refusal names, and the longest spelling of each: the
/// keys come from the peer.
const NAMED_UNKNOWN_KEYS: usize = 8;
const NAMED_KEY_CHARS: usize = 64;

/// A key this build does not know is refused before anything is merged: the
/// merge below takes only the named fields, so an unknown one would otherwise
/// vanish and the rest of the request apply as if it had said nothing.
fn refuse_unknown_keys(payload: &serde_json::Value) -> Result<(), IpcError> {
    let Some(fields) = payload.as_object() else {
        return Ok(());
    };
    let unknown = nrr_shared::wire_fields::unknown_wire_keys::<RoutePolicyUpdateRequest>(fields);
    if unknown.is_empty() {
        return Ok(());
    }
    let named: Vec<String> = unknown
        .iter()
        .take(NAMED_UNKNOWN_KEYS)
        .map(|key| key.chars().take(NAMED_KEY_CHARS).collect())
        .collect();
    Err(malformed(format!(
        "fields this service does not know: {}; the client and the service are from different \
         builds",
        named.join(", ")
    )))
}

/// An `apply-only` request laid over the stored row: the named fields from the
/// request, the rest as stored, provenance from the request. With nothing
/// stored yet the request writes whole, as one without the list does.
fn apply_only_over_stored(
    payload: serde_json::Value,
    stored: impl FnOnce() -> Option<nrr_shared::ipc_payloads::RoutePolicyDto>,
) -> Result<serde_json::Value, IpcError> {
    refuse_unknown_keys(&payload)?;
    let only: Vec<String> = match payload.get("apply-only") {
        None => return Ok(payload),
        Some(list) => serde_json::from_value(list.clone())
            .map_err(|e| malformed(format!("apply-only: {e}")))?,
    };
    if only.is_empty() {
        return Ok(payload);
    }
    // A slot may be named while absent: that is how a request unbinds it.
    if let Some(unknown) = only.iter().find(|name| {
        payload.get(name.as_str()).is_none() && !matches!(name.as_str(), "primary" | "secondary")
    }) {
        return Err(malformed(format!(
            "apply-only names `{unknown}`, which the request lacks"
        )));
    }
    let Some(stored) = stored() else {
        return Ok(payload);
    };
    let serde_json::Value::Object(mut base) =
        serde_json::to_value(stored).map_err(|e| malformed(format!("stored policy: {e}")))?
    else {
        return Ok(payload);
    };
    for key in nrr_shared::ipc_payloads::ROUTE_POLICY_SNAPSHOT_ONLY_KEYS {
        base.remove(key);
    }
    for name in only.iter().map(String::as_str).chain(["binding-source"]) {
        match payload.get(name) {
            Some(value) => base.insert(name.to_owned(), value.clone()),
            None => base.remove(name),
        };
    }
    Ok(serde_json::Value::Object(base))
}

/// `sites` would mean `everything` there; no client offers it, so a request
/// carrying it is refused rather than silently widened.
fn sites_under_additional_route(req: &RoutePolicyUpdateRequest) -> bool {
    use nrr_shared::ipc_payloads::{BehaviorModeDto, LeakProtectionDto};
    req.leak_protection == LeakProtectionDto::Sites
        && req.mode == BehaviorModeDto::PreferSecondaryWhenAvailable
}

/// The first slot `req` binds to a placeholder adapter it does not already
/// hold. One stored before the refusal existed stays until rebound: refusing
/// it would refuse every other setting the same write carries.
fn placeholder_binding(
    req: &RoutePolicyUpdateRequest,
    stored: impl FnOnce() -> Option<nrr_shared::ipc_payloads::RoutePolicyDto>,
) -> Option<String> {
    let requested = [&req.primary, &req.secondary].map(|slot| {
        slot.as_ref()
            .map(|b| b.stable_id.clone())
            .filter(|id| nrr_platform_api::interface_rows::is_preview_persistent_id(id))
    });
    if requested.iter().all(Option::is_none) {
        return None;
    }
    let held = stored()
        .map(|s| [s.primary, s.secondary].map(|slot| slot.map(|b| b.stable_id)))
        .unwrap_or_default();
    requested
        .into_iter()
        .zip(held)
        .find_map(|(asked, held)| asked.filter(|id| held.as_ref() != Some(id)))
}

fn map_write_error(err: RoutePolicyWriteError) -> IpcError {
    match err {
        RoutePolicyWriteError::EmptySid => IpcError {
            code: IpcErrorCode::Internal,
            message: err.to_string(),
            diagnostics_id: None,
        },
        RoutePolicyWriteError::UnknownAdapter { .. }
        | RoutePolicyWriteError::PlaceholderAdapter { .. }
        | RoutePolicyWriteError::PrimaryEqualsSecondary
        | RoutePolicyWriteError::SitesNeedsMainRoute
        | RoutePolicyWriteError::InvalidNetworkDomain
        | RoutePolicyWriteError::InvalidKillSwitchProtocols { .. } => IpcError {
            code: IpcErrorCode::PreconditionFailed,
            message: err.to_string(),
            diagnostics_id: None,
        },
        RoutePolicyWriteError::Storage(_) => IpcError {
            code: IpcErrorCode::Internal,
            message: err.to_string(),
            diagnostics_id: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcHandler, IpcOperationClass, IPC_PROTOCOL_VERSION};
    use crate::ipc_handlers::payloads::{
        BehaviorModeDto, BindingSourceDto, LeakProtectionDto, RouteBindingDto, RoutePolicyDto,
    };
    use crate::ipc_handlers::providers::{PLACEHOLDER_ADAPTER_CODE, SITES_NEEDS_MAIN_ROUTE_CODE};
    use nrr_shared::ipc::{IpcClientProfile, IpcOperationName};
    use std::sync::Mutex;

    struct ScriptedWriter {
        outcome: Mutex<Result<RoutePolicyDto, RoutePolicyWriteError>>,
        seen_sid: Mutex<Option<String>>,
    }
    impl RoutePolicyWriter for ScriptedWriter {
        fn update_for_sid(
            &self,
            sid: &str,
            _req: &RoutePolicyUpdateRequest,
        ) -> Result<RoutePolicyDto, RoutePolicyWriteError> {
            *self.seen_sid.lock().unwrap() = Some(sid.to_string());
            self.outcome.lock().unwrap().clone()
        }
    }

    fn ctx(sid: &str) -> IpcRequestContext {
        IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: crate::UserPrincipal::from_windows_sid(sid).ok(),
            caller_pid: None,
        }
    }

    fn req(payload: serde_json::Value) -> IpcRequestEnvelope {
        IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "r-1".into(),
            correlation_id: None,
            operation: IpcOperationName::RoutePolicyUpdate,
            operation_class: IpcOperationClass::UserScopedConfiguration,
            confirmation_token: None,
            payload,
        }
    }

    fn sample_dto() -> RoutePolicyDto {
        RoutePolicyDto {
            primary: Some(RouteBindingDto {
                stable_id: "Wi-Fi".into(),
                display_name: "Wi-Fi".into(),
                user_confirmed: true,
                known_stable_ids: Vec::new(),
            }),
            secondary: None,
            mode: BehaviorModeDto::PreferPrimary,
            leak_protection: LeakProtectionDto::Off,
            kill_switch_protocols: 0x7F,
            allow_dns_over_primary: false,
            include_subdomains: false,
            shared_ip_policy: "majority-of-ip".into(),
            resolve_hosts_bypass: true,
            secondary_link_provider_apps: Vec::new(),
            doh_lockdown_enabled: false,
            doh_lockdown_scope: "leak-protection-only".into(),
            doh_lockdown_auto: true,
            doh_lockdown_effective: false,
            browser_history_auto_seed: false,
            kill_switch_strict_shared_ips: false,
            auto_rules_mode: "suggest".to_string(),
            auto_rules_eager_delivery_names: false,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: BindingSourceDto::UserAssigned,
        }
    }

    fn default_first_policy() -> nrr_shared::ipc_payloads::FirstPolicyDto {
        nrr_shared::ipc_payloads::FirstPolicyDto {
            mode: BehaviorModeDto::PreferPrimary,
            leak_protection_at_least: LeakProtectionDto::Off,
        }
    }

    #[test]
    fn changing_derived_doh_state_does_not_change_connection_policy_fingerprint() {
        let before = sample_dto();
        let mut after = before.clone();
        after.doh_lockdown_effective = !before.doh_lockdown_effective;
        assert_eq!(policy_fingerprint(&before), policy_fingerprint(&after));
    }

    #[test]
    fn first_connection_preview_changes_if_installed_protection_changes() {
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        use nrr_shared::ipc_payloads::{AdapterEntry, FirstPolicyDto};
        let adapters = Arc::new(FakeAdapters::with_one(AdapterEntry {
            persistent_id: "lab-adapter".into(),
            adapter_name: "lab-adapter".into(),
            ipv6_if_index: 1,
            physical_address: None,
            name: "lab".into(),
            interface_description: String::new(),
            interface_type: "ethernet".into(),
            oper_status: "up".into(),
            usable: true,
        }));
        let make_handler = |floor| CtlConnectionPreviewHandler {
            policy: Arc::new(FakeRoutePolicy {
                stored: Mutex::new(None),
                first: Some(FirstPolicyDto {
                    mode: BehaviorModeDto::PreferPrimary,
                    leak_protection_at_least: floor,
                }),
            }),
            adapters: adapters.clone(),
            diagnostics: Arc::new(FakeDiagnostics::healthy()),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let request = req(serde_json::json!({"role":"primary", "adapter-id":"lab-adapter"}));
        let off = make_handler(LeakProtectionDto::Off)
            .handle(&request, &caller)
            .expect("first preview");
        let on = make_handler(LeakProtectionDto::Everything)
            .handle(&request, &caller)
            .expect("second preview");
        assert_ne!(off["policy-fingerprint"], on["policy-fingerprint"]);
    }

    #[test]
    fn connection_unbind_proposal_keeps_policy_until_confirmation() {
        use crate::ipc_handlers::mutation_token_store::MutationTokenStore;
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        let original = sample_dto();
        let policy = Arc::new(FakeRoutePolicy {
            stored: Mutex::new(Some(original.clone())),
            first: None,
        });
        let proposal = CtlConnectionProposeHandler {
            preview: CtlConnectionPreviewHandler {
                policy: policy.clone(),
                adapters: Arc::new(FakeAdapters::empty()),
                diagnostics: Arc::new(FakeDiagnostics::healthy()),
            },
            tokens: Arc::new(MutationTokenStore::new()),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let reply = proposal.handle(&req(serde_json::json!({
            "role": "primary", "adapter-id": "", "unbind": true,
            "expected-policy-fingerprint": policy_fingerprint(&original).expect("fingerprint"),
        })), &caller).expect("review unbinding");
        assert_eq!(reply["current-adapter-id"], "Wi-Fi");
        assert!(reply["confirmation-token"].as_str().is_some());
        assert_eq!(*policy.stored.lock().expect("policy"), Some(original));
    }

    #[test]
    fn connection_unbind_can_review_disconnected_adapter_without_prior_fingerprint() {
        use crate::ipc_handlers::mutation_token_store::MutationTokenStore;
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        let original = sample_dto();
        let policy = Arc::new(FakeRoutePolicy {
            stored: Mutex::new(Some(original.clone())),
            first: None,
        });
        let tokens = Arc::new(MutationTokenStore::new());
        let proposal = CtlConnectionProposeHandler {
            preview: CtlConnectionPreviewHandler {
                policy,
                adapters: Arc::new(FakeAdapters::empty()),
                diagnostics: Arc::new(FakeDiagnostics::healthy()),
            },
            tokens: tokens.clone(),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let reply = proposal
            .handle(
                &req(
                    serde_json::json!({"role":"primary", "adapter-id":"", "unbind":true,
            "expected-policy-fingerprint":""}),
                ),
                &caller,
            )
            .expect("review offline adapter");
        assert_eq!(reply["current-adapter-id"], "Wi-Fi");
        assert_eq!(
            reply["policy-fingerprint"],
            policy_fingerprint(&original).expect("fingerprint")
        );
        let token = reply["confirmation-token"].as_str().expect("token");
        let stored = tokens
            .consume_for(
                token,
                IpcOperationName::CtlConnectionPropose,
                caller.caller_stored(),
                crate::boot_clock::BootInstant::now(),
            )
            .expect("scoped token");
        assert_eq!(
            stored.payload["expected-policy-fingerprint"],
            reply["policy-fingerprint"]
        );
    }

    #[test]
    fn connection_unbind_refuses_untrusted_audit_before_proposal_and_confirmation() {
        use crate::ipc_handlers::mutation_token_store::MutationTokenStore;
        use crate::ipc_handlers::operation_status_store::OperationStatusStore;
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        let original = sample_dto();
        let policy = Arc::new(FakeRoutePolicy {
            stored: Mutex::new(Some(original.clone())),
            first: None,
        });
        let diagnostics = Arc::new(FakeDiagnostics::healthy());
        let adapters = Arc::new(FakeAdapters::empty());
        let tokens = Arc::new(MutationTokenStore::new());
        let proposal = CtlConnectionProposeHandler {
            preview: CtlConnectionPreviewHandler {
                policy: policy.clone(),
                adapters: adapters.clone(),
                diagnostics: diagnostics.clone(),
            },
            tokens: tokens.clone(),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let request = req(
            serde_json::json!({"role":"primary", "adapter-id":"", "unbind":true,
            "expected-policy-fingerprint":policy_fingerprint(&original).expect("fingerprint")}),
        );
        diagnostics
            .status
            .lock()
            .expect("status")
            .security_status
            .audit_chain_ok = false;
        assert_eq!(
            proposal
                .handle(&request, &caller)
                .expect_err("untrusted audit")
                .code,
            IpcErrorCode::PreconditionFailed
        );
        diagnostics
            .status
            .lock()
            .expect("status")
            .security_status
            .audit_chain_ok = true;
        let reviewed = proposal.handle(&request, &caller).expect("review");
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(original.clone())),
            seen_sid: Mutex::new(None),
        });
        let confirm = CtlConnectionConfirmHandler {
            writer: writer.clone(),
            adapters,
            diagnostics: diagnostics.clone(),
            tokens,
            operations: Arc::new(OperationStatusStore::new()),
            apply_trigger: None,
        };
        diagnostics
            .status
            .lock()
            .expect("status")
            .security_status
            .active_alert_count = 1;
        caller.client_profile = IpcClientProfile::CtlConnectionWriter;
        let mut request = req(serde_json::json!({}));
        request.confirmation_token = Some(
            reviewed["confirmation-token"]
                .as_str()
                .expect("token")
                .into(),
        );
        request.operation = IpcOperationName::CtlConnectionConfirm;
        request.operation_class = IpcOperationClass::UserScopedMutation;
        assert_eq!(
            confirm
                .handle(&request, &caller)
                .expect_err("new integrity alert")
                .code,
            IpcErrorCode::PreconditionFailed
        );
        assert!(writer.seen_sid.lock().expect("writer").is_none());
        assert_eq!(*policy.stored.lock().expect("policy"), Some(original));
    }

    #[test]
    fn connection_confirmation_rejects_another_user_and_does_not_write() {
        use crate::ipc_handlers::mutation_token_store::MutationTokenStore;
        use crate::ipc_handlers::operation_status_store::OperationStatusStore;
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        use nrr_shared::ipc_payloads::AdapterEntry;
        let tokens = Arc::new(MutationTokenStore::new());
        let adapters = Arc::new(FakeAdapters::with_one(AdapterEntry {
            persistent_id: "lab-adapter".into(),
            adapter_name: "lab-adapter".into(),
            ipv6_if_index: 1,
            physical_address: None,
            name: "lab".into(),
            interface_description: String::new(),
            interface_type: "ethernet".into(),
            oper_status: "up".into(),
            usable: true,
        }));
        let diagnostics = Arc::new(FakeDiagnostics::healthy());
        let policy = Arc::new(FakeRoutePolicy {
            stored: Mutex::new(None),
            first: Some(default_first_policy()),
        });
        let proposal = CtlConnectionProposeHandler {
            preview: CtlConnectionPreviewHandler {
                policy: policy.clone(),
                adapters: adapters.clone(),
                diagnostics: diagnostics.clone(),
            },
            tokens: tokens.clone(),
        };
        let mut alice = ctx("S-1-5-21-1-2-3-1000");
        alice.client_profile = IpcClientProfile::CtlReadOnly;
        let response = proposal.handle(&req(serde_json::json!({
            "role":"primary", "adapter-id":"lab-adapter",
            "expected-policy-fingerprint":absent_policy_fingerprint(&default_first_policy()).expect("fingerprint"),
        })), &alice).expect("proposal");
        let token = response["confirmation-token"].as_str().expect("token");
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let confirm = CtlConnectionConfirmHandler {
            writer: writer.clone(),
            adapters,
            diagnostics,
            tokens,
            operations: Arc::new(OperationStatusStore::new()),
            apply_trigger: None,
        };
        let mut bob = ctx("S-1-5-21-1-2-3-1001");
        bob.client_profile = IpcClientProfile::CtlConnectionWriter;
        let mut request = req(serde_json::json!({}));
        request.confirmation_token = Some(token.into());
        request.operation = IpcOperationName::CtlConnectionConfirm;
        request.operation_class = IpcOperationClass::UserScopedMutation;
        let error = confirm
            .handle(&request, &bob)
            .expect_err("other user must fail");
        assert_eq!(error.code, IpcErrorCode::ConfirmationUnknown);
        assert!(writer.seen_sid.lock().unwrap().is_none());
        assert!(policy.stored.lock().unwrap().is_none());
    }

    #[test]
    fn connection_confirmation_changes_only_the_reviewed_role_once() {
        use crate::ipc_handlers::mutation_token_store::MutationTokenStore;
        use crate::ipc_handlers::operation_status_store::OperationStatusStore;
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics};
        use crate::production_handlers_misc::{
            ProductionRoutePolicyProvider, ProductionRoutePolicyWriter,
        };
        use nrr_shared::ipc_payloads::AdapterEntry;
        use nrr_storage::repository::MigrationRunner;
        use nrr_storage::route_bindings::RouteBindingsRepository;
        let runner = nrr_storage::migration::SqliteMigrationRunner::for_state_db(
            rusqlite::Connection::open_in_memory().expect("database"),
        );
        runner.run_pending_migrations().expect("migrations");
        let conn = Arc::new(Mutex::new(runner.into_connection()));
        let policy = Arc::new(ProductionRoutePolicyProvider::new(conn.clone()));
        let writer = Arc::new(ProductionRoutePolicyWriter::new(conn.clone()));
        let adapters = Arc::new(FakeAdapters::with_one(AdapterEntry {
            persistent_id: "lab-adapter".into(),
            adapter_name: "lab-adapter".into(),
            ipv6_if_index: 1,
            physical_address: None,
            name: "lab".into(),
            interface_description: String::new(),
            interface_type: "ethernet".into(),
            oper_status: "up".into(),
            usable: true,
        }));
        let tokens = Arc::new(MutationTokenStore::new());
        let diagnostics = Arc::new(FakeDiagnostics::healthy());
        let proposal = CtlConnectionProposeHandler {
            preview: CtlConnectionPreviewHandler {
                policy: policy.clone(),
                adapters: adapters.clone(),
                diagnostics: diagnostics.clone(),
            },
            tokens: tokens.clone(),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let response = proposal.handle(&req(serde_json::json!({
            "role":"primary", "adapter-id":"lab-adapter",
            "expected-policy-fingerprint":absent_policy_fingerprint(&policy.first_policy().expect("first policy")).expect("fingerprint"),
        })), &caller).expect("proposal");
        let token = response["confirmation-token"].as_str().expect("token");
        let operations = Arc::new(OperationStatusStore::new());
        let confirm = CtlConnectionConfirmHandler {
            writer,
            adapters,
            diagnostics,
            tokens,
            operations: operations.clone(),
            apply_trigger: None,
        };
        caller.client_profile = IpcClientProfile::CtlConnectionWriter;
        let mut request = req(serde_json::json!({}));
        request.confirmation_token = Some(token.into());
        request.operation = IpcOperationName::CtlConnectionConfirm;
        request.operation_class = IpcOperationClass::UserScopedMutation;
        let response = confirm.handle(&request, &caller).expect("confirm");
        let op = response["operation-id"].as_str().expect("operation id");
        assert_eq!(
            operations.get(op).expect("status").state,
            crate::ipc_handlers::operation_status_store::OperationState::Completed
        );
        let saved = RouteBindingsRepository::new(&conn.lock().expect("connection"))
            .load_for_sid(caller.caller_stored())
            .expect("stored policy");
        assert_eq!(saved.primary.expect("primary").stable_id, "lab-adapter");
        assert!(saved.secondary.is_none());
        assert_eq!(
            confirm.handle(&request, &caller).expect_err("replay").code,
            IpcErrorCode::ConfirmationUnknown
        );
    }
    #[test]
    fn automation_can_preview_first_connection_without_changing_policy() {
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        use nrr_shared::ipc_payloads::AdapterEntry;
        let policy = Arc::new(FakeRoutePolicy {
            stored: Mutex::new(None),
            first: Some(default_first_policy()),
        });
        let handler = CtlConnectionPreviewHandler {
            policy: policy.clone(),
            adapters: Arc::new(FakeAdapters::with_one(AdapterEntry {
                persistent_id: "lab-adapter".into(),
                adapter_name: "lab-adapter".into(),
                ipv6_if_index: 1,
                physical_address: None,
                name: "lab".into(),
                interface_description: String::new(),
                interface_type: "ethernet".into(),
                oper_status: "up".into(),
                usable: true,
            })),
            diagnostics: Arc::new(FakeDiagnostics::healthy()),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let mut request = req(serde_json::json!({"role":"primary", "adapter-id":"lab-adapter"}));
        request.operation = IpcOperationName::CtlConnectionPreview;
        let response = handler.handle(&request, &caller).expect("first preview");
        assert_eq!(response["current-adapter-id"], serde_json::Value::Null);
        assert_eq!(response["requires-review"], true);
        assert!(policy.stored.lock().expect("policy").is_none());
        request.payload["expected-policy-fingerprint"] = response["policy-fingerprint"].clone();
        *policy.stored.lock().expect("policy") = Some(sample_dto());
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("policy was created")
                .code,
            IpcErrorCode::PreconditionFailed
        );
    }

    #[test]
    fn automation_refuses_first_preview_if_policy_presence_cannot_be_read() {
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics};
        struct UnreadablePolicy;
        impl RoutePolicyProvider for UnreadablePolicy {
            fn get_for_sid(&self, _sid: &str) -> Option<RoutePolicyDto> {
                None
            }
        }
        let handler = CtlConnectionPreviewHandler {
            policy: Arc::new(UnreadablePolicy),
            adapters: Arc::new(FakeAdapters::empty()),
            diagnostics: Arc::new(FakeDiagnostics::healthy()),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let mut request = req(serde_json::json!({"role":"primary", "adapter-id":"lab-adapter"}));
        request.operation = IpcOperationName::CtlConnectionPreview;
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("unreadable policy")
                .code,
            IpcErrorCode::PreconditionFailed
        );
    }

    #[test]
    fn automation_connection_preview_has_no_write_path_and_rejects_stale_policy() {
        use crate::ipc_handlers::test_fakes::{FakeAdapters, FakeDiagnostics, FakeRoutePolicy};
        use nrr_shared::ipc_payloads::AdapterEntry;
        let policy = Arc::new(FakeRoutePolicy {
            stored: Mutex::new(Some(sample_dto())),
            first: None,
        });
        let adapters = Arc::new(FakeAdapters::with_one(AdapterEntry {
            persistent_id: "lab-adapter".into(),
            adapter_name: "lab-adapter".into(),
            ipv6_if_index: 1,
            physical_address: None,
            name: "lab".into(),
            interface_description: String::new(),
            interface_type: "ethernet".into(),
            oper_status: "up".into(),
            usable: true,
        }));
        let handler = CtlConnectionPreviewHandler {
            policy: policy.clone(),
            adapters: adapters.clone(),
            diagnostics: Arc::new(FakeDiagnostics::healthy()),
        };
        let mut caller = ctx("S-1-5-21-1-2-3-1000");
        caller.client_profile = IpcClientProfile::CtlReadOnly;
        let mut request = req(serde_json::json!({"role":"secondary", "adapter-id":"lab-adapter"}));
        request.operation = nrr_shared::ipc::IpcOperationName::CtlConnectionPreview;
        let original = policy.stored.lock().expect("policy").clone();
        let response = handler.handle(&request, &caller).expect("preview");
        assert_eq!(response["requires-review"], true);
        assert_eq!(response["adapter-id"], "lab-adapter");
        assert!(response.get("confirmation-token").is_none());
        assert_eq!(*policy.stored.lock().expect("policy"), original);
        request.payload["expected-policy-fingerprint"] = serde_json::json!("0".repeat(64));
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("stale preview")
                .code,
            IpcErrorCode::PreconditionFailed
        );
        request.payload = serde_json::json!({"role":"secondary", "adapter-id":"missing-adapter"});
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("missing adapter")
                .message,
            "preview.adapter-unavailable",
            "an unavailable adapter must be distinguishable without exposing its identity"
        );
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("missing adapter")
                .code,
            IpcErrorCode::PreconditionFailed
        );
        let mut conflicting = sample_dto();
        conflicting.primary.as_mut().expect("primary").stable_id = "lab-adapter".into();
        *policy.stored.lock().expect("policy") = Some(conflicting);
        request.payload = serde_json::json!({"role":"secondary", "adapter-id":"lab-adapter"});
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("other role")
                .code,
            IpcErrorCode::PreconditionFailed
        );
        *policy.stored.lock().expect("policy") = original.clone();
        request.payload = serde_json::json!({"role":"secondary", "adapter-id":"lab-adapter", "leak-protection":"off"});
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("unexpected field")
                .code,
            IpcErrorCode::MalformedRequest
        );
        caller.caller_principal = None;
        assert_eq!(
            handler
                .handle(&request, &caller)
                .expect_err("unknown owner")
                .code,
            IpcErrorCode::Forbidden
        );
        assert_eq!(*policy.stored.lock().expect("policy"), original);
    }

    /// `dto` as a client echoes it back: the snapshot-only keys dropped.
    fn request_json(dto: &RoutePolicyDto) -> serde_json::Value {
        let mut value = serde_json::to_value(dto).expect("dto");
        for key in nrr_shared::ipc_payloads::ROUTE_POLICY_SNAPSHOT_ONLY_KEYS {
            value.as_object_mut().expect("object").remove(key);
        }
        value
    }

    #[test]
    fn empty_sid_is_internal_error_before_writer_is_called() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer.clone() as Arc<dyn RoutePolicyWriter>, None);
        let payload = serde_json::to_value(RoutePolicyUpdateRequest {
            primary: None,
            secondary: None,
            mode: BehaviorModeDto::PreferPrimary,
            leak_protection: LeakProtectionDto::Off,
            kill_switch_protocols: 0x7F,
            allow_dns_over_primary: false,
            include_subdomains: false,
            shared_ip_policy: "majority-of-ip".into(),
            resolve_hosts_bypass: true,
            doh_lockdown_enabled: false,
            doh_lockdown_scope: "leak-protection-only".into(),
            doh_lockdown_auto: true,
            browser_history_auto_seed: false,
            kill_switch_strict_shared_ips: false,
            auto_rules_mode: "suggest".to_string(),
            auto_rules_eager_delivery_names: false,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: BindingSourceDto::UserAssigned,
            apply_only: Vec::new(),
        })
        .unwrap();
        let err = h.handle(&req(payload), &ctx("")).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Internal);
        assert!(err.message.contains("SID unavailable"));
        assert!(writer.seen_sid.lock().unwrap().is_none());
    }

    #[test]
    fn malformed_payload_is_malformed_request() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer as Arc<dyn RoutePolicyWriter>, None);
        let err = h
            .handle(&req(serde_json::json!({"garbage": 1})), &ctx("S"))
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::MalformedRequest);
    }

    /// The payload a GUI sends to bind `stable_id` as primary. Built from the
    /// sample policy so a field added to the request cannot quietly go missing
    /// here.
    fn bind_primary_payload(stable_id: &str) -> serde_json::Value {
        let mut payload = request_json(&sample_dto());
        payload["primary"]["stable-id"] = serde_json::Value::String(stable_id.to_string());
        payload
    }

    #[test]
    fn a_placeholder_adapter_is_refused_before_the_writer_is_called() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer.clone() as Arc<dyn RoutePolicyWriter>, None);
        let placeholder = nrr_platform_api::interface_rows::PREVIEW_WIFI_PERSISTENT_ID;
        let err = h
            .handle(&req(bind_primary_payload(placeholder)), &ctx("S-1-5-21-1"))
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PreconditionFailed);
        assert!(err.message.contains(placeholder), "{}", err.message);
        assert!(
            writer.seen_sid.lock().unwrap().is_none(),
            "a binding that names no adapter of this machine must not reach storage"
        );
    }

    /// Leak protection is switched off by choosing `off`; a mask with no
    /// protocol left would read as on while blocking nothing.
    #[test]
    fn a_protocol_mask_that_selects_nothing_is_refused_before_the_writer() {
        for bits in [0u16, 0x80] {
            let writer = Arc::new(ScriptedWriter {
                outcome: Mutex::new(Ok(sample_dto())),
                seen_sid: Mutex::new(None),
            });
            let h =
                RoutePolicyUpdateHandler::new(writer.clone() as Arc<dyn RoutePolicyWriter>, None);
            let mut payload = bind_primary_payload("Wi-Fi");
            payload["kill-switch-protocols"] = bits.into();
            let err = h
                .handle(&req(payload), &ctx("S-1-5-21-1"))
                .expect_err("an empty mask is refused");
            assert_eq!(err.code, IpcErrorCode::PreconditionFailed, "{bits:#x}");
            assert!(writer.seen_sid.lock().unwrap().is_none(), "{bits:#x}");
        }
    }

    /// The opt-in that sends a request through the tunnel takes a boolean and
    /// nothing that merely looks like one.
    #[test]
    fn the_external_address_check_is_validated_before_the_writer() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer.clone() as Arc<dyn RoutePolicyWriter>, None);
        let mut payload = bind_primary_payload("Wi-Fi");
        payload["external-address-auto-check"] = serde_json::json!("yes");
        let err = h
            .handle(&req(payload), &ctx("S-1-5-21-1"))
            .expect_err("a string is not a choice");
        assert_eq!(err.code, IpcErrorCode::MalformedRequest);
        assert!(writer.seen_sid.lock().unwrap().is_none());

        let mut on = request_json(&sample_dto());
        on["external-address-auto-check"] = serde_json::json!(true);
        on["apply-only"] = serde_json::json!(["external-address-auto-check"]);
        on["binding-source"] = serde_json::json!("user-assigned");
        let mut stored = sample_dto();
        stored.leak_protection = LeakProtectionDto::Everything;
        let merged = apply_only_over_stored(on, || Some(stored)).expect("merged");
        let req: RoutePolicyUpdateRequest = serde_json::from_value(merged).expect("request");
        assert!(req.external_address_auto_check);
        assert_eq!(req.leak_protection, LeakProtectionDto::Everything);
    }

    /// A placeholder binding stored before the refusal existed must not lock
    /// the user out of every other setting: a write that leaves it as it is,
    /// partial or whole, applies. Binding the other slot to a placeholder, or
    /// moving it there, is still refused.
    #[test]
    fn a_stored_placeholder_does_not_refuse_a_write_that_leaves_it_alone() {
        let placeholder = nrr_platform_api::interface_rows::PREVIEW_WIFI_PERSISTENT_ID;
        let mut stored = sample_dto();
        stored
            .primary
            .as_mut()
            .expect("sample binds primary")
            .stable_id = placeholder.into();
        let writer = Arc::new(StoringWriter {
            row: Mutex::new(stored.clone()),
        });
        let h =
            RoutePolicyUpdateHandler::new(Arc::clone(&writer) as Arc<dyn RoutePolicyWriter>, None);

        let mut partial = request_json(&sample_dto());
        partial["leak-protection"] = serde_json::json!("everything");
        partial["apply-only"] = serde_json::json!(["leak-protection"]);
        h.handle(&req(partial), &ctx("S-1-5-21-A"))
            .unwrap_or_else(|e| panic!("partial write refused: {}", e.message));
        assert_eq!(
            writer.row.lock().unwrap().leak_protection,
            LeakProtectionDto::Everything
        );

        let mut whole = request_json(&stored);
        whole["auto-rules-mode"] = serde_json::json!("auto");
        h.handle(&req(whole), &ctx("S-1-5-21-A"))
            .unwrap_or_else(|e| panic!("whole write refused: {}", e.message));
        assert_eq!(writer.row.lock().unwrap().auto_rules_mode, "auto");

        let mut other_slot = request_json(&stored);
        other_slot["secondary"] = serde_json::json!({
            "stable-id": nrr_platform_api::interface_rows::PREVIEW_VPN_PERSISTENT_ID,
            "display-name": "VPN",
            "user-confirmed": true,
        });
        let err = h
            .handle(&req(other_slot), &ctx("S-1-5-21-A"))
            .expect_err("a new placeholder binding is refused");
        assert_eq!(err.code, IpcErrorCode::PreconditionFailed);

        let mut moved = request_json(&stored);
        moved["secondary"] = moved["primary"].clone();
        moved.as_object_mut().expect("object").remove("primary");
        let err = h
            .handle(&req(moved), &ctx("S-1-5-21-A"))
            .expect_err("a placeholder moved to the other slot is refused");
        assert_eq!(err.code, IpcErrorCode::PreconditionFailed);
    }

    /// The refusal reaches a client as `precondition-failed`; its message opens
    /// with the catalogued code so a client can word it.
    #[test]
    fn a_placeholder_refusal_opens_with_its_catalogued_code() {
        let message = RoutePolicyWriteError::PlaceholderAdapter {
            stable_id: "preview-adapter:wifi".into(),
        }
        .to_string();
        assert!(
            message.starts_with(&format!("{PLACEHOLDER_ADAPTER_CODE}:")),
            "{message}"
        );
        assert!(
            nrr_shared::client_error_codes::CLIENT_ERROR_CODES.contains(&PLACEHOLDER_ADAPTER_CODE)
        );
    }

    #[test]
    fn a_live_adapter_id_still_reaches_the_writer() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer.clone() as Arc<dyn RoutePolicyWriter>, None);
        h.handle(
            &req(bind_primary_payload("linux-adapter:wlp3s0")),
            &ctx("S-1-5-21-1"),
        )
        .expect("a live adapter id is accepted");
        assert_eq!(
            writer.seen_sid.lock().unwrap().as_deref(),
            Some("S-1-5-21-1")
        );
    }

    #[test]
    fn writer_unknown_adapter_maps_to_precondition_failed() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Err(RoutePolicyWriteError::UnknownAdapter {
                stable_id: "ghost".into(),
            })),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer as Arc<dyn RoutePolicyWriter>, None);
        let payload = serde_json::to_value(RoutePolicyUpdateRequest {
            primary: Some(RouteBindingDto {
                stable_id: "ghost".into(),
                display_name: "?".into(),
                user_confirmed: false,
                known_stable_ids: Vec::new(),
            }),
            secondary: None,
            mode: BehaviorModeDto::PreferPrimary,
            leak_protection: LeakProtectionDto::Off,
            kill_switch_protocols: 0x7F,
            allow_dns_over_primary: false,
            include_subdomains: false,
            shared_ip_policy: "majority-of-ip".into(),
            resolve_hosts_bypass: true,
            doh_lockdown_enabled: false,
            doh_lockdown_scope: "leak-protection-only".into(),
            doh_lockdown_auto: true,
            browser_history_auto_seed: false,
            kill_switch_strict_shared_ips: false,
            auto_rules_mode: "suggest".to_string(),
            auto_rules_eager_delivery_names: false,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: BindingSourceDto::UserAssigned,
            apply_only: Vec::new(),
        })
        .unwrap();
        let err = h.handle(&req(payload), &ctx("S")).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PreconditionFailed);
        assert!(err.message.contains("ghost"));
    }

    /// `sites` under the additional default route would mean `everything`;
    /// every other pairing of the two choices reaches the writer.
    #[test]
    fn sites_under_the_additional_default_route_is_refused_before_the_writer() {
        for (mode, protection, refused) in [
            ("prefer-secondary-when-available", "sites", true),
            ("prefer-secondary-when-available", "everything", false),
            ("prefer-secondary-when-available", "off", false),
            ("prefer-primary", "sites", false),
            ("prefer-primary", "everything", false),
            ("prefer-primary", "off", false),
        ] {
            let writer = Arc::new(ScriptedWriter {
                outcome: Mutex::new(Ok(sample_dto())),
                seen_sid: Mutex::new(None),
            });
            let h =
                RoutePolicyUpdateHandler::new(writer.clone() as Arc<dyn RoutePolicyWriter>, None);
            let mut payload = bind_primary_payload("Wi-Fi");
            payload["mode"] = mode.into();
            payload["leak-protection"] = protection.into();
            let outcome = h.handle(&req(payload), &ctx("S-1-5-21-1"));
            if refused {
                let err = outcome.expect_err("refused");
                assert_eq!(err.code, IpcErrorCode::PreconditionFailed);
                assert!(
                    err.message.contains(SITES_NEEDS_MAIN_ROUTE_CODE),
                    "{}",
                    err.message
                );
                assert!(
                    writer.seen_sid.lock().unwrap().is_none(),
                    "{mode} {protection}"
                );
            } else {
                outcome.unwrap_or_else(|e| panic!("{mode} {protection}: {}", e.message));
            }
        }
    }

    /// An `apply-only` change of the default route alone cannot pair with a
    /// stored `sites`.
    #[test]
    fn an_apply_only_mode_change_over_stored_sites_is_refused() {
        let mut stored = sample_dto();
        stored.leak_protection = LeakProtectionDto::Sites;
        let writer = Arc::new(StoringWriter {
            row: Mutex::new(stored),
        });
        let h = RoutePolicyUpdateHandler::new(writer as Arc<dyn RoutePolicyWriter>, None);
        let mut payload = request_json(&sample_dto());
        payload["mode"] = "prefer-secondary-when-available".into();
        payload["apply-only"] = serde_json::json!(["mode"]);
        let err = h
            .handle(&req(payload), &ctx("S-1-5-21-1"))
            .expect_err("refused");
        assert_eq!(err.code, IpcErrorCode::PreconditionFailed);
    }

    #[test]
    fn a_leak_protection_slug_outside_the_three_is_malformed() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(sample_dto())),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer as Arc<dyn RoutePolicyWriter>, None);
        for bad in [serde_json::json!("on"), serde_json::json!(true)] {
            let mut payload = bind_primary_payload("Wi-Fi");
            payload["leak-protection"] = bad;
            let err = h.handle(&req(payload), &ctx("S")).unwrap_err();
            assert_eq!(err.code, IpcErrorCode::MalformedRequest);
        }
        let mut missing = bind_primary_payload("Wi-Fi");
        missing
            .as_object_mut()
            .expect("object")
            .remove("leak-protection");
        let err = h.handle(&req(missing), &ctx("S")).unwrap_err();
        assert_eq!(
            err.code,
            IpcErrorCode::MalformedRequest,
            "a full replace must not turn protection off by omission"
        );
    }

    #[test]
    fn writer_storage_error_maps_to_internal() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Err(RoutePolicyWriteError::Storage("disk full".into()))),
            seen_sid: Mutex::new(None),
        });
        let h = RoutePolicyUpdateHandler::new(writer as Arc<dyn RoutePolicyWriter>, None);
        let payload = serde_json::to_value(RoutePolicyUpdateRequest {
            primary: None,
            secondary: None,
            mode: BehaviorModeDto::PreferPrimary,
            leak_protection: LeakProtectionDto::Off,
            kill_switch_protocols: 0x7F,
            allow_dns_over_primary: false,
            include_subdomains: false,
            shared_ip_policy: "majority-of-ip".into(),
            resolve_hosts_bypass: true,
            doh_lockdown_enabled: false,
            doh_lockdown_scope: "leak-protection-only".into(),
            doh_lockdown_auto: true,
            browser_history_auto_seed: false,
            kill_switch_strict_shared_ips: false,
            auto_rules_mode: "suggest".to_string(),
            auto_rules_eager_delivery_names: false,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: BindingSourceDto::UserAssigned,
            apply_only: Vec::new(),
        })
        .unwrap();
        let err = h.handle(&req(payload), &ctx("S")).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Internal);
        assert!(err.message.contains("disk full"));
    }

    #[test]
    fn success_returns_full_policy_dto() {
        let dto = sample_dto();
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(dto.clone())),
            seen_sid: Mutex::new(None),
        });
        let h =
            RoutePolicyUpdateHandler::new(Arc::clone(&writer) as Arc<dyn RoutePolicyWriter>, None);
        let payload = serde_json::to_value(RoutePolicyUpdateRequest {
            primary: dto.primary.clone(),
            secondary: dto.secondary.clone(),
            mode: dto.mode,
            leak_protection: dto.leak_protection,
            kill_switch_protocols: dto.kill_switch_protocols,
            allow_dns_over_primary: dto.allow_dns_over_primary,
            include_subdomains: dto.include_subdomains,
            shared_ip_policy: dto.shared_ip_policy.clone(),
            resolve_hosts_bypass: dto.resolve_hosts_bypass,
            doh_lockdown_enabled: dto.doh_lockdown_enabled,
            doh_lockdown_scope: dto.doh_lockdown_scope.clone(),
            doh_lockdown_auto: dto.doh_lockdown_auto,
            browser_history_auto_seed: dto.browser_history_auto_seed,
            kill_switch_strict_shared_ips: dto.kill_switch_strict_shared_ips,
            auto_rules_mode: dto.auto_rules_mode.clone(),
            auto_rules_eager_delivery_names: dto.auto_rules_eager_delivery_names,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: dto.binding_source,
            apply_only: Vec::new(),
        })
        .unwrap();
        let value = h.handle(&req(payload), &ctx("S-1-5-21-A")).unwrap();
        let parsed: RoutePolicyDto = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, dto);
        assert_eq!(
            writer.seen_sid.lock().unwrap().as_deref(),
            Some("S-1-5-21-A")
        );
    }

    /// Records the SID it was fired with so
    /// the handler tests can assert the post-write recompile hook ran (or not).
    struct RecordingTrigger {
        fired_for: Mutex<Vec<String>>,
    }
    impl RoutePolicyApplyTrigger for RecordingTrigger {
        fn on_policy_changed(&self, sid: &str) {
            self.fired_for.lock().unwrap().push(sid.to_string());
        }
    }

    #[test]
    fn successful_write_fires_apply_trigger_with_caller_sid() {
        let dto = sample_dto();
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Ok(dto.clone())),
            seen_sid: Mutex::new(None),
        });
        let trigger = Arc::new(RecordingTrigger {
            fired_for: Mutex::new(Vec::new()),
        });
        let h = RoutePolicyUpdateHandler::new(
            writer as Arc<dyn RoutePolicyWriter>,
            Some(Arc::clone(&trigger) as Arc<dyn RoutePolicyApplyTrigger>),
        );
        let payload = serde_json::to_value(RoutePolicyUpdateRequest {
            primary: dto.primary.clone(),
            secondary: dto.secondary.clone(),
            mode: dto.mode,
            leak_protection: dto.leak_protection,
            kill_switch_protocols: dto.kill_switch_protocols,
            allow_dns_over_primary: dto.allow_dns_over_primary,
            include_subdomains: dto.include_subdomains,
            shared_ip_policy: dto.shared_ip_policy.clone(),
            resolve_hosts_bypass: dto.resolve_hosts_bypass,
            doh_lockdown_enabled: dto.doh_lockdown_enabled,
            doh_lockdown_scope: dto.doh_lockdown_scope.clone(),
            doh_lockdown_auto: dto.doh_lockdown_auto,
            browser_history_auto_seed: dto.browser_history_auto_seed,
            kill_switch_strict_shared_ips: dto.kill_switch_strict_shared_ips,
            auto_rules_mode: dto.auto_rules_mode.clone(),
            auto_rules_eager_delivery_names: dto.auto_rules_eager_delivery_names,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: dto.binding_source,
            apply_only: Vec::new(),
        })
        .unwrap();
        h.handle(&req(payload), &ctx("S-1-5-21-A")).unwrap();
        assert_eq!(
            trigger.fired_for.lock().unwrap().as_slice(),
            &["S-1-5-21-A".to_string()],
            "successful per-SID policy write must fire the recompile hook with the caller SID"
        );
    }

    #[test]
    fn failed_write_does_not_fire_apply_trigger() {
        let writer = Arc::new(ScriptedWriter {
            outcome: Mutex::new(Err(RoutePolicyWriteError::Storage("disk full".into()))),
            seen_sid: Mutex::new(None),
        });
        let trigger = Arc::new(RecordingTrigger {
            fired_for: Mutex::new(Vec::new()),
        });
        let h = RoutePolicyUpdateHandler::new(
            writer as Arc<dyn RoutePolicyWriter>,
            Some(Arc::clone(&trigger) as Arc<dyn RoutePolicyApplyTrigger>),
        );
        let payload = serde_json::to_value(RoutePolicyUpdateRequest {
            primary: None,
            secondary: None,
            mode: BehaviorModeDto::PreferPrimary,
            leak_protection: LeakProtectionDto::Off,
            kill_switch_protocols: 0x7F,
            allow_dns_over_primary: false,
            include_subdomains: false,
            shared_ip_policy: "majority-of-ip".into(),
            resolve_hosts_bypass: true,
            doh_lockdown_enabled: false,
            doh_lockdown_scope: "leak-protection-only".into(),
            doh_lockdown_auto: true,
            browser_history_auto_seed: false,
            kill_switch_strict_shared_ips: false,
            auto_rules_mode: "suggest".to_string(),
            auto_rules_eager_delivery_names: false,
            primary_probe_auto: false,
            primary_probe_timeout_ms: 1500,
            primary_probe_max_targets: 8,
            primary_probe_repeat_secs: 300,
            local_networks_auto_accept: false,
            zone_priority_over_ip: false,
            short_name_completion: false,
            short_name_suffix: String::new(),
            app_rules_take_all_addresses: false,
            forwarded_outage: String::new(),
            external_address_auto_check: false,
            binding_source: BindingSourceDto::UserAssigned,
            apply_only: Vec::new(),
        })
        .unwrap();
        let _ = h.handle(&req(payload), &ctx("S")).unwrap_err();
        assert!(
            trigger.fired_for.lock().unwrap().is_empty(),
            "a failed write must NOT fire the recompile hook"
        );
    }

    /// Two clients each writing the row they read lose each other's change;
    /// a request naming its fields lands on the stored row instead.
    #[test]
    fn an_apply_only_request_changes_only_what_it_names() {
        // What the window read before the tray turned leak protection on.
        let mut stale = request_json(&sample_dto());
        stale["auto-rules-mode"] = serde_json::json!("auto");
        stale["apply-only"] = serde_json::json!(["auto-rules-mode"]);
        stale["binding-source"] = serde_json::json!("user-assigned");
        let mut stored = sample_dto();
        stored.leak_protection = LeakProtectionDto::Everything;

        let merged = apply_only_over_stored(stale, || Some(stored)).expect("merged");
        let req: RoutePolicyUpdateRequest = serde_json::from_value(merged).expect("request");
        assert_eq!(req.auto_rules_mode, "auto");
        assert_eq!(
            req.leak_protection,
            LeakProtectionDto::Everything,
            "the tray's change survives"
        );
        assert_eq!(req.binding_source, BindingSourceDto::UserAssigned);
    }

    #[test]
    fn naming_an_absent_slot_unbinds_it_and_an_unknown_name_is_refused() {
        let mut unbind = request_json(&sample_dto());
        unbind.as_object_mut().expect("object").remove("primary");
        unbind["apply-only"] = serde_json::json!(["primary"]);
        let merged = apply_only_over_stored(unbind, || Some(sample_dto())).expect("merged");
        let req: RoutePolicyUpdateRequest = serde_json::from_value(merged).expect("request");
        assert!(req.primary.is_none());

        let mut typo = request_json(&sample_dto());
        typo["apply-only"] = serde_json::json!(["leak-protect"]);
        let err = apply_only_over_stored(typo, || Some(sample_dto())).expect_err("refused");
        assert_eq!(err.code, IpcErrorCode::MalformedRequest);
    }

    #[test]
    fn with_nothing_stored_an_apply_only_request_writes_whole() {
        let mut first = request_json(&sample_dto());
        first["leak-protection"] = serde_json::json!("everything");
        first["apply-only"] = serde_json::json!(["leak-protection"]);
        let merged = apply_only_over_stored(first.clone(), || None).expect("merged");
        assert_eq!(merged, first);
    }

    /// A writer holding one row; each write takes a moment, as a disk does.
    struct StoringWriter {
        row: Mutex<RoutePolicyDto>,
    }
    impl RoutePolicyWriter for StoringWriter {
        fn update_for_sid(
            &self,
            _sid: &str,
            req: &RoutePolicyUpdateRequest,
        ) -> Result<RoutePolicyDto, RoutePolicyWriteError> {
            std::thread::sleep(std::time::Duration::from_millis(40));
            let mut row = self.row.lock().unwrap();
            row.leak_protection = req.leak_protection;
            row.auto_rules_mode = req.auto_rules_mode.clone();
            Ok(row.clone())
        }
        fn stored_for_sid(&self, _sid: &str) -> Option<RoutePolicyDto> {
            Some(self.row.lock().unwrap().clone())
        }
    }

    #[test]
    fn two_concurrent_partial_updates_keep_both_fields() {
        let writer = Arc::new(StoringWriter {
            row: Mutex::new(sample_dto()),
        });
        let h = Arc::new(RoutePolicyUpdateHandler::new(
            Arc::clone(&writer) as Arc<dyn RoutePolicyWriter>,
            None,
        ));
        let partial = |field: &str, value: serde_json::Value| {
            let mut p = request_json(&sample_dto());
            p[field] = value;
            p["apply-only"] = serde_json::json!([field]);
            p["binding-source"] = serde_json::json!("user-assigned");
            p
        };
        let payloads = [
            partial("leak-protection", serde_json::json!("everything")),
            partial("auto-rules-mode", serde_json::json!("auto")),
        ];
        let threads: Vec<_> = payloads
            .into_iter()
            .map(|payload| {
                let h = Arc::clone(&h);
                std::thread::spawn(move || h.handle(&req(payload), &ctx("S-1-5-21-A")))
            })
            .collect();
        for t in threads {
            t.join().expect("thread").expect("update accepted");
        }
        let row = writer.row.lock().unwrap();
        assert_eq!(
            row.leak_protection,
            LeakProtectionDto::Everything,
            "the first update survives"
        );
        assert_eq!(row.auto_rules_mode, "auto", "the second update survives");
    }

    /// What a client from another build sends: a protection key this service
    /// does not know, beside or instead of the one it does. Applied, the rest
    /// of the request would land with a success while the key the user acted
    /// on was dropped.
    #[test]
    fn a_key_this_service_does_not_know_is_refused_and_nothing_is_written() {
        let mut stored = sample_dto();
        stored.leak_protection = LeakProtectionDto::Everything;
        let writer = Arc::new(StoringWriter {
            row: Mutex::new(stored),
        });
        let h =
            RoutePolicyUpdateHandler::new(Arc::clone(&writer) as Arc<dyn RoutePolicyWriter>, None);
        let mut full = request_json(&sample_dto());
        full["kill-switch-enabled"] = serde_json::json!(false);
        let mut partial = request_json(&sample_dto());
        partial["leak-protection-level"] = serde_json::json!("sites");
        partial["apply-only"] = serde_json::json!(["leak-protection-level"]);
        let mut beside = request_json(&sample_dto());
        beside["kill-switch-block-all"] = serde_json::json!(false);
        beside["auto-rules-mode"] = serde_json::json!("auto");
        beside["apply-only"] = serde_json::json!(["auto-rules-mode"]);
        for (payload, unknown) in [
            (full, "kill-switch-enabled"),
            (partial, "leak-protection-level"),
            (beside, "kill-switch-block-all"),
        ] {
            let err = h
                .handle(&req(payload), &ctx("S-1-5-21-A"))
                .expect_err(unknown);
            assert_eq!(err.code, IpcErrorCode::MalformedRequest, "{unknown}");
            assert!(err.message.contains(unknown), "{}", err.message);
        }
        let row = writer.row.lock().unwrap();
        assert_eq!(row.leak_protection, LeakProtectionDto::Everything);
        assert_eq!(row.auto_rules_mode, "suggest");
    }

    /// A refusal names what the peer sent, but only so much of it.
    #[test]
    fn a_refusal_names_a_bounded_part_of_the_unknown_keys() {
        let mut payload = request_json(&sample_dto());
        for n in 0..100 {
            payload[format!("{}{n}", "x".repeat(500))] = serde_json::json!(true);
        }
        let err = refuse_unknown_keys(&payload).expect_err("refused");
        assert!(err.message.len() < 2_000, "{}", err.message.len());
    }

    /// The stored row carries keys the request does not accept; laying a
    /// partial write over it must not trip on them.
    #[test]
    fn an_apply_only_write_over_a_stored_row_with_snapshot_only_keys_applies() {
        let mut stored = sample_dto();
        stored.doh_lockdown_effective = true;
        stored.secondary_link_provider_apps =
            vec![crate::ipc_handlers::payloads::LinkProviderAppDto {
                exe_path: "C:\\Program Files\\Vpn\\vpn.exe".into(),
                display_name: String::new(),
            }];
        let mut on = request_json(&sample_dto());
        on["leak-protection"] = serde_json::json!("sites");
        on["apply-only"] = serde_json::json!(["leak-protection"]);
        let merged = apply_only_over_stored(on, || Some(stored)).expect("merged");
        let req: RoutePolicyUpdateRequest = serde_json::from_value(merged).expect("request");
        assert_eq!(req.leak_protection, LeakProtectionDto::Sites);
    }
}
