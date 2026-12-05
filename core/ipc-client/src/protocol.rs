//! Transport-neutral IPC protocol layer.
//!
//! The request/response *protocol* — envelope construction, operation-class
//! resolution, `ContractNegotiate` handshake interpretation, response parsing —
//! is identical on every byte carrier, so the Windows named-pipe client and
//! the Unix client ([`crate::client_unix`]) share this one definition instead
//! of duplicating it: the protocol is neutral *policy* (one definition,
//! tested once); the byte carrier + threading are per-OS *mechanism* (named
//! pipe vs `AF_UNIX`).
//!
//! Everything here is pure (no I/O) and used by BOTH the Windows and the Unix
//! client, so nothing is dead code on either target. The transport-generic
//! frame exchanges that drive these helpers over a concrete stream live with
//! their consumer in [`crate::client_unix`].

use serde_json::Value;

#[cfg(test)]
use nrr_shared::ipc::IPC_CONTRACT_REVISION_UNSTATED;
use nrr_shared::ipc::{ContractSkew, IpcOperationName};
use nrr_shared::ipc_payloads::{
    ContractNegotiateClientKind, ContractNegotiateRequest, ContractNegotiateResponse,
};
use nrr_shared::ipc_transport::IpcOperationClass;

use crate::connection::{IpcClientError, NegotiateInfo};

/// Protocol version this client speaks. Read from the SSOT in `nrr-shared`,
/// which both ends already depend on — a local copy meant a bump on the
/// service side compiled green here and then failed every call.
pub(crate) use nrr_shared::ipc::IPC_PROTOCOL_VERSION as CLIENT_PROTOCOL_VERSION;

/// Payload revision this client writes, from the same SSOT.
pub(crate) use nrr_shared::ipc::IPC_CONTRACT_REVISION as CLIENT_CONTRACT_REVISION;

/// Outcome of one request/response exchange, delivered back to the caller
/// thread. Neutral: carries only wire types (`Value`, `IpcOperationName`,
/// `IpcErrorCode`).
pub(crate) enum RequestResponse {
    Ok(Value),
    ServerError {
        op: IpcOperationName,
        // The launcher hands this code to the window, which translates it.
        code: nrr_shared::ipc_transport::IpcErrorCode,
        message: String,
    },
    BadResponse(String),
    Disconnected,
}

/// Result of interpreting a `ContractNegotiate` response frame. The I/O that
/// produces the frame is per-transport; this classification is not.
pub(crate) enum NegotiateParse {
    Ok(NegotiateInfo),
    ProtocolMismatch {
        server_version: u32,
    },
    /// The service answered and the answer was "no" (identity reject, no free
    /// slot, a request it would not take). Retrying at full speed only repeats
    /// the refusal and its audit entry.
    Refused {
        message: String,
    },
    Unexpected(String),
}

/// Build the request envelope for one operation call.
///
/// `ProductImpactDisableTemporary` is a two-phase operation where dry-run and
/// confirm use DIFFERENT envelope classes (read-snapshot vs safe-disable);
/// this peeks the payload to discriminate. It also threads a top-level
/// `confirmation-token` extracted from the payload's
/// `_envelope_confirmation_token` key — routed to the envelope so callers don't
/// need a separate `call_with_token` overload on the `IpcClient` trait.
pub(crate) fn build_request_envelope(
    operation: IpcOperationName,
    request_id: &str,
    payload: Value,
) -> Value {
    let mut envelope = serde_json::Map::new();
    envelope.insert(
        "protocol-version".into(),
        serde_json::json!(CLIENT_PROTOCOL_VERSION),
    );
    envelope.insert("request-id".into(), serde_json::json!(request_id));
    envelope.insert("operation".into(), serde_json::json!(operation.slug()));
    envelope.insert(
        "operation-class".into(),
        serde_json::json!(operation_class_slug_for_call(operation, &payload)),
    );

    // Promote envelope-level token if present.
    let mut payload_owned = payload.clone();
    if let Some(obj) = payload_owned.as_object_mut() {
        if let Some(token) = obj
            .remove("_envelope_confirmation_token")
            .and_then(|v| v.as_str().map(str::to_string))
        {
            if !token.is_empty() {
                envelope.insert(
                    "confirmation-token".into(),
                    serde_json::Value::String(token),
                );
            }
        }
    }
    envelope.insert("payload".into(), payload_owned);
    Value::Object(envelope)
}

/// What this PROCESS declares itself to be when it shakes hands.
///
/// A property of the binary, not of a connection: the launcher is a GUI, the
/// console is a console, and neither changes its mind at runtime. Declared once
/// at start-up via [`crate::declare_client_kind`]; unset means `Gui`, which is
/// what the launcher (the original and still the common caller) is.
///
/// The declaration can only ever COST capability — the service narrows by it,
/// never widens. On Windows the service proves the same fact from the connecting
/// executable and does not need to be told; on Unix, where peer credentials name
/// the user but not the program, this is the only thing that distinguishes a
/// console from an application.
static DECLARED_CLIENT_KIND: std::sync::OnceLock<ContractNegotiateClientKind> =
    std::sync::OnceLock::new();

/// Declare this process's client kind. First call wins; later calls are ignored,
/// so a library cannot quietly re-label a binary that already introduced itself.
pub fn declare_client_kind(kind: ContractNegotiateClientKind) {
    let _ = DECLARED_CLIENT_KIND.set(kind);
}

fn declared_client_kind() -> ContractNegotiateClientKind {
    *DECLARED_CLIENT_KIND
        .get()
        .unwrap_or(&ContractNegotiateClientKind::Gui)
}

/// Build the `ContractNegotiate` handshake request.
pub(crate) fn build_contract_negotiate(client_version: u32) -> Value {
    build_contract_negotiate_as(client_version, declared_client_kind())
}

/// The payload is the service's own request type, so a renamed field or kind
/// cannot drift between the two ends.
pub(crate) fn build_contract_negotiate_as(
    client_version: u32,
    kind: ContractNegotiateClientKind,
) -> Value {
    let payload = ContractNegotiateRequest {
        client_version,
        client_kind: kind,
        supported_features: Vec::new(),
        contract_revision: CLIENT_CONTRACT_REVISION,
    };
    serde_json::json!({
        "protocol-version": client_version,
        "request-id": "handshake-1",
        "operation": IpcOperationName::ContractNegotiate.slug(),
        "operation-class": operation_class_slug_for_call(
            IpcOperationName::ContractNegotiate,
            &Value::Null,
        ),
        "payload": payload,
    })
}

/// Interpret a `ContractNegotiate` response frame into a [`NegotiateParse`].
/// Pure: the caller does the transport I/O and hands the decoded frame here.
pub(crate) fn interpret_negotiate_response(response: &Value) -> NegotiateParse {
    if response.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        // Classify a different protocol before decoding its remaining body:
        // an incompatible peer need not speak our session/payload schema.
        // Decode numbers as u32, never narrow a larger integer into version 1.
        let payload = response.get("payload").cloned().unwrap_or(Value::Null);
        let server_protocol = serde_json::from_value::<u32>(payload["server-version"].clone());
        let negotiated = serde_json::from_value::<u32>(payload["negotiated-protocol"].clone());
        let (Ok(server_protocol), Ok(negotiated)) = (server_protocol, negotiated) else {
            return NegotiateParse::Unexpected("invalid negotiation protocol numbers".into());
        };
        if negotiated != CLIENT_PROTOCOL_VERSION {
            return NegotiateParse::ProtocolMismatch {
                server_version: server_protocol,
            };
        }
        // For our protocol use the same typed body the service writes. Only
        // absent legacy fields get defaults; malformed present values fail.
        let payload = match serde_json::from_value::<ContractNegotiateResponse>(payload) {
            Ok(payload) => payload,
            Err(error) => {
                return NegotiateParse::Unexpected(format!("invalid negotiation payload: {error}"));
            }
        };
        return NegotiateParse::Ok(NegotiateInfo {
            server_protocol,
            service_version: payload.service_version,
            session_id: payload.session_id,
            contract_revision: payload.contract_revision,
        });
    }
    // Server may have responded with an InvalidVersion error; surface that.
    // The code is decoded through `IpcErrorCode` rather than compared with a
    // hand-written literal: the enum is `rename_all = "snake_case"`, so the
    // spelling that reads right here (`"InvalidVersion"`) never arrives, and
    // the whole protocol-mismatch path was dead while looking correct.
    if let Some(err) = response.get("error") {
        let code = err.get("code").and_then(|v| {
            serde_json::from_value::<nrr_shared::ipc_transport::IpcErrorCode>(v.clone()).ok()
        });
        if code == Some(nrr_shared::ipc_transport::IpcErrorCode::InvalidVersion) {
            // Best-effort: try to extract server version from message
            // (format documented as "client speaks vN, service speaks vM").
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let server_version =
                parse_server_version_from_message(msg).unwrap_or(CLIENT_PROTOCOL_VERSION);
            return NegotiateParse::ProtocolMismatch { server_version };
        }
    }
    // Any other typed error is the service turning us away. Checked after the
    // version code, which is an error too but asks for an update, not a wait.
    if is_server_refusal(response) {
        let message = response
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("service refused the connection")
            .to_string();
        return NegotiateParse::Refused { message };
    }
    NegotiateParse::Unexpected(format!("unexpected handshake response: {response}"))
}

/// The refusal of a call this client must not send: a change while the service
/// reads another payload revision. Either side would misread the other's
/// shapes, and a misread change can report success while doing something
/// else; reads still go, so the user sees where things stand. Exporting a
/// diagnostics archive is allowed: it is how the skew gets reported.
pub(crate) fn contract_write_refusal(
    op: IpcOperationName,
    payload: &Value,
    info: Option<&NegotiateInfo>,
) -> Option<IpcClientError> {
    let info = info?;
    let skew = ContractSkew::between(info.contract_revision, CLIENT_CONTRACT_REVISION)?;
    let class = nrr_shared::ipc_transport::canonical_operation_class(op, payload);
    if !class.is_mutating() || class == IpcOperationClass::DiagnosticAction {
        return None;
    }
    Some(IpcClientError::ContractMismatch {
        op,
        skew,
        service_revision: info.contract_revision,
        client_revision: CLIENT_CONTRACT_REVISION,
    })
}

pub(crate) fn parse_server_version_from_message(msg: &str) -> Option<u32> {
    // "service speaks v<N>"
    let needle = "service speaks v";
    let idx = msg.find(needle)?;
    let tail = &msg[idx + needle.len()..];
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Parse a response envelope frame into a [`RequestResponse`].
///
/// `op` is the operation the caller sent — the response envelope does not echo
/// it. Stamping every server error as `ContractNegotiate` (which is what this
/// did) made a failed rules update read, in logs and in `Display`, as a failed
/// handshake.
pub(crate) fn parse_response(response: &Value, op: IpcOperationName) -> RequestResponse {
    let ok = response
        .get("ok")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if ok {
        let payload = response.get("payload").cloned().unwrap_or(Value::Null);
        return RequestResponse::Ok(payload);
    }
    if let Some(err) = response.get("error") {
        let message = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("(no message)")
            .to_string();
        // Extract the typed `code` so callers can discriminate
        // `precondition-failed` vs `forbidden` vs `internal` without parsing
        // the message. The wire schema is `IpcErrorCode` serialized in
        // snake_case; fall back to `Internal` when the response is malformed.
        let code = err
            .get("code")
            .and_then(|v| {
                serde_json::from_value::<nrr_shared::ipc_transport::IpcErrorCode>(v.clone()).ok()
            })
            .unwrap_or(nrr_shared::ipc_transport::IpcErrorCode::Internal);
        return RequestResponse::ServerError { op, code, message };
    }
    RequestResponse::BadResponse(format!(
        "response has neither ok=true nor error: {response}"
    ))
}

/// The operation an outgoing envelope carries, for attributing the answer to
/// it. Falls back to the handshake only when the envelope is unreadable, which
/// cannot happen for envelopes this crate builds.
pub(crate) fn envelope_operation(envelope: &Value) -> IpcOperationName {
    envelope
        .get("operation")
        .and_then(|v| v.as_str())
        .and_then(IpcOperationName::from_slug)
        .unwrap_or(IpcOperationName::ContractNegotiate)
}

/// Is this an id-less frame the server sent to REFUSE us rather than a push?
///
/// Three server paths answer before they have read (or could parse) the
/// request, so the envelope carries no `request-id`: the connection cap, the
/// identity reject, and a malformed frame. Routing those to the push channel
/// threw the typed error away and left the caller waiting for a reply that was
/// never coming — the failure then surfaced as a bare `Disconnected` once the
/// server closed the pipe. A push always carries `ok: true`; a refusal carries
/// `ok: false` and an `error` body, which is what this tells apart.
pub(crate) fn is_server_refusal(frame: &Value) -> bool {
    frame.get("ok").and_then(|v| v.as_bool()) == Some(false) && frame.get("error").is_some()
}

pub(crate) fn new_request_serial() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::SeqCst)
}

/// Envelope class for a call — the SAME derivation the service admits by
/// (`nrr_shared::ipc_transport::canonical_operation_class`).
///
/// The client used to carry its own copy of this table, which made the label on
/// the wire an independent opinion. The service derives the class itself and
/// REFUSES an envelope whose declared class is not the operation's own — a
/// divergent label is something our client cannot produce, so it marks a caller
/// that is not us. One declaration, both sides.
pub(crate) fn operation_class_slug_for_call(op: IpcOperationName, payload: &Value) -> &'static str {
    nrr_shared::ipc_transport::canonical_operation_class(op, payload).slug()
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_request_envelope_has_required_fields() {
        let env = build_request_envelope(
            IpcOperationName::ServiceHealthGet,
            "req-1",
            serde_json::json!({"k": "v"}),
        );
        assert_eq!(env["protocol-version"], 1);
        assert_eq!(env["request-id"], "req-1");
        assert_eq!(env["operation"], "service.health.get");
        assert_eq!(env["payload"]["k"], "v");
    }

    #[test]
    fn product_impact_disable_dry_run_uses_read_snapshot_class() {
        // The dry-run pass is classified read-only because it MINTS the token
        // the confirm pass must carry. The service derives the same class and
        // refuses an envelope that says otherwise, so this is not cosmetic:
        // getting it wrong here makes the call unanswerable.
        let env = build_request_envelope(
            IpcOperationName::ProductImpactDisableTemporary,
            "req-d1",
            serde_json::json!({"reason": "test", "dry-run": true}),
        );
        assert_eq!(env["operation-class"], "read-snapshot");
        assert_eq!(env["payload"]["dry-run"], true);
        assert!(env.get("confirmation-token").is_none());
    }

    #[test]
    fn product_impact_disable_confirm_uses_safe_disable_class_and_promotes_token() {
        // Confirm phase needs `safe-disable` + the envelope-level
        // confirmation-token. Caller passes the token via the
        // `_envelope_confirmation_token` payload key; the builder strips it and
        // promotes to the envelope root.
        let env = build_request_envelope(
            IpcOperationName::ProductImpactDisableTemporary,
            "req-d2",
            serde_json::json!({
                "reason": "test",
                "dry-run": false,
                "_envelope_confirmation_token": "tok-abc",
            }),
        );
        assert_eq!(env["operation-class"], "safe-disable");
        assert_eq!(env["confirmation-token"], "tok-abc");
        // The synthetic key must NOT leak into payload.
        assert!(env["payload"].get("_envelope_confirmation_token").is_none());
        assert_eq!(env["payload"]["reason"], "test");
    }

    #[test]
    fn envelope_token_promotion_ignores_empty_string() {
        let env = build_request_envelope(
            IpcOperationName::MutationSubmit,
            "req-m1",
            serde_json::json!({"_envelope_confirmation_token": ""}),
        );
        assert!(env.get("confirmation-token").is_none());
    }

    #[test]
    fn handshake_uses_client_version() {
        let req = build_contract_negotiate(1);
        assert_eq!(req["protocol-version"], 1);
        assert_eq!(req["operation"], "contract.negotiate");
    }

    // The builders against the service's own types: a key renamed on either
    // side fails here instead of at the first real connect.
    #[test]
    fn the_handshake_the_client_builds_is_what_the_service_reads() {
        for kind in [
            ContractNegotiateClientKind::Gui,
            ContractNegotiateClientKind::Tray,
            ContractNegotiateClientKind::Console,
            ContractNegotiateClientKind::Tui,
        ] {
            let json = build_contract_negotiate_as(CLIENT_PROTOCOL_VERSION, kind);
            let env: nrr_service_runtime::IpcRequestEnvelope =
                serde_json::from_value(json).expect("service decodes the handshake envelope");
            assert_eq!(env.operation, IpcOperationName::ContractNegotiate);
            assert_eq!(
                env.protocol_version,
                nrr_service_runtime::IPC_PROTOCOL_VERSION
            );
            let body: ContractNegotiateRequest =
                serde_json::from_value(env.payload).expect("service decodes the payload");
            assert_eq!(body.client_kind, kind);
            assert_eq!(body.client_version, CLIENT_PROTOCOL_VERSION);
            assert_eq!(body.contract_revision, CLIENT_CONTRACT_REVISION);
        }
    }

    #[test]
    fn the_request_envelope_the_client_builds_is_what_the_service_reads() {
        let json = build_request_envelope(
            IpcOperationName::MutationSubmit,
            "req-42",
            serde_json::json!({
                "mutation-kind": "rules-update",
                "payload": {},
                "dry-run": false,
                "_envelope_confirmation_token": "tok-1",
            }),
        );
        let env: nrr_service_runtime::IpcRequestEnvelope =
            serde_json::from_value(json).expect("service decodes the request envelope");
        assert_eq!(env.request_id, "req-42");
        assert_eq!(env.operation, IpcOperationName::MutationSubmit);
        assert_eq!(env.confirmation_token.as_deref(), Some("tok-1"));
        assert_eq!(
            env.operation_class,
            nrr_shared::ipc_transport::canonical_operation_class(
                IpcOperationName::MutationSubmit,
                &env.payload
            )
        );
    }

    #[test]
    fn parse_server_version_from_message_matches_router_format() {
        let msg = "client speaks v1, service speaks v3";
        assert_eq!(parse_server_version_from_message(msg), Some(3));
    }

    #[test]
    fn parse_server_version_returns_none_for_unparseable() {
        assert_eq!(parse_server_version_from_message("garbage"), None);
    }

    #[test]
    fn interpret_negotiate_ok_extracts_info() {
        let r = serde_json::json!({
            "ok": true,
            "payload": {
                "server-version": 1,
                "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
                "service-version": "0.1.0",
                "session-id": "sess-9",
            }
        });
        match interpret_negotiate_response(&r) {
            NegotiateParse::Ok(info) => {
                assert_eq!(info.server_protocol, 1);
                assert_eq!(info.service_version, "0.1.0");
                assert_eq!(info.session_id, "sess-9");
            }
            _ => panic!("expected Ok"),
        }
    }

    #[test]
    fn malformed_handshake_numbers_cannot_alias_a_supported_protocol() {
        for key in ["server-version", "negotiated-protocol", "contract-revision"] {
            for bad in [
                serde_json::json!(u64::from(u32::MAX) + 2),
                serde_json::json!("1"),
                serde_json::Value::Null,
            ] {
                let mut response = serde_json::json!({
                    "ok": true,
                    "payload": {
                        "server-version": 1,
                        "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
                        "contract-revision": CLIENT_CONTRACT_REVISION,
                        "session-id": "test-session",
                    }
                });
                response["payload"][key] = bad.clone();
                assert!(
                    !matches!(
                        interpret_negotiate_response(&response),
                        NegotiateParse::Ok(_)
                    ),
                    "{key}={bad} must not become a valid handshake by narrowing or defaulting"
                );
            }
        }
    }

    #[test]
    fn release_handshake_keeps_its_revision_and_write_guard() {
        let payload: Value = serde_json::from_str(include_str!(
            "../../../shared/contracts/tests/fixtures/released_ipc/v0.1.0-alpha.1/negotiate.json"
        ))
        .expect("source-reconstructed release payload");
        let response = serde_json::json!({"ok": true, "payload": payload});
        let NegotiateParse::Ok(info) = interpret_negotiate_response(&response) else {
            panic!("released protocol-1 response must negotiate");
        };
        assert_eq!(info.server_protocol, 1);
        assert_eq!(info.contract_revision, 3);
        assert_eq!(info.service_version, "0.1.0-alpha.1");
        assert!(contract_write_refusal(
            IpcOperationName::ServiceHealthGet,
            &Value::Null,
            Some(&info)
        )
        .is_none());
        assert_eq!(
            contract_write_refusal(IpcOperationName::MutationSubmit, &Value::Null, Some(&info))
                .is_some(),
            CLIENT_CONTRACT_REVISION != 3,
            "release fixture does not authorize writes across a future revision skew"
        );
    }

    #[test]
    fn an_ok_handshake_that_agrees_on_another_protocol_is_a_mismatch() {
        // A newer service may still agree to speak our version — that is what
        // `negotiated-protocol` says. When it does not, accepting the frame
        // hid the incompatibility until the first real call failed.
        let r = serde_json::json!({
            "ok": true,
            "payload": {
                "server-version": 4,
                "negotiated-protocol": 4,
                "service-version": "9.9.9",
                "session-id": "sess-1",
            }
        });
        match interpret_negotiate_response(&r) {
            NegotiateParse::ProtocolMismatch { server_version } => assert_eq!(server_version, 4),
            _ => panic!("expected ProtocolMismatch"),
        }
    }

    /// The service the window met after an update of the window alone: it
    /// answers the handshake and states no payload revision.
    #[test]
    fn a_service_that_states_no_revision_speaks_the_one_before_it() {
        let r = serde_json::json!({
            "ok": true,
            "payload": {
                "server-version": 1,
                "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
                "service-version": "0.1.0",
                "session-id": "sess-3",
            }
        });
        let NegotiateParse::Ok(info) = interpret_negotiate_response(&r) else {
            panic!("expected Ok");
        };
        assert_eq!(info.contract_revision, IPC_CONTRACT_REVISION_UNSTATED);
        assert_eq!(info.contract_skew(), Some(ContractSkew::ServiceOlder));
    }

    fn info_at(contract_revision: u32) -> NegotiateInfo {
        NegotiateInfo {
            server_protocol: CLIENT_PROTOCOL_VERSION,
            service_version: "0.1.0".into(),
            session_id: "sess-1".into(),
            contract_revision,
        }
    }

    /// Across a skew a change is not sent, whichever side is behind; a read
    /// is, and so is the archive that reports the skew.
    #[test]
    fn across_a_revision_skew_changes_are_refused_and_reads_still_go() {
        let leak_protection = serde_json::json!({
            "leak-protection": "sites",
            "apply-only": ["leak-protection"],
        });
        for (revision, skew) in [
            (CLIENT_CONTRACT_REVISION - 1, ContractSkew::ServiceOlder),
            (CLIENT_CONTRACT_REVISION + 1, ContractSkew::ClientOlder),
        ] {
            let info = info_at(revision);
            match contract_write_refusal(
                IpcOperationName::RoutePolicyUpdate,
                &leak_protection,
                Some(&info),
            ) {
                Some(IpcClientError::ContractMismatch {
                    skew: refused,
                    service_revision,
                    ..
                }) => {
                    assert_eq!(refused, skew);
                    assert_eq!(service_revision, revision);
                }
                other => panic!("revision {revision}: expected a refusal, got {other:?}"),
            }
            let rules_commit = serde_json::json!({
                "mutation-kind": "rules-update",
                "payload": {},
                "dry-run": false,
            });
            assert!(contract_write_refusal(
                IpcOperationName::MutationSubmit,
                &rules_commit,
                Some(&info)
            )
            .is_some());
            for read in [
                IpcOperationName::SnapshotInitialGet,
                IpcOperationName::ServiceHealthGet,
                IpcOperationName::DiagnosticsExportArchive,
            ] {
                assert!(
                    contract_write_refusal(read, &serde_json::json!({}), Some(&info)).is_none(),
                    "{}",
                    read.slug()
                );
            }
        }
    }

    #[test]
    fn at_the_same_revision_or_before_a_handshake_nothing_is_refused() {
        let payload = serde_json::json!({ "leak-protection": "sites" });
        let op = IpcOperationName::RoutePolicyUpdate;
        assert!(
            contract_write_refusal(op, &payload, Some(&info_at(CLIENT_CONTRACT_REVISION)))
                .is_none()
        );
        assert!(contract_write_refusal(op, &payload, None).is_none());
    }

    #[test]
    fn a_newer_service_that_speaks_our_protocol_is_accepted() {
        let r = serde_json::json!({
            "ok": true,
            "payload": {
                "server-version": 4,
                "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
                "service-version": "9.9.9",
                "session-id": "sess-2",
            }
        });
        assert!(matches!(
            interpret_negotiate_response(&r),
            NegotiateParse::Ok(_)
        ));
    }

    #[test]
    fn interpret_negotiate_version_mismatch() {
        // Built from the enum, not from a literal: a test that spells the code
        // by hand agrees with whatever the client believes and proves nothing
        // about what the service sends.
        let r = serde_json::json!({
            "ok": false,
            "error": {
                "code": serde_json::to_value(
                    nrr_shared::ipc_transport::IpcErrorCode::InvalidVersion)
                    .expect("error code serialises"),
                "message": "client speaks v1, service speaks v4",
            }
        });
        match interpret_negotiate_response(&r) {
            NegotiateParse::ProtocolMismatch { server_version } => assert_eq!(server_version, 4),
            _ => panic!("expected ProtocolMismatch"),
        }
    }

    #[test]
    fn a_refused_handshake_is_a_refusal_not_a_transport_failure() {
        // What the service sends when it turns a connection away before
        // reading it: no request id, a typed error.
        let r = serde_json::json!({
            "request-id": "",
            "ok": false,
            "error": { "code": "forbidden", "message": "client rejected" }
        });
        match interpret_negotiate_response(&r) {
            NegotiateParse::Refused { message } => assert_eq!(message, "client rejected"),
            _ => panic!("expected Refused"),
        }
    }

    #[test]
    fn a_version_error_stays_a_mismatch_although_it_is_an_error_too() {
        let r = serde_json::json!({
            "request-id": "handshake-1",
            "ok": false,
            "error": {
                "code": serde_json::to_value(
                    nrr_shared::ipc_transport::IpcErrorCode::InvalidVersion)
                    .expect("error code serialises"),
                "message": "client speaks v1, service speaks v4",
            }
        });
        assert!(matches!(
            interpret_negotiate_response(&r),
            NegotiateParse::ProtocolMismatch { server_version: 4 }
        ));
    }

    #[test]
    fn an_id_less_error_frame_is_a_refusal_not_a_push() {
        let refusal = serde_json::json!({
            "request-id": "",
            "ok": false,
            "error": { "code": "forbidden", "message": "client rejected" }
        });
        assert!(is_server_refusal(&refusal));
    }

    #[test]
    fn an_id_less_ok_frame_is_a_push() {
        let push = serde_json::json!({
            "request-id": "",
            "ok": true,
            "payload": { "event": { "type": "adapters-changed" } }
        });
        assert!(!is_server_refusal(&push));
    }

    #[test]
    fn interpret_negotiate_unexpected_frame() {
        let r = serde_json::json!({ "ok": false });
        assert!(matches!(
            interpret_negotiate_response(&r),
            NegotiateParse::Unexpected(_)
        ));
    }

    #[test]
    fn parse_response_ok_extracts_payload() {
        let r = serde_json::json!({
            "ok": true,
            "payload": { "x": 42 }
        });
        match parse_response(&r, IpcOperationName::RulesList) {
            RequestResponse::Ok(p) => assert_eq!(p["x"], 42),
            other => panic!("expected Ok, got {:?}", debug_response(&other)),
        }
    }

    #[test]
    fn parse_response_error_extracts_message_and_code() {
        // `IpcErrorCode` is serde-encoded as snake_case — verify the parser
        // extracts both the typed code and the message.
        let r = serde_json::json!({
            "ok": false,
            "error": { "code": "forbidden", "message": "no admin" }
        });
        match parse_response(&r, IpcOperationName::RulesList) {
            RequestResponse::ServerError { code, message, .. } => {
                assert_eq!(message, "no admin");
                assert_eq!(code, nrr_shared::ipc_transport::IpcErrorCode::Forbidden);
            }
            other => panic!("expected ServerError, got {:?}", debug_response(&other)),
        }
    }

    #[test]
    fn parse_response_reads_the_unsupported_operation_code() {
        let r = serde_json::json!({
            "ok": false,
            "error": { "code": "unsupported_operation", "message": "not supported" }
        });
        match parse_response(&r, IpcOperationName::RulesList) {
            RequestResponse::ServerError { code, .. } => {
                assert_eq!(
                    code,
                    nrr_shared::ipc_transport::IpcErrorCode::UnsupportedOperation
                );
            }
            other => panic!("expected ServerError, got {:?}", debug_response(&other)),
        }
    }

    #[test]
    fn parse_response_error_falls_back_to_internal_on_unknown_code() {
        // An older / broken server emits an unknown code; we want graceful
        // degradation rather than a hard panic.
        let r = serde_json::json!({
            "ok": false,
            "error": { "code": "future-code", "message": "huh" }
        });
        match parse_response(&r, IpcOperationName::RulesList) {
            RequestResponse::ServerError { code, message, .. } => {
                assert_eq!(code, nrr_shared::ipc_transport::IpcErrorCode::Internal);
                assert_eq!(message, "huh");
            }
            other => panic!("expected ServerError, got {:?}", debug_response(&other)),
        }
    }

    #[test]
    fn parse_response_bad_returns_bad_response() {
        let r = serde_json::json!({ "ok": false });
        assert!(matches!(
            parse_response(&r, IpcOperationName::RulesList),
            RequestResponse::BadResponse(_)
        ));
    }

    #[test]
    fn operation_class_slug_covers_every_operation() {
        for op in IpcOperationName::ALL {
            let slug = operation_class_slug_for_call(op, &serde_json::json!({}));
            assert!(
                !slug.is_empty(),
                "operation {} has empty class slug",
                op.slug()
            );
        }
    }

    #[test]
    fn interfaces_refresh_request_uses_diagnostic_query_class() {
        // Regression pin: the refresh (adapter re-enumeration + external-IP
        // probe) must dispatch outside the mutation queue — a policy apply
        // holding the queue would push the call past its deadline — and must
        // never route through a class that drags an elevation prompt.
        assert_eq!(
            operation_class_slug_for_call(
                IpcOperationName::InterfacesRefreshRequest,
                &serde_json::json!({})
            ),
            "diagnostic-query",
        );
    }

    #[test]
    fn mutation_submit_dry_run_routes_to_read_snapshot() {
        // Dry-run must NOT carry the `mutation-request` class because the
        // router would pre-reject it with PreconditionFailed (no confirmation
        // token yet — dry-run is the very thing that mints one).
        let payload = serde_json::json!({
            "mutation-kind": "rules-update",
            "payload": {},
            "dry-run": true,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "read-snapshot",
        );
    }

    #[test]
    fn mutation_submit_confirm_rules_update_routes_to_user_scoped_mutation() {
        // Confirm of a rules edit carries the token but is per-principal —
        // `user-scoped-mutation` (two-phase, NOT elevation-gated).
        let payload = serde_json::json!({
            "mutation-kind": "rules-update",
            "payload": {},
            "dry-run": false,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "user-scoped-mutation",
        );
    }

    #[test]
    fn mutation_submit_confirm_preset_import_routes_to_user_scoped_mutation() {
        // Preset import is the other per-principal edit path, so it confirms
        // as `user-scoped-mutation` too.
        let payload = serde_json::json!({
            "mutation-kind": "preset-import",
            "payload": {},
            "dry-run": false,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "user-scoped-mutation",
        );
    }

    #[test]
    fn mutation_submit_confirm_admin_baseline_routes_to_mutation_request() {
        // An admin "set baseline" edit carries `admin-baseline: true` in the
        // inner payload → elevated `mutation-request` (the broker relays the
        // UAC), NOT the per-principal `user-scoped-mutation`.
        let payload = serde_json::json!({
            "mutation-kind": "rules-update",
            "payload": { "rules-json": "{}", "admin-baseline": true },
            "dry-run": false,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "mutation-request",
        );
    }

    #[test]
    fn mutation_submit_dry_run_admin_baseline_still_read_snapshot() {
        // The dry-run phase is always `read-snapshot` (it mints the token)
        // regardless of the admin-baseline flag.
        let payload = serde_json::json!({
            "mutation-kind": "rules-update",
            "payload": { "rules-json": "{}", "admin-baseline": true },
            "dry-run": true,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "read-snapshot",
        );
    }

    #[test]
    fn mutation_submit_confirm_reset_to_baseline_routes_to_user_scoped_mutation() {
        // "Reset to baseline" discards the caller's OWN per-SID rules — a
        // user-scoped mutation, no elevation.
        let payload = serde_json::json!({
            "mutation-kind": "rules-reset-to-baseline",
            "payload": {},
            "dry-run": false,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "user-scoped-mutation",
        );
    }

    #[test]
    fn mutation_submit_confirm_non_rules_kind_stays_mutation_request() {
        // Only rules/preset edits are per-principal. Service-global mutations
        // (e.g. security-alert ack) keep the elevated `mutation-request` class.
        let payload = serde_json::json!({
            "mutation-kind": "security-alert-ack",
            "payload": { "alert-id": "alt-1" },
            "dry-run": false,
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "mutation-request",
        );
    }

    #[test]
    fn mutation_submit_without_dry_run_field_defaults_to_confirm_class() {
        // Defensive: an absent `dry-run` field defaults to false (confirm) so a
        // malformed client cannot accidentally bypass the token gate by omitting
        // the flag. For a rules edit the confirm class is the per-principal
        // `user-scoped-mutation`.
        let payload = serde_json::json!({
            "mutation-kind": "rules-update",
            "payload": {},
        });
        assert_eq!(
            operation_class_slug_for_call(IpcOperationName::MutationSubmit, &payload),
            "user-scoped-mutation",
        );
    }

    fn debug_response(r: &RequestResponse) -> &'static str {
        match r {
            RequestResponse::Ok(_) => "Ok",
            RequestResponse::ServerError { .. } => "ServerError",
            RequestResponse::BadResponse(_) => "BadResponse",
            RequestResponse::Disconnected => "Disconnected",
        }
    }
}
