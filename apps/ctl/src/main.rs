//! Structured, bounded local diagnostics for NetRuleRouter automation.

mod platform;

use std::io::{self, Read, Write};
use std::process::ExitCode;

use nrr_platform_api::service_control::{ServiceControlError, ServiceStatusReport};
use nrr_shared::ipc_payloads::{
    CtlConnectionPreviewRequest, CtlConnectionProposeRequest, CtlDiagnosticEventsRequest,
    CtlRuleAction, CtlRuleMatchType, CtlRuleType, CtlRulesPreviewRequest, CtlSavedBinding,
    CtlSavedBindings, CtlSecurityAckRequest, CtlSnapshotInterfacesResponse,
    DnsObservationGetResponse, DnsObservationStatus, RulesListResponse,
};
use nrr_shared::ipc_transport::IPC_MAX_MESSAGE_BYTES;
use serde_json::{json, Value};

const SCHEMA_VERSION: u32 = 1;
const MAX_SNAPSHOT_ROWS: usize = 4096;

struct Response {
    code: u8,
    body: Value,
}

impl Response {
    fn success(command: &'static str, result: Value) -> Self {
        Self {
            code: 0,
            body: json!({
                "schema_version": SCHEMA_VERSION,
                "command": command,
                "ok": true,
                "result": result,
            }),
        }
    }

    fn error(command: &'static str, code: u8, reason: &'static str) -> Self {
        Self {
            code,
            body: json!({
                "schema_version": SCHEMA_VERSION,
                "command": command,
                "ok": false,
                "error": { "code": reason },
            }),
        }
    }

    fn encode(self) -> Result<(u8, Vec<u8>), serde_json::Error> {
        let body = serde_json::to_vec(&self.body)?;
        if body.len() <= IPC_MAX_MESSAGE_BYTES {
            return Ok((self.code, body));
        }
        let mut fallback = Self::error("unknown", 5, "snapshot-too-large");
        fallback.body["command"] = self.body["command"].clone();
        Ok((fallback.code, serde_json::to_vec(&fallback.body)?))
    }
}

fn status_response(report: Result<Option<ServiceStatusReport>, ServiceControlError>) -> Response {
    match report {
        Ok(Some(report)) => Response::success(
            "status",
            json!({
                "registered": true,
                "run_state": report.run_state.slug(),
                "start_mode": report.start_mode.map(|mode| mode.slug()),
                "source": "service-manager",
            }),
        ),
        Ok(None) | Err(ServiceControlError::NotInstalled) => Response::success(
            "status",
            json!({
                "registered": false,
                "run_state": null,
                "start_mode": null,
                "source": "service-manager",
            }),
        ),
        Err(ServiceControlError::AccessDenied) => Response::error("status", 3, "access-denied"),
        Err(ServiceControlError::ManagerUnavailable { .. }) => {
            Response::error("status", 5, "manager-unavailable")
        }
        Err(ServiceControlError::Unsupported { .. }) => Response::error("status", 6, "unsupported"),
        Err(ServiceControlError::Timeout { .. }) => Response::error("status", 5, "timeout"),
        Err(_) => Response::error("status", 1, "query-failed"),
    }
}

fn connections_response(snapshot: Option<CtlSnapshotInterfacesResponse>) -> Response {
    let Some(response) = snapshot else {
        return Response::error("connections.list", 5, "ipc-observation-unavailable");
    };
    let snapshot = response.snapshot;
    if !matches!(snapshot.data_source.as_str(), "windows-live" | "linux-live") {
        return Response::error("connections.list", 5, "interface-snapshot-unavailable");
    }
    if snapshot.adapters.len() > MAX_SNAPSHOT_ROWS || snapshot.rows.len() > MAX_SNAPSHOT_ROWS {
        return Response::error("connections.list", 5, "snapshot-too-large");
    }
    let saved = response
        .saved_bindings
        .unwrap_or(CtlSavedBindings::Unavailable);
    let (primary, secondary, status) = match &saved {
        CtlSavedBindings::Present { primary, secondary } => {
            (primary.as_ref(), secondary.as_ref(), "present")
        }
        CtlSavedBindings::Absent => (None, None, "absent"),
        CtlSavedBindings::Unavailable => (None, None, "unavailable"),
    };
    let matches_binding = |binding: &CtlSavedBinding, id: &str| {
        binding.stable_id.eq_ignore_ascii_case(id)
            || binding
                .known_stable_ids
                .iter()
                .any(|known| known.eq_ignore_ascii_case(id))
    };
    let matching_count = |binding: Option<&CtlSavedBinding>| {
        binding.map_or(0, |binding| {
            snapshot
                .adapters
                .iter()
                .filter(|row| matches_binding(binding, &row.persistent_id))
                .count()
        })
    };
    let primary_count = matching_count(primary);
    let secondary_count = matching_count(secondary);
    let rows: Vec<_> = snapshot
        .adapters
        .iter()
        .map(|adapter| {
            let is_primary =
                primary.is_some_and(|binding| matches_binding(binding, &adapter.persistent_id));
            let is_secondary =
                secondary.is_some_and(|binding| matches_binding(binding, &adapter.persistent_id));
            let ambiguous = (is_primary && (is_secondary || primary_count != 1))
                || (is_secondary && secondary_count != 1);
            let role = if ambiguous {
                None
            } else if is_primary {
                Some("primary")
            } else if is_secondary {
                Some("secondary")
            } else {
                None
            };
            let role_status = if status == "unavailable" {
                "unavailable"
            } else if ambiguous {
                "ambiguous"
            } else if role.is_some() {
                "assigned"
            } else {
                "unassigned"
            };
            json!({
                "id": adapter.persistent_id,
                "name": adapter.adapter_name,
                "assignment_name": adapter.name,
                "state": adapter.oper_status,
                "usable": adapter.usable,
                "selected_role": role,
                "selected_role_status": role_status,
            })
        })
        .collect();
    Response::success(
        "connections.list",
        json!({
            "source": snapshot.data_source,
            "connections": rows,
            "saved_bindings": saved,
            "saved_policy_fingerprint": response.saved_policy_fingerprint,
            "saved_bindings_source": "separate-policy-read",
            "reported_fail_closed_active": snapshot.secondary.map(|state| state.fail_closed_active),
        }),
    )
}
fn rules_response(snapshot: Option<RulesListResponse>) -> Response {
    let Some(snapshot) = snapshot else {
        return Response::error("rules.list", 5, "ipc-observation-unavailable");
    };
    if snapshot.base_revision.is_none() {
        return Response::error("rules.list", 5, "rules-revision-unavailable");
    }
    if snapshot.rows.len() > MAX_SNAPSHOT_ROWS {
        return Response::error("rules.list", 5, "snapshot-too-large");
    }
    let rows: Vec<_> = snapshot
        .rows
        .iter()
        .map(|rule| {
            let value = (matches!(rule.validation_status.as_str(), "valid" | "ok")
                && matches!(rule.rule_type.as_str(), "domain" | "zone" | "exact-ip"))
            .then_some(rule.match_value.as_str());
            json!({
                "id": rule.id,
                "type": rule.rule_type,
                "match_value": value,
                "target_route": rule.target_route,
                "enabled": rule.enabled,
                "validation_status": rule.validation_status,
            })
        })
        .collect();
    Response::success(
        "rules.list",
        json!({
            "revision": snapshot.base_revision,
            "unrecognized": snapshot.unrecognized,
            "rules": rows,
            "book_source": snapshot.book_source.unwrap_or_default(),
        }),
    )
}

fn dns_response(
    result: Result<DnsObservationGetResponse, platform::DnsObservationError>,
) -> Response {
    use platform::DnsObservationError;
    match result {
        Ok(observation)
            if observation.status == DnsObservationStatus::Complete
                && observation.readiness.is_some() =>
        {
            Response::success(
                "dns.check",
                json!({
                    "status": "complete",
                    "ticket": observation.ticket,
                    "readiness": observation.readiness,
                    "secondary_readiness": observation.secondary_readiness,
                }),
            )
        }
        Ok(_) | Err(DnsObservationError::Invalidated) => {
            Response::error("dns.check", 1, "observation-invalidated")
        }
        Err(DnsObservationError::Timeout) => Response::error("dns.check", 5, "observation-timeout"),
        Err(DnsObservationError::Busy) => Response::error("dns.check", 5, "observation-busy"),
        Err(DnsObservationError::Denied) => Response::error("dns.check", 3, "access-denied"),
        Err(DnsObservationError::Unavailable) => {
            Response::error("dns.check", 5, "ipc-observation-unavailable")
        }
    }
}

fn build_source_ref(value: Option<&str>) -> Option<&str> {
    let value = value?;
    if value.len() > 256 || value.chars().any(char::is_control) {
        return None;
    }
    let value = value.trim();
    let value = value.strip_prefix("refs/heads/").unwrap_or(value);
    (!value.is_empty() && value != "unknown").then_some(value)
}

fn build_info(commit: Option<&str>, dirty: Option<&str>) -> Response {
    let commit = commit.filter(|value| {
        matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    let dirty = commit.and_then(|_| dirty.and_then(|value| value.parse::<bool>().ok()));
    let source_ref = commit.and_then(|_| build_source_ref(option_env!("NRR_BUILD_REF")));
    Response::success(
        "build-info",
        json!({ "version": env!("CARGO_PKG_VERSION"), "commit": commit, "dirty": dirty, "source_ref": source_ref }),
    )
}

fn diagnostic_events_response(cursor: Option<&str>) -> Response {
    let cursor = match cursor {
        Some(value) => {
            if value.len() > 128 {
                return Response::error("events.list", 2, "invalid-cursor");
            }
            let Ok(parsed) =
                serde_json::from_value::<nrr_shared::pagination::PageCursor>(json!(value))
            else {
                return Response::error("events.list", 2, "invalid-cursor");
            };
            if parsed.parse().is_none() {
                return Response::error("events.list", 2, "invalid-cursor");
            }
            Some(parsed)
        }
        None => None,
    };
    let Some(page) = platform::read_diagnostic_events(CtlDiagnosticEventsRequest { cursor }) else {
        return Response::error("events.list", 5, "ipc-observation-unavailable");
    };
    if page.items.len() > 50 {
        return Response::error("events.list", 5, "snapshot-too-large");
    }
    Response::success("events.list", json!(page))
}

fn connection_preview_response(
    role: &str,
    adapter_id: &str,
    fingerprint: Option<&str>,
) -> Response {
    let role = match role {
        "primary" => nrr_shared::RouteRole::Primary,
        "secondary" => nrr_shared::RouteRole::Secondary,
        _ => return Response::error("connections.preview", 2, "invalid-role"),
    };
    if adapter_id.is_empty() || adapter_id.len() > 512 || adapter_id.chars().any(char::is_control) {
        return Response::error("connections.preview", 2, "invalid-adapter-id");
    }
    if fingerprint.is_some_and(|value| {
        value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        return Response::error("connections.preview", 2, "invalid-policy-fingerprint");
    }
    let preview = match platform::preview_connection(CtlConnectionPreviewRequest {
        role,
        adapter_id: adapter_id.to_owned(),
        expected_policy_fingerprint: fingerprint.map(str::to_owned),
    }) {
        Ok(preview) => preview,
        Err(code) => {
            return Response::error(
                "connections.preview",
                if code == "access-denied" { 3 } else { 5 },
                code,
            )
        }
    };
    Response::success("connections.preview", json!(preview))
}

fn connection_propose_response(role: &str, adapter_id: &str, fingerprint: &str) -> Response {
    let role = match role {
        "primary" => nrr_shared::RouteRole::Primary,
        "secondary" => nrr_shared::RouteRole::Secondary,
        _ => return Response::error("connections.propose", 2, "invalid-role"),
    };
    if adapter_id.is_empty() || adapter_id.len() > 512 || adapter_id.chars().any(char::is_control) {
        return Response::error("connections.propose", 2, "invalid-adapter-id");
    }
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Response::error("connections.propose", 2, "invalid-policy-fingerprint");
    }
    let request = CtlConnectionProposeRequest {
        role,
        adapter_id: adapter_id.to_owned(),
        expected_policy_fingerprint: fingerprint.to_owned(),
        unbind: false,
    };
    match platform::propose_connection(request) {
        Ok(proposal) => Response::success("connections.propose", json!(proposal)),
        Err(code) => Response::error(
            "connections.propose",
            if code == "access-denied" { 3 } else { 5 },
            code,
        ),
    }
}

fn connection_unbind_propose_response(role: &str, fingerprint: &str) -> Response {
    let role = match role {
        "primary" => nrr_shared::RouteRole::Primary,
        "secondary" => nrr_shared::RouteRole::Secondary,
        _ => return Response::error("connections.unbind-propose", 2, "invalid-role"),
    };
    if !fingerprint.is_empty()
        && (fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Response::error(
            "connections.unbind-propose",
            2,
            "invalid-policy-fingerprint",
        );
    }
    let request = CtlConnectionProposeRequest {
        role,
        adapter_id: String::new(),
        expected_policy_fingerprint: fingerprint.to_owned(),
        unbind: true,
    };
    match platform::propose_connection(request) {
        Ok(proposal) => Response::success("connections.unbind-propose", json!(proposal)),
        Err(code) => Response::error(
            "connections.unbind-propose",
            if code == "access-denied" { 3 } else { 5 },
            code,
        ),
    }
}
fn rules_preview_response(route: &str, kind: &str, value: &str, base_revision: &str) -> Response {
    let rule_type = match kind {
        "domain" => CtlRuleType::Domain,
        "delete" => CtlRuleType::Delete,
        "enable" => CtlRuleType::Enable,
        "disable" => CtlRuleType::Disable,
        _ => return Response::error("rules.preview", 2, "invalid-argument"),
    };
    rules_proposal_response(
        route,
        rule_type,
        value,
        RuleChange::default(),
        base_revision,
    )
}

#[derive(Default)]
struct RuleChange<'a> {
    match_type: Option<&'a str>,
    match_value: Option<&'a str>,
    action: Option<CtlRuleAction>,
    comment: Option<&'a str>,
}

fn rules_proposal_response(
    route: &str,
    rule_type: CtlRuleType,
    value: &str,
    change: RuleChange<'_>,
    base_revision: &str,
) -> Response {
    let RuleChange {
        match_type,
        match_value,
        action,
        comment,
    } = change;
    let route = match route {
        "primary" => nrr_shared::RouteRole::Primary,
        "secondary" => nrr_shared::RouteRole::Secondary,
        _ => return Response::error("rules.preview", 2, "invalid-route"),
    };
    let match_type = match match_type {
        Some(slug) => match CtlRuleMatchType::from_slug(slug) {
            Some(kind) => Some(kind),
            None => return Response::error("rules.preview", 2, "invalid-argument"),
        },
        None => None,
    };
    let shape_valid = match rule_type {
        CtlRuleType::Domain => {
            match_type.is_none() && match_value.is_none() && action.is_none() && comment.is_none()
        }
        CtlRuleType::Add => {
            match_type.is_some() && match_value.is_none() && action.is_none() && comment.is_none()
        }
        CtlRuleType::Edit => {
            match_type.is_some()
                && match_value.is_some()
                && action.is_none()
                && comment.is_none()
                && !base_revision.is_empty()
        }
        CtlRuleType::Delete | CtlRuleType::Enable | CtlRuleType::Disable => {
            match_type.is_none()
                && match_value.is_none()
                && action.is_none()
                && comment.is_none()
                && !base_revision.is_empty()
        }
        CtlRuleType::SetAction => {
            match_type.is_none()
                && match_value.is_none()
                && action.is_some()
                && comment.is_none()
                && !base_revision.is_empty()
        }
        CtlRuleType::SetComment => {
            match_type.is_none()
                && match_value.is_none()
                && action.is_none()
                && comment.is_some()
                && !base_revision.is_empty()
        }
    };
    let valid_text = |text: &str, max: usize| {
        !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
    };
    let value_limit = if rule_type == CtlRuleType::Add {
        4096
    } else {
        253
    };
    if !shape_valid
        || !valid_text(value, value_limit)
        || match_value.is_some_and(|text| !valid_text(text, 4096))
        || comment.is_some_and(|text| text.len() > 512 || text.chars().any(char::is_control))
        || base_revision.len() > 64
        || base_revision.chars().any(char::is_control)
    {
        return Response::error("rules.preview", 2, "invalid-argument");
    }
    let request = CtlRulesPreviewRequest {
        route,
        rule_type,
        value: value.to_owned(),
        base_revision: base_revision.to_owned(),
        match_type,
        match_value: match_value.map(str::to_owned),
        action,
        comment: comment.map(str::to_owned),
    };
    match platform::preview_rules(request) {
        Ok(preview) => Response::success("rules.preview", json!(preview)),
        Err(code) => Response::error(
            "rules.preview",
            if code == "access-denied" { 3 } else { 5 },
            code,
        ),
    }
}

fn alerts_failure_label(error: platform::DnsObservationError) -> &'static str {
    match error {
        platform::DnsObservationError::Denied => "access-denied",
        _ => "security-alerts-unavailable",
    }
}

fn run(
    args: &[String],
    query: impl FnOnce() -> Result<Option<ServiceStatusReport>, ServiceControlError>,
) -> Response {
    run_with_summary(args, query, platform::read_security_summary)
}

fn run_with_summary(
    args: &[String],
    query: impl FnOnce() -> Result<Option<ServiceStatusReport>, ServiceControlError>,
    query_summary: impl FnOnce() -> Result<
        nrr_shared::ipc_payloads::CtlSecuritySummaryResponse,
        platform::DnsObservationError,
    >,
) -> Response {
    match args {
        [command, subcommand, alert_id] if command == "security" && subcommand == "ack-preview" => {
            if alert_id.trim().is_empty()
                || alert_id.len() > 1024
                || alert_id.chars().any(char::is_control)
            {
                return Response::error("security.ack-preview", 2, "invalid-alert-id");
            }
            match platform::preview_security_ack(CtlSecurityAckRequest {
                alert_id: alert_id.clone(),
            }) {
                Ok(preview) => Response::success("security.ack-preview", json!(preview)),
                Err(code) => Response::error(
                    "security.ack-preview",
                    if code == "access-denied" { 3 } else { 5 },
                    code,
                ),
            }
        }
        [command, subcommand] if command == "security" && subcommand == "alerts" => {
            match platform::read_security_alerts() {
                Ok(alerts) => Response::success("security.alerts", json!(alerts)),
                Err(error) => {
                    let code = alerts_failure_label(error);
                    Response::error(
                        "security.alerts",
                        if code == "access-denied" { 3 } else { 5 },
                        code,
                    )
                }
            }
        }
        [command, subcommand] if command == "security" && subcommand == "status" => {
            match query_summary() {
                Ok(summary) => Response::success("security.status", json!(summary)),
                Err(error) => {
                    let code = match error {
                        platform::DnsObservationError::Denied => "access-denied",
                        _ => "security-status-unavailable",
                    };
                    Response::error(
                        "security.status",
                        if code == "access-denied" { 3 } else { 5 },
                        code,
                    )
                }
            }
        }
        [command] if command == "status" => status_response(query()),
        [command, subcommand] if command == "connections" && subcommand == "list" => {
            match platform::read_interfaces() {
                Ok(snapshot) => connections_response(snapshot),
                Err(platform::InterfacesError::PeerIdentityUnsupported) => {
                    Response::error("connections.list", 5, "peer-identity-unsupported")
                }
            }
        }
        [command, subcommand, role, adapter]
            if command == "connections" && subcommand == "preview" =>
        {
            connection_preview_response(role, adapter, None)
        }
        [command, subcommand, role, adapter, flag, fingerprint]
            if command == "connections"
                && subcommand == "preview"
                && flag == "--expect-fingerprint" =>
        {
            connection_preview_response(role, adapter, Some(fingerprint))
        }
        [command, subcommand, role, adapter, flag, fingerprint]
            if command == "connections"
                && subcommand == "propose"
                && flag == "--expect-fingerprint" =>
        {
            connection_propose_response(role, adapter, fingerprint)
        }
        [command, subcommand, role, flag, fingerprint]
            if command == "connections"
                && subcommand == "unbind-propose"
                && flag == "--expect-fingerprint" =>
        {
            if fingerprint.is_empty() {
                Response::error(
                    "connections.unbind-propose",
                    2,
                    "invalid-policy-fingerprint",
                )
            } else {
                connection_unbind_propose_response(role, fingerprint)
            }
        }
        [command, subcommand, role]
            if command == "connections" && subcommand == "unbind-propose" =>
        {
            connection_unbind_propose_response(role, "")
        }
        [command, subcommand] if command == "rules" && subcommand == "list" => {
            rules_response(platform::read_rules())
        }
        [command, subcommand, route, kind, value, flag, base]
            if command == "rules"
                && subcommand == "preview"
                && matches!(kind.as_str(), "domain" | "delete" | "enable" | "disable")
                && flag == "--base-revision" =>
        {
            rules_preview_response(route, kind, value, base)
        }
        [command, subcommand, route, op, kind, value, flag, base]
            if command == "rules"
                && subcommand == "preview"
                && op == "add"
                && flag == "--base-revision" =>
        {
            rules_proposal_response(
                route,
                CtlRuleType::Add,
                value,
                RuleChange {
                    match_type: Some(kind),
                    ..RuleChange::default()
                },
                base,
            )
        }
        [command, subcommand, route, op, kind, value, flag]
            if command == "rules"
                && subcommand == "preview"
                && op == "add"
                && flag == "--no-rules" =>
        {
            rules_proposal_response(
                route,
                CtlRuleType::Add,
                value,
                RuleChange {
                    match_type: Some(kind),
                    ..RuleChange::default()
                },
                "",
            )
        }
        [command, subcommand, route, op, id, kind, value, flag, base]
            if command == "rules"
                && subcommand == "preview"
                && op == "edit"
                && flag == "--base-revision" =>
        {
            rules_proposal_response(
                route,
                CtlRuleType::Edit,
                id,
                RuleChange {
                    match_type: Some(kind),
                    match_value: Some(value),
                    ..RuleChange::default()
                },
                base,
            )
        }
        [command, subcommand, route, op, id, action, flag, base]
            if command == "rules"
                && subcommand == "preview"
                && op == "action"
                && flag == "--base-revision" =>
        {
            match CtlRuleAction::from_slug(action) {
                Some(action) => rules_proposal_response(
                    route,
                    CtlRuleType::SetAction,
                    id,
                    RuleChange {
                        action: Some(action),
                        ..RuleChange::default()
                    },
                    base,
                ),
                None => Response::error("rules.preview", 2, "invalid-argument"),
            }
        }
        [command, subcommand, route, op, id, comment, flag, base]
            if command == "rules"
                && subcommand == "preview"
                && op == "comment"
                && flag == "--base-revision" =>
        {
            rules_proposal_response(
                route,
                CtlRuleType::SetComment,
                id,
                RuleChange {
                    comment: Some(comment),
                    ..RuleChange::default()
                },
                base,
            )
        }
        [command, subcommand, route, kind, value, flag]
            if command == "rules"
                && subcommand == "preview"
                && kind == "domain"
                && flag == "--no-rules" =>
        {
            rules_preview_response(route, kind, value, "")
        }
        [command, subcommand] if command == "dns" && subcommand == "check" => {
            dns_response(platform::check_dns())
        }
        [command, subcommand] if command == "events" && subcommand == "list" => {
            diagnostic_events_response(None)
        }
        [command, subcommand, flag, cursor]
            if command == "events" && subcommand == "list" && flag == "--cursor" =>
        {
            diagnostic_events_response(Some(cursor))
        }
        [command] if command == "build-info" => build_info(
            option_env!("NRR_BUILD_COMMIT"),
            option_env!("NRR_BUILD_DIRTY"),
        ),
        [command] if command == "help" || command == "--help" => Response::success(
            "help",
            json!({ "commands": ["status", "security status", "security alerts", "security ack-preview <alert-id>", "security ack-confirm (token on stdin)", "build-info", "connections list", "connections preview <primary|secondary> <adapter-id>", "connections preview <primary|secondary> <adapter-id> --expect-fingerprint <fingerprint>", "connections propose <primary|secondary> <adapter-id> --expect-fingerprint <fingerprint>", "connections unbind-propose <primary|secondary> [--expect-fingerprint <fingerprint>]", "connections confirm (token on stdin)", "rules list", "rules preview <primary|secondary> domain <domain> (--base-revision <revision>|--no-rules)", "rules preview <primary|secondary> delete <rule-id> --base-revision <revision>", "rules preview <primary|secondary> add <kind> <value> (--base-revision <revision>|--no-rules)", "rules preview <primary|secondary> edit <rule-id> <kind> <value> --base-revision <revision>", "rules preview <primary|secondary> enable|disable <rule-id> --base-revision <revision>", "rules preview <primary|secondary> action <rule-id> <route|block|verify-primary> --base-revision <revision>", "rules preview <primary|secondary> comment <rule-id> <text> --base-revision <revision>", "rules confirm (token on stdin)", "dns check", "events list", "events list --cursor <cursor>", "help"] }),
        ),
        _ => Response::error("unknown", 2, "invalid-command"),
    }
}

fn main() -> ExitCode {
    platform::restrict_dll_search();
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--nrr-browser-peer-worker"))
    {
        return if nrr_platform_linux::browser_peer::run_worker() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let response = if platform::initialize() {
        let args: Option<Vec<String>> = std::env::args_os()
            .skip(1)
            .map(|arg| arg.into_string().ok())
            .collect();
        match args {
            Some(args) if args.as_slice() == ["security", "ack-confirm"] => {
                let mut token = String::new();
                if io::stdin().take(130).read_to_string(&mut token).is_err()
                    || token.trim().is_empty()
                    || token.trim().len() > 128
                {
                    Response::error("security.ack-confirm", 2, "invalid-token")
                } else {
                    match platform::confirm_security_ack(token.trim()) {
                        Ok(()) => {
                            Response::success("security.ack-confirm", json!({"state":"completed"}))
                        }
                        Err(code) => Response::error("security.ack-confirm", 5, code),
                    }
                }
            }
            Some(args) if args.as_slice() == ["rules", "confirm"] => {
                let mut token = String::new();
                if io::stdin().take(130).read_to_string(&mut token).is_err()
                    || token.trim().is_empty()
                    || token.trim().len() > 128
                {
                    Response::error("rules.confirm", 2, "invalid-token")
                } else {
                    match platform::confirm_rules(token.trim()) {
                        Ok(()) => Response::success("rules.confirm", json!({"state":"completed"})),
                        Err(code) => Response::error("rules.confirm", 5, code),
                    }
                }
            }
            Some(args) if args.as_slice() == ["connections", "confirm"] => {
                let mut token = String::new();
                if io::stdin().take(130).read_to_string(&mut token).is_err()
                    || token.trim().is_empty()
                    || token.trim().len() > 128
                {
                    Response::error("connections.confirm", 2, "invalid-token")
                } else {
                    match platform::confirm_connection(token.trim()) {
                        Ok(()) => {
                            Response::success("connections.confirm", json!({"state":"completed"}))
                        }
                        Err(code) => Response::error("connections.confirm", 5, code),
                    }
                }
            }
            Some(args) => run(&args, platform::query_status),
            None => Response::error("unknown", 2, "invalid-command"),
        }
    } else {
        Response::error("unknown", 1, "initialization-failed")
    };
    let Ok((code, body)) = response.encode() else {
        return ExitCode::from(1);
    };
    let mut stdout = io::stdout().lock();
    if stdout.write_all(&body).is_err()
        || stdout.write_all(b"\n").is_err()
        || stdout.flush().is_err()
    {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    #[test]
    fn completed_dns_check_identifies_the_service_observation() {
        let observation = DnsObservationGetResponse {
            ticket: nrr_shared::ipc_payloads::DnsObservationTicket {
                instance_id: "service-instance".into(),
                check_id: 42,
            },
            status: DnsObservationStatus::Complete,
            readiness: Some(Default::default()),
            secondary_readiness: None,
        };
        let response = dns_response(Ok(observation));
        assert_eq!(
            response.body["result"]["ticket"]["instance-id"],
            "service-instance"
        );
        assert_eq!(response.body["result"]["ticket"]["check-id"], 42);
    }

    #[test]
    fn invalidated_dns_check_never_returns_a_previous_readiness() {
        let observation = DnsObservationGetResponse {
            ticket: nrr_shared::ipc_payloads::DnsObservationTicket {
                instance_id: "service-instance".into(),
                check_id: 42,
            },
            status: DnsObservationStatus::Invalidated,
            readiness: Some(Default::default()),
            secondary_readiness: None,
        };
        let response = dns_response(Ok(observation));
        assert_eq!(response.body["error"]["code"], "observation-invalidated");
        assert!(response.body.get("result").is_none());
    }
    #[test]
    fn rule_enable_rejects_control_characters_as_an_invalid_rule_id() {
        let args = [
            "rules",
            "preview",
            "primary",
            "enable",
            "bad\nID",
            "--base-revision",
            "rev-1",
        ]
        .map(str::to_owned);
        let response = super::run(&args, || Ok(None));
        assert_eq!(response.body["command"], "rules.preview");
        assert_eq!(response.body["error"]["code"], "invalid-argument");
    }

    #[test]
    fn rule_edit_rejects_unknown_match_kind_before_contacting_service() {
        let args = [
            "rules",
            "preview",
            "primary",
            "edit",
            "R-1",
            "unknown",
            "example.org",
            "--base-revision",
            "rev-1",
        ]
        .map(str::to_owned);
        let response = super::run(&args, || Ok(None));
        assert_eq!(response.body["command"], "rules.preview");
        assert_eq!(response.body["error"]["code"], "invalid-argument");
    }

    #[test]
    fn security_ack_preview_rejects_an_empty_alert_id_before_contacting_service() {
        let response = super::run(
            &["security".into(), "ack-preview".into(), "".into()],
            || Ok(None),
        );
        assert_eq!(response.body["command"], "security.ack-preview");
        assert_eq!(response.body["error"]["code"], "invalid-alert-id");
    }

    #[test]
    fn security_alerts_distinguish_denial_from_service_failure() {
        assert_eq!(
            super::alerts_failure_label(super::platform::DnsObservationError::Denied),
            "access-denied"
        );
        assert_eq!(
            super::alerts_failure_label(super::platform::DnsObservationError::Unavailable),
            "security-alerts-unavailable"
        );
    }
    use super::*;
    use nrr_platform_api::service_control::{ServiceRunState, ServiceStartMode};

    #[test]
    fn connections_distinguish_saved_roles_missing_adapters_and_ambiguity() {
        let adapter = |id: &str| {
            json!({
                "persistent-id":id, "adapter-name":id, "ipv6-if-index":0,
                "name":id, "interface-description":"", "interface-type":"ethernet",
                "oper-status":"up", "usable":true,
            })
        };
        let input = |bindings: Value, adapters: Value| {
            serde_json::from_value::<CtlSnapshotInterfacesResponse>(json!({
                "data-source":"windows-live", "adapters":adapters, "saved-bindings":bindings,
            }))
            .expect("snapshot fixture")
        };
        let present = json!({"status":"present", "primary":{"stable-id":"A", "known-stable-ids":["old-a"]}, "secondary":{"stable-id":"offline", "known-stable-ids":[]}});
        let response = connections_response(Some(input(present.clone(), json!([adapter("a")]))));
        assert_eq!(
            response.body["result"]["connections"][0]["selected_role"],
            "primary"
        );
        assert_eq!(
            response.body["result"]["saved_bindings"]["secondary"]["stable-id"],
            "offline"
        );
        let response = connections_response(Some(input(
            present,
            json!([adapter("a"), adapter("OLD-A")]),
        )));
        assert_eq!(
            response.body["result"]["connections"][0]["selected_role_status"],
            "ambiguous"
        );
        assert!(response.body["result"]["connections"][0]["selected_role"].is_null());
        let collision = json!({"status":"present", "primary":{"stable-id":"A", "known-stable-ids":[]}, "secondary":{"stable-id":"a", "known-stable-ids":[]}});
        let response = connections_response(Some(input(collision, json!([adapter("a")]))));
        assert_eq!(
            response.body["result"]["connections"][0]["selected_role_status"],
            "ambiguous"
        );
        let response = connections_response(Some(input(
            json!({"status":"unavailable"}),
            json!([adapter("a")]),
        )));
        assert_eq!(
            response.body["result"]["connections"][0]["selected_role_status"],
            "unavailable"
        );
    }
    #[test]
    fn rules_list_shows_valid_domain_without_exposing_application_paths() {
        let snapshot: RulesListResponse = serde_json::from_value(json!({
            "rows": [
                {"id":"R-1", "rule-type":"domain", "match-value":"example.org", "target-route":"primary", "comment":"", "enabled":true, "validation-status":"valid"},
                {"id":"R-2", "rule-type":"application", "match-value":"private-app-path", "target-route":"primary", "comment":"", "enabled":true, "validation-status":"valid"}
            ],
            "supported-rule-types": [], "base-revision": "test-revision"
        })).expect("rules fixture");
        let response = rules_response(Some(snapshot));
        assert_eq!(
            response.body["result"]["rules"][0]["match_value"],
            "example.org"
        );
        assert!(response.body["result"]["rules"][1]["match_value"].is_null());
        assert!(!response.body.to_string().contains("private-app-path"));
    }

    #[test]
    fn rules_list_preserves_book_source_without_claiming_ownership_for_older_peers() {
        for (source, expected) in [
            (None, "unknown"),
            (Some("newer-peer-value"), "unknown"),
            (Some("caller"), "caller"),
            (Some("baseline"), "baseline"),
            (Some("managed"), "managed"),
            (Some("applying"), "applying"),
        ] {
            let mut wire = json!({
                "rows": [], "supported-rule-types": [], "base-revision": "test-revision"
            });
            if let Some(source) = source {
                wire["book-source"] = json!(source);
            }
            let snapshot: RulesListResponse = serde_json::from_value(wire).expect("rules fixture");
            let response = rules_response(Some(snapshot));
            assert_eq!(response.body["result"]["book_source"], expected);
        }
    }

    #[test]
    fn arbitrary_or_mutating_commands_cannot_invoke_the_status_backend() {
        for args in [
            vec!["stop".into()],
            vec!["status".into(), "--elevate".into()],
            vec!["dns".into(), "recover".into()],
            vec!["dns".into(), "check".into(), "--recover".into()],
            vec!["rules".into(), "apply".into()],
        ] {
            let response = run(&args, || panic!("invalid command reached backend"));
            assert_eq!(response.code, 2);
            assert_eq!(response.body["error"]["code"], "invalid-command");
        }
    }

    #[test]
    fn manager_failure_is_not_reported_as_missing_registration_or_raw_error() {
        let response = status_response(Err(ServiceControlError::ManagerUnavailable {
            detail: "private OS detail".into(),
        }));
        assert_eq!(response.code, 5);
        assert_eq!(response.body["error"]["code"], "manager-unavailable");
        assert!(!response.body.to_string().contains("private OS detail"));
        assert!(response.body.get("result").is_none());
    }

    #[test]
    fn status_omits_registered_binary_path_and_preserves_known_run_state() {
        let response = status_response(Ok(Some(ServiceStatusReport {
            run_state: ServiceRunState::Running,
            start_mode: Some(ServiceStartMode::OnAppLaunch),
            binary_path: Some("private-installation-path".into()),
            running_since: None,
        })));
        assert_eq!(response.body["result"]["run_state"], "running");
        assert!(!response
            .body
            .to_string()
            .contains("private-installation-path"));
    }

    #[test]
    fn rules_projection_does_not_publish_application_paths_or_comments() {
        let snapshot: RulesListResponse = serde_json::from_value(json!({
            "rows": [{
                "id": "R-1", "rule-type": "application", "match-value": "private-app-path",
                "target-route": "secondary", "comment": "private-comment", "enabled": true,
                "validation-status": "ok"
            }],
            "supported-rule-types": [], "base-revision": "test-revision"
        }))
        .expect("rules fixture");
        let response = rules_response(Some(snapshot));
        assert_eq!(response.code, 0);
        assert_eq!(response.body["result"]["rules"][0]["id"], "R-1");
        assert!(response.body["result"]["rules"][0]["match_value"].is_null());
        assert!(!response.body.to_string().contains("private-app-path"));
        assert!(!response.body.to_string().contains("private-comment"));
    }

    #[test]
    fn build_info_rejects_untrusted_provenance_fields() {
        let response = build_info(Some("private-value"), Some("false"));
        assert!(response.body["result"]["commit"].is_null());
        assert!(response.body["result"]["dirty"].is_null());
        assert!(response.body["result"]["source_ref"].is_null());
        let sha = "a".repeat(40);
        let response = build_info(Some(&sha), Some("true"));
        assert_eq!(response.body["result"]["commit"], sha);
        assert_eq!(response.body["result"]["dirty"], true);
    }

    #[test]
    fn source_ref_is_bounded_and_control_free() {
        assert_eq!(
            build_source_ref(Some("refs/heads/feature/dns")),
            Some("feature/dns")
        );
        assert_eq!(
            build_source_ref(Some("ветка/quoted\"slash\\test")),
            Some("ветка/quoted\"slash\\test")
        );
        for value in ["", "refs/heads/", "bad\nname", "unknown"] {
            assert_eq!(build_source_ref(Some(value)), None);
        }
        assert_eq!(build_source_ref(Some(&"a".repeat(257))), None);
    }

    #[test]
    fn build_info_reports_the_branch_embedded_in_the_binary() {
        let response = build_info(Some(&"a".repeat(40)), Some("true"));
        assert!(response.body["result"].get("source_ref").is_some());
        if option_env!("NRR_BUILD_REF") == Some("refs/heads/feature/dns") {
            assert_eq!(response.body["result"]["source_ref"], "feature/dns");
        }
    }

    #[test]
    fn oversized_rules_snapshot_is_rejected_without_partial_results() {
        let row = json!({
            "id": "R-1", "rule-type": "domain", "match-value": "example.org",
            "target-route": "secondary", "comment": "", "enabled": true,
            "validation-status": "ok"
        });
        let snapshot: RulesListResponse = serde_json::from_value(json!({
            "rows": vec![row; MAX_SNAPSHOT_ROWS + 1],
            "supported-rule-types": [], "base-revision": "test-revision"
        }))
        .expect("large fixture");
        let response = rules_response(Some(snapshot));
        assert_eq!(response.code, 5);
        assert_eq!(response.body["error"]["code"], "snapshot-too-large");
        assert!(response.body.get("result").is_none());
    }

    #[test]
    fn invalid_connection_proposal_role_is_rejected_before_service_access() {
        let args = [
            "connections",
            "propose",
            "third",
            "adapter",
            "--expect-fingerprint",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]
        .map(str::to_owned);
        let response = run(&args, || Ok(None));
        assert_eq!(response.code, 2);
        assert_eq!(response.body["command"], "connections.propose");
        assert_eq!(response.body["error"]["code"], "invalid-role");
    }
    #[test]
    fn unbind_rejects_bad_role_and_fingerprint_before_service_access() {
        let args = [
            "connections",
            "unbind-propose",
            "third",
            "--expect-fingerprint",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]
        .map(str::to_owned);
        let response = run(&args, || Ok(None));
        assert_eq!(response.code, 2);
        assert_eq!(response.body["command"], "connections.unbind-propose");
        assert_eq!(response.body["error"]["code"], "invalid-role");
        assert_eq!(
            connection_unbind_propose_response("primary", "bad").body["error"]["code"],
            "invalid-policy-fingerprint"
        );
    }

    #[test]
    fn connection_proposal_rejects_bad_inputs_before_contacting_service() {
        let fingerprint = "a".repeat(64);
        assert_eq!(
            connection_propose_response("third", "adapter", &fingerprint).body["error"]["code"],
            "invalid-role"
        );
        assert_eq!(
            connection_propose_response("primary", "", &fingerprint).body["error"]["code"],
            "invalid-adapter-id"
        );
        assert_eq!(
            connection_propose_response("primary", "adapter\nname", &fingerprint).body["error"]
                ["code"],
            "invalid-adapter-id"
        );
        assert_eq!(
            connection_propose_response("primary", "adapter", "bad").body["error"]["code"],
            "invalid-policy-fingerprint"
        );
    }
    #[test]
    fn oversized_output_returns_one_small_error_document() {
        let response = Response::success("rules.list", json!("x".repeat(IPC_MAX_MESSAGE_BYTES)));
        let (code, body) = response.encode().expect("bounded JSON");
        let decoded: Value = serde_json::from_slice(&body).expect("one JSON document");
        assert_eq!(code, 5);
        assert_eq!(decoded["command"], "rules.list");
        assert_eq!(decoded["error"]["code"], "snapshot-too-large");
        assert!(decoded.get("result").is_none());
    }
    #[test]
    fn security_status_denial_is_reported_without_private_details() {
        let args = vec!["security".to_owned(), "status".to_owned()];
        let response = run_with_summary(
            &args,
            || panic!("unrelated backend"),
            || Err(platform::DnsObservationError::Denied),
        );
        let (exit, bytes) = response.encode().expect("json");
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(exit, 3);
        assert_eq!(body["error"]["code"], "access-denied");
        assert!(!String::from_utf8_lossy(&bytes).contains("private diagnostic"));
    }
}
