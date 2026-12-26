//! Wire-format request and response payload types for production IPC
//! handlers, living in `nrr-shared` so that both server and client crates
//! can reference the same types without crossing the
//! `nrr-ipc-client → nrr-service-runtime` forbidden boundary.
//!
//! The kind-specific validation lives in the
//! `nrr-service-runtime::ipc_handlers::providers::MutationExecutor`
//! impl; this module only defines the wire shapes.
//!
//! These types are deliberately distinct from the domain-shaped DTOs in
//! [`crate::ipc_dto`] (those exist for cross-crate type-checking, not
//! transport) and from internal service-runtime state types. Each
//! handler deserialises an `IpcRequestEnvelope` payload into the
//! matching `*Request` here, transforms, and serialises a `*Response`
//! back to the envelope.
//!
//! Field naming uses kebab-case to stay consistent with
//! `IpcRequestEnvelope` / `IpcResponseEnvelope` (also kebab-case). All
//! types are owned (no borrowed lifetimes).

use serde::{Deserialize, Serialize};

mod browser_policy;
pub use browser_policy::*;

/// A choice for the authenticated caller; requests never name a principal.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpInsightConsentGetRequest {
    pub provider: String,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpInsightConsentSetRequest {
    pub provider: String,
    pub expected_revision: String,
    pub allowed: bool,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct IpInsightConsentResponse {
    pub revision: Option<String>,
    pub allowed: bool,
    /// The service has a mechanism to verify an interactive grant.
    #[serde(default)]
    pub grant_available: bool,
    pub lookup_available: bool,
}

mod dns_compatibility;
pub use dns_compatibility::{
    dns_compatibility_actions, DnsCompatibilityAction, DnsCompatibilityDto,
    DnsCompatibilityIssueDto, DnsCompatibilityRecheckRequest, DnsCompatibilityStatus,
    DnsObservationGetResponse, DnsObservationStartRequest, DnsObservationStatus,
    DnsObservationTicket, DnsResolverReadinessDto, SystemDnsIsolationStatus, SystemDnsPathStatus,
};

use crate::auto_rule::RuleOrigin;
use crate::diagnostics_dto::{
    AuditEntryDto, AuditEntryFilter, DiagnosticsStatusDto, LogEntryDto, LogEntryFilter,
    SecurityAlertDto,
};
use crate::pagination::{PageResult, PaginationParams};
use crate::third_party::ThirdPartyComponentStatus;
use crate::RouteRole;

// ── ContractNegotiate ────────────────────────────────────────────────────────

/// Stable identifier for the kind of client. Used for audit attribution and,
/// where the OS cannot prove what connected, as a self-declaration that can
/// only NARROW what the caller may do — see [`crate::ipc::IpcClientProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractNegotiateClientKind {
    Gui,
    Tray,
    /// The administrative console (`nrr-cli`). It reads and diagnoses; it never
    /// changes policy, and says so on connect.
    Console,
    /// The terminal interface (`nrr-tui`).
    Tui,
    /// The narrow browser Native Messaging adapter.
    BrowserNative,
    /// Dedicated read-only automation client.
    Ctl,
    /// Automation caller confirming its own reviewed rules edit.
    CtlRulesWriter,
    /// Automation caller confirming its own reviewed connection assignment.
    CtlConnectionWriter,
    /// Automation caller confirming a reviewed rules-store rollback alert.
    CtlSecurityWriter,
}

impl ContractNegotiateClientKind {
    /// The profile a caller declaring this kind may hold at most.
    ///
    /// A declaration can only take capability away. On Windows the profile is
    /// PROVEN from the connecting executable, so this narrows an already-known
    /// answer; on Unix nothing proves the executable, so a caller that declares
    /// itself a console is simply held to a console's limits. Neither case lets
    /// a declaration grant anything.
    pub const fn declared_ceiling(self) -> crate::ipc::IpcClientProfile {
        match self {
            Self::Gui => crate::ipc::IpcClientProfile::GuiInteractive,
            Self::Tray => crate::ipc::IpcClientProfile::TrayLightweight,
            Self::Console => crate::ipc::IpcClientProfile::AdminConsole,
            Self::Tui => crate::ipc::IpcClientProfile::Tui,
            Self::BrowserNative => crate::ipc::IpcClientProfile::BrowserNative,
            Self::Ctl => crate::ipc::IpcClientProfile::CtlReadOnly,
            Self::CtlRulesWriter => crate::ipc::IpcClientProfile::CtlRulesWriter,
            Self::CtlConnectionWriter => crate::ipc::IpcClientProfile::CtlConnectionWriter,
            Self::CtlSecurityWriter => crate::ipc::IpcClientProfile::CtlSecurityWriter,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ContractNegotiateRequest {
    pub client_version: u32,
    pub client_kind: ContractNegotiateClientKind,
    #[serde(default)]
    pub supported_features: Vec<String>,
    /// The payload revision this client writes ([`crate::ipc::IPC_CONTRACT_REVISION`]).
    #[serde(default = "crate::ipc::contract_revision_unstated")]
    pub contract_revision: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ContractNegotiateResponse {
    pub server_version: u32,
    pub negotiated_protocol: u32,
    pub session_id: String,
    /// The payload revision this service reads. A service that leaves it out
    /// predates the field, which is what makes it detectable.
    #[serde(default = "crate::ipc::contract_revision_unstated")]
    pub contract_revision: u32,
    /// Semver of the running service binary
    /// (`env!("CARGO_PKG_VERSION")` of `nrr-windows-service`). Carried
    /// over the wire so the GUI can show "Service X.Y.Z vs App
    /// A.B.C" in the compatibility banner without a second probe.
    ///
    /// `#[serde(default)]` keeps the field optional: older services
    /// that don't emit it round-trip as an empty string on newer
    /// clients, and the GUI degrades by showing only the protocol
    /// numbers in that case.
    #[serde(default)]
    pub service_version: String,
}

// ── ServiceHealth ────────────────────────────────────────────────────────────

/// Empty request body for `ServiceHealthGet`. We model it explicitly
/// instead of accepting any JSON — handlers reject malformed bodies
/// uniformly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct ServiceHealthRequest {}

/// Wire-format mirror of the GUI's "service health" surface. `components`
/// carries the aggregator's per-component breakdown, so a `worst_severity` of
/// "degraded" always names what is degraded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ServiceHealthResponse {
    pub service_state: String,
    pub worst_severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_revision_id: Option<String>,
    pub components: Vec<HealthComponentResponse>,
    /// Live fake-IP datapath status. `desired && !running` means the
    /// user's fake-IP toggle is ON but the datapath is down — the GUI
    /// must surface that outage instead of staying silent. Optional
    /// (`#[serde(default)]`): older services omit the field and older
    /// clients ignore it, so the wire schema stays compatible both ways.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip_datapath: Option<FakeIpDatapathDto>,
}

/// Wire mirror of the service's fake-IP datapath probe, carried inside
/// [`ServiceHealthResponse`]. Kebab-case on the wire: `"fake-ip-datapath"`
/// with `"desired"` / `"running"` / `"zombies"` members.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FakeIpDatapathDto {
    /// What the user's toggle last requested.
    pub desired: bool,
    /// Whether a live stack thread is currently attached.
    pub running: bool,
    /// Detached stack threads that ignored the stop grace and are still
    /// being reaped. Non-zero means a start may be deferred.
    pub zombies: u32,
    /// Last platform refusal while the feature remains requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<FakeIpFailureDto>,
}

/// Stable, privacy-bounded reason a requested fake-IP datapath is down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FakeIpFailureDto {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
}

/// One component of the health aggregator, as `HealthReporter::components`
/// reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct HealthComponentResponse {
    pub component: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Opens the `apply` health message when the local resolver could not hand
/// the system DNS back; clients read it through
/// `nrr_client_logic::system_dns::not_restored`.
pub const SYSTEM_DNS_NOT_RESTORED: &str = "system DNS could not be restored";

/// Opens the `adapters` health message (Degraded) while the only DNS server
/// that answers belongs to another VPN: name-based routing is off until a
/// resolver of ours answers again.
pub const DNS_ONLY_FOREIGN_RESOLVER: &str = "only another VPN's DNS server answers";

/// Opens the `policy` health message (Degraded) while a stored rule book cannot
/// be read and the last applied rules stay in force; clients read it through
/// `nrr_client_logic::diagnostics::rules_book_unreadable`.
pub const RULES_BOOK_UNREADABLE: &str = "a stored rule book could not be read";

// ── SnapshotInterfaces ───────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SnapshotInterfacesRequest {
    /// When `true`, the handler asks the adapter monitor to drop its
    /// cached snapshot and re-enumerate adapters synchronously.
    #[serde(default)]
    pub force_refresh: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SnapshotInterfacesResponse {
    /// The live spelling of the OS that enumerated the rows (`"windows-live"`,
    /// `"linux-live"`), or `"fallback-mock"` when they are the deterministic
    /// placeholder set. A reader must treat an unknown spelling as placeholder:
    /// rows presented as this machine's adapters have to be this machine's.
    pub data_source: String,
    pub adapters: Vec<AdapterEntry>,
    /// Runtime routing state for the secondary route role.
    /// Drives the Fail-Closed banner in `InterfacesRoutesSection.qml`.
    /// `None` from older servers / when route-policy hasn't been
    /// resolved yet — the GUI treats `None` as "no banner".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary: Option<SecondaryRouteStateDto>,
    /// Rich, GUI-shaped adapter rows for the live
    /// "Interfaces & routes" list. The thin [`adapters`](Self::adapters)
    /// field above is preserved for back-compat (binding validation,
    /// fail-closed probe); this field carries the enrichment the GUI
    /// needs to re-render the list on every "Refresh interfaces" without
    /// relaunching the process.
    ///
    /// `#[serde(default)]` (empty vec) keeps the wire schema backward
    /// compatible both ways: an older server omits the field (a newer
    /// client reads `[]` → keeps its current list), and a newer server's
    /// payload still deserialises on an older client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<InterfaceRowDto>,
}

/// Saved connection bindings for the identified automation caller. This is
/// read independently from the live adapter snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CtlSavedBindings {
    Present {
        primary: Option<CtlSavedBinding>,
        secondary: Option<CtlSavedBinding>,
    },
    Absent,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlSavedBinding {
    pub stable_id: String,
    pub known_stable_ids: Vec<String>,
    /// Missing on older services; callers must not assume a reconstructible binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_confirmed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlSnapshotInterfacesResponse {
    #[serde(flatten)]
    pub snapshot: SnapshotInterfacesResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_bindings: Option<CtlSavedBindings>,
    /// Fingerprint of the same stored policy snapshot as saved_bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_policy_fingerprint: Option<String>,
}

/// Wire mirror of the enriched adapter row the GUI list
/// renders. Slug strings match the GUI cold-start `interface_rows_json`
/// shape one-to-one, so a live-refresh row renders identically to a
/// cold-start one. The `From<&InterfaceRouteRow>` builder lives in
/// `nrr-platform-windows::interface_rows` (the only crate that sees both
/// the enriched row type and this DTO without crossing a dependency
/// boundary).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InterfaceRowDto {
    pub persistent_id: String,
    pub adapter_name: String,
    pub name: String,
    pub interface_description: String,
    pub interface_type: String,
    /// Human adapter kind slug (`wifi` / `ethernet` / `tunnel` / `virtual` /
    /// `bluetooth` / `other`), decided from OS facts. Empty from a sender
    /// predating it.
    #[serde(default)]
    pub kind: String,
    /// `tun` / `tap` for a link the OS names no driver for; display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_technology: Option<String>,
    pub is_bluetooth_like: bool,
    pub local_ip: String,
    pub gateway: String,
    pub dns_servers: String,
    pub has_default_route: bool,
    /// Whether traffic can actually leave through this interface: a classic
    /// gateway, or a default-style route on it with a real next-hop. Distinct
    /// from `has_default_route`, which the enumeration derives as "a gateway
    /// is present" and which therefore reads `false` for every healthy
    /// gateway-less tunnel (OpenVPN / WireGuard install split-default routes
    /// instead of a gateway). Lets the GUI tell "no way
    /// out" (host-only virtual adapter) from "no gateway, but routed".
    ///
    /// Deliberately three-valued: `None` = the sender did not evaluate it (a
    /// service that predates the field, or a query that failed), which is NOT
    /// the same as `Some(false)` = "evaluated, and there is no way out".
    /// Collapsing the two would let a missing signal manufacture a warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_forwarding_path: Option<bool>,
    /// The sender could not read IP / gateway / DNS for ANY adapter, so every
    /// row's `local_ip` is `"-"` because the query failed — not because the
    /// adapters have no address. Absent on the wire means "the data is real".
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub runtime_data_unavailable: bool,
    /// `"available"` / `"unavailable"` / `"requires-check"`.
    pub availability: String,
    /// `"primary"` / `"secondary"` / `None` when unbound. The service
    /// leaves this `None` on a live refresh; the GUI re-applies the
    /// user's role bindings from its preferences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_role: Option<String>,
    /// `RouteSelectionState` slug (e.g. `"not-selected"`, `"selected"`).
    pub route_state: String,
    pub observed_facts: InterfaceObservedFactsDto,
    pub derived_assessment: InterfaceDerivedAssessmentDto,
    pub recommendation: InterfaceRecommendationDto,
}

/// Observed connectivity facts (kebab-case wire shape).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InterfaceObservedFactsDto {
    pub connectivity_state: String,
    pub external_ip_status: String,
    #[serde(default)]
    pub external_ip: Option<String>,
    pub external_probe_attempted: bool,
    pub external_probe_note: String,
}

/// Heuristic VPN/virtual/service classification (kebab-case).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InterfaceDerivedAssessmentDto {
    pub vpn_tunnel_likelihood: String,
    pub virtual_interface_likelihood: String,
    pub service_interface_likelihood: String,
    pub classification: String,
    pub confidence_percent: u8,
    pub heuristic_only: bool,
    pub signals: Vec<String>,
}

/// Advisory route-role recommendation (kebab-case wire shape).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InterfaceRecommendationDto {
    pub class: String,
    pub confidence: String,
    pub advisory_only: bool,
    pub key_signals: Vec<String>,
    pub excluded_alternatives: Vec<String>,
}

/// Runtime state for the secondary route role. Carried
/// alongside the adapter list so the GUI can render decision-time
/// posture without a separate IPC roundtrip.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SecondaryRouteStateDto {
    /// `true` ⇒ leak protection is on with the "block" failure mode and the
    /// additional adapter is unavailable, so traffic bound for it is being
    /// blocked. Runtime state, not stored policy.
    #[serde(default)]
    pub fail_closed_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AdapterEntry {
    pub persistent_id: String,
    pub adapter_name: String,
    pub ipv6_if_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_address: Option<String>,
    pub name: String,
    pub interface_description: String,
    pub interface_type: String,
    pub oper_status: String,
    /// Up with an IPv4 address and a kind a route can be bound to: what the
    /// service requires of a bound adapter, decided where the adapter was read.
    #[serde(default)]
    pub usable: bool,
}

// ── SnapshotDiagnostics ──────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SnapshotDiagnosticsRequest {
    /// When `true`, the handler additionally pulls a synthetic explain
    /// sample from the diagnostics facade and embeds it in the response.
    /// Reserved for future wiring; today the field is parsed but
    /// the response always carries `explain_sample = None`.
    #[serde(default)]
    pub include_explain_sample: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SnapshotDiagnosticsResponse {
    pub status: DiagnosticsStatusDto,
    /// Reserved: explain sample DTO. Today always `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explain_sample: Option<serde_json::Value>,
}

// ── LogsList / AuditList ─────────────────────────────────────────────────────

// Both page newest-first; `next-cursor` reaches further back in time.

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct LogsListRequest {
    #[serde(default)]
    pub filter: LogEntryFilter,
    #[serde(default)]
    pub pagination: PaginationParams,
}

pub type LogsListResponse = PageResult<LogEntryDto>;

/// Security observations scoped to the caller; `None` means not established.
/// The count is audience-scoped and is not an exact machine-wide total.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlSecuritySummaryResponse {
    pub alerts_readable: Option<bool>,
    pub audit_chain_ok: Option<bool>,
    pub active_alert_count: Option<u32>,
}

/// Minimal machine-wide active alert record for an elevated caller.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlSecurityAlert {
    pub id: String,
    pub kind: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlSecurityAlertsResponse {
    pub alerts: Vec<CtlSecurityAlert>,
    pub audit_chain_ok: Option<bool>,
}

/// Acknowledgement is limited to the exact alert reviewed by an administrator.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlSecurityAckRequest {
    pub alert_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlSecurityAckPreview {
    pub alert: CtlSecurityAlert,
    pub active_rules: std::collections::BTreeMap<String, CtlActiveRulesIdentity>,
    pub confirmation_token: String,
}

pub type CtlActiveRules = std::collections::BTreeMap<String, CtlActiveRulesIdentity>;

/// Identity of one active rule book included in an administrative review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlActiveRulesIdentity {
    pub revision: String,
    pub hash: String,
    /// Complete stored rule book reviewed by the administrator.
    pub rules: crate::rules_json::CanonicalRulesJsonV1,
}

/// A bounded page of fixed diagnostic summaries for the automation client.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlDiagnosticEventsRequest {
    #[serde(default)]
    pub cursor: Option<crate::pagination::PageCursor>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CtlDiagnosticEventKind {
    NetworkChanged,
    DnsNetworkInvalidated,
    DnsClockInvalidated,
    DnsAutomaticRecheckStarted,
    DnsRecheckNetworkChanged,
    DnsNetworkWatchUnavailable,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlDiagnosticEvent {
    pub created_at: i64,
    pub kind: CtlDiagnosticEventKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlDiagnosticEventsResponse {
    pub items: Vec<CtlDiagnosticEvent>,
    pub next_cursor: Option<crate::pagination::PageCursor>,
    pub stale: bool,
}

/// A read-only proposal about one role. It carries no authority to apply it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlConnectionPreviewRequest {
    pub role: crate::RouteRole,
    pub adapter_id: String,
    #[serde(default)]
    pub expected_policy_fingerprint: Option<String>,
}

/// A request to review an assignment against a previously read policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlConnectionProposeRequest {
    pub role: crate::RouteRole,
    pub adapter_id: String,
    pub expected_policy_fingerprint: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unbind: bool,
}

/// A bounded review and its one-use confirmation token.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlConnectionProposeResponse {
    pub role: crate::RouteRole,
    pub adapter_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unbind: bool,
    pub current_adapter_id: Option<String>,
    pub policy_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_policy: Option<FirstPolicyDto>,
    pub confirmation_token: String,
    pub requires_review: bool,
}

/// A request to review a bounded edit to the caller's own rule set.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CtlRulesPreviewRequest {
    pub route: crate::RouteRole,
    pub rule_type: CtlRuleType,
    pub value: String,
    pub base_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_type: Option<CtlRuleMatchType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<CtlRuleAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CtlRuleType {
    /// Backward-compatible shorthand for adding a domain.
    Domain,
    Add,
    Edit,
    Delete,
    Enable,
    Disable,
    SetAction,
    SetComment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CtlRuleAction {
    Route,
    Block,
    VerifyPrimary,
}

impl CtlRuleAction {
    pub fn from_slug(value: &str) -> Option<Self> {
        match value {
            "route" => Some(Self::Route),
            "block" => Some(Self::Block),
            "verify-primary" => Some(Self::VerifyPrimary),
            _ => None,
        }
    }
}

/// Match kinds accepted by the automation client. Overrides are never implicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CtlRuleMatchType {
    Domain,
    Zone,
    ExactIp,
    Subnet,
    IpRange,
    Application,
}

impl CtlRuleMatchType {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Zone => "zone",
            Self::ExactIp => "exact-ip",
            Self::Subnet => "subnet",
            Self::IpRange => "ip-range",
            Self::Application => "application",
        }
    }

    pub fn from_slug(value: &str) -> Option<Self> {
        match value {
            "domain" => Some(Self::Domain),
            "zone" => Some(Self::Zone),
            "exact-ip" => Some(Self::ExactIp),
            "subnet" => Some(Self::Subnet),
            "ip-range" => Some(Self::IpRange),
            "application" => Some(Self::Application),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlRulesPreviewResponse {
    pub route: crate::RouteRole,
    pub rule_type: CtlRuleType,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_type: Option<CtlRuleMatchType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<CtlRuleAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub base_revision: String,
    pub confirmation_token: String,
    pub review_risk_level: ReviewRiskLevel,
    pub requires_review: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CtlConnectionPreviewResponse {
    pub role: crate::RouteRole,
    pub adapter_id: String,
    pub current_adapter_id: Option<String>,
    pub policy_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_policy: Option<FirstPolicyDto>,
    pub requires_review: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuditListRequest {
    #[serde(default)]
    pub filter: AuditEntryFilter,
    #[serde(default)]
    pub pagination: PaginationParams,
}

pub type AuditListResponse = PageResult<AuditEntryDto>;

// ── SecurityAlerts ───────────────────────────────────────────────────────────

/// Payload schema for `MutationKind::SecurityAlertAck` and
/// `MutationKind::SecurityAlertResolve`. Both kinds share the same
/// shape — the executor branches on `mutation_kind`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SecurityAlertMutationPayload {
    pub alert_id: String,
    /// Optional human-readable reason recorded alongside the audit
    /// event. Empty / missing ⇒ a generic system-generated reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The unverified rows the dry-run listed, echoed back: the service
    /// re-signs only those whose content still matches. Absent ⇒ nothing is
    /// adopted, and a key reset stays pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopt_rows: Option<Vec<IntegrityRowRef>>,
}

/// Which signed table an unverified row lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrityRowKind {
    Revision,
    /// The row saying which revision a principal has active.
    ActivePointer,
}

/// A signed row and the content it was shown with. Equality over all four
/// fields is what adoption matches on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct IntegrityRowRef {
    pub row_kind: IntegrityRowKind,
    pub principal: String,
    /// The revision, or the one a pointer selects.
    pub revision_id: String,
    /// Key-independent SHA-256 hex of the row's signed fields.
    pub content_hash: String,
}

/// One row an acknowledgement would adopt, as the dialog lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct UnverifiedRowDto {
    #[serde(flatten)]
    pub row: IntegrityRowRef,
    /// Belongs to the shared baseline rather than one user.
    pub baseline: bool,
    /// Unix seconds: when the revision was created, or the pointer set.
    pub created_at: i64,
    /// Revision source slug; `None` for a pointer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Revision status slug; `None` for a pointer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_count: Option<u32>,
}

// ── AuditChainRestart ────────────────────────────────────────────────────────

/// Payload of `MutationKind::AuditChainRestart`: the digest the dry-run
/// showed, echoed back. The service restarts only while its own verification
/// still yields that digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuditChainRestartPayload {
    pub breaks_digest: String,
}

/// One place the audit chain does not verify.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuditChainBreakDto {
    /// `hash-mismatch`, `seam`, `corrupt-line`, `unreadable-file`,
    /// `tail-truncated`.
    pub kind: String,
    pub file: String,
    /// 1-based line; 0 when the break is not one line.
    pub line: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
}

/// What restarting the audit chain would paper over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuditChainRestartPreviewDto {
    /// All breaks since the last restart; `breaks` lists the first few.
    pub break_count: u64,
    pub breaks: Vec<AuditChainBreakDto>,
    /// Empty when nothing is broken, and then there is nothing to confirm.
    pub breaks_digest: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SecurityAlertsRequest {
    /// Reserved: state filter (`"active"`, `"acknowledged"`,
    /// `"resolved"`, `"all"`). Today the handler always returns active
    /// alerts and ignores the field.
    #[serde(default)]
    pub state_filter: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SecurityAlertsResponse {
    pub alerts: Vec<SecurityAlertDto>,
}

mod rules;
pub use rules::*;
// ── OperationStatusGet ───────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OperationStatusRequest {
    pub operation_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OperationStatusResponse {
    /// `"queued"` / `"running"` / `"completed"` / `"failed"`.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_hint: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<OperationErrorResponse>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OperationErrorResponse {
    pub code: String,
    pub message: String,
    /// Placeholder values for the localized text of `code`; absent when the
    /// refusal needs none.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub args: std::collections::BTreeMap<String, String>,
}

// ── ProductImpactDisableTemporary ────────────────────────────────────────────

/// Same two-phase shape as `MutationSubmitRequest` — dry-run mints a
/// confirmation token (envelope class = `ReadSnapshot`) and confirm
/// consumes it (envelope class = `SafeDisable`). The runtime never
/// disables the apply layer without a fresh user-visible review.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProductImpactDisableRequest {
    /// Free-form reason captured for audit. The handler does not parse
    /// it — operators read it in audit reviews.
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
    /// How long the pause lasts; the confirm must name the reviewed one.
    #[serde(default)]
    pub term: SafeDisableTerm,
}

/// How long a temporary disable lasts. A closed list: no client can ask for a
/// pause that never ends by itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SafeDisableTerm {
    FifteenMinutes,
    OneHour,
    FourHours,
    /// Until the service next starts, a reboot included.
    #[default]
    UntilRestart,
    /// Until the user turns the rules back on.
    UntilResumed,
}

impl SafeDisableTerm {
    /// Every term, in the order the confirmation offers them.
    pub const ALL: [Self; 5] = [
        Self::FifteenMinutes,
        Self::OneHour,
        Self::FourHours,
        Self::UntilRestart,
        Self::UntilResumed,
    ];

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "fifteen-minutes",
            Self::OneHour => "one-hour",
            Self::FourHours => "four-hours",
            Self::UntilRestart => "until-restart",
            Self::UntilResumed => "until-resumed",
        }
    }

    /// Length of a timed term; `None` for the one that ends with the service.
    #[must_use]
    pub const fn window_ms(self) -> Option<i64> {
        const MINUTE_MS: i64 = 60_000;
        match self {
            Self::FifteenMinutes => Some(15 * MINUTE_MS),
            Self::OneHour => Some(60 * MINUTE_MS),
            Self::FourHours => Some(4 * 60 * MINUTE_MS),
            Self::UntilRestart | Self::UntilResumed => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProductImpactDisableDryRunResponse {
    pub review_summary: ReviewSummaryResponse,
    pub confirmation_token: String,
    pub review_risk_level: ReviewRiskLevel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProductImpactDisableConfirmResponse {
    pub operation_id: String,
}

// ── InterfacesRefreshRequest ─────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InterfacesRefreshRequest {}

/// Synchronous: the client blocks until the underlying adapter
/// re-enumeration completes (5-second budget enforced by the
/// production provider impl).
pub type InterfacesRefreshResponse = SnapshotInterfacesResponse;

// ── StatusUpdatesSubscribe ───────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StatusUpdatesSubscribeRequest {
    /// Stable client id chosen by the GUI/Tray (not the per-pipe session id),
    /// so a reconnect of the same client replaces its earlier subscription.
    pub client_id: String,
    /// Last `event_id` the client successfully processed before the
    /// previous disconnect. `None` ⇒ first-time subscribe; the client
    /// will pick up from the current head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_event_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StatusUpdatesSubscribeResponse {
    pub subscription_id: String,
    pub current_event_id: u64,
    /// `true` when the client's `last_seen_event_id` is older than the
    /// oldest event still buffered. The client should issue a
    /// `SnapshotInitialGet` to resync; pushed events from this point
    /// on are *new* events only, the gap is not replayed.
    pub gap_detected: bool,
}

/// Wire `type` of the marker a client reads as "the stream has a hole, re-read
/// the state". The IPC clients make it up on their own gaps; the service sends
/// it when a subscriber falls behind the event ring. It is not a
/// [`StatusUpdateEvent`] variant, so a client that predates the service-sent
/// marker handles it exactly as it handles its own.
pub const PUSH_GAP_EVENT_TYPE: &str = "push-gap";

/// `RevisionStatusChanged::status` of a reset to the baseline. It names no
/// revision: the user's own are gone and the baseline is in force again.
pub const REVISION_STATUS_RESET_TO_BASELINE: &str = "reset-to-baseline";

/// Status events the service pushes to subscribers — to every one, or only to
/// the principal [`StatusUpdateEvent::addressee`] names. New variants append;
/// clients that don't recognise a kind drop it.
///
/// Wire-tagged externally (`tag = "type"`) so a client can demux by
/// reading just the discriminator before deserialising the body. `"type"`
/// rather than `"kind"` keeps the tag clear of any variant's own `kind` field.
#[derive(Clone, Debug, Serialize, Deserialize)]
// `rename_all` renames the VARIANTS only. Without `rename_all_fields` the
// payload fields stay snake_case while every QML reader indexes kebab-case,
// so multi-word fields silently read as undefined.
#[serde(
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    tag = "type"
)]
pub enum StatusUpdateEvent {
    DnsCompatibilityChanged {
        sid: String,
        state: DnsCompatibilityDto,
    },
    /// The protection in force for this principal does not match what their
    /// settings ask for, or is in force because of somebody ELSE's settings.
    ///
    /// Two situations, one event, because the user's question is the same
    /// ("why is my network behaving like this?"):
    /// - `blanket-block-not-armed`: the settings ask for a blanket block, but
    ///   the service does not know the additional link's address and will not
    ///   plan a block that would cut the tunnel it is protecting;
    /// - `machine-wide-cut-by-another-user`: another logged-in principal armed
    ///   protection whose packet-layer half cannot be scoped to one user (the
    ///   WFP packet layer carries no user context), so ICMP and IPv6 are cut
    ///   machine-wide.
    ///
    /// `reason` is a slug — the GUI renders it through `tr()`, never raw.
    ProtectionCoverageChanged { reason: String },
    /// Adapter set changed (interface added/removed/role-changed). The
    /// client should refresh `SnapshotInterfacesGet`.
    AdaptersChanged { data_source: String },
    /// An alert was raised, acknowledged or resolved while the service ran;
    /// clients re-read the list. Everyone's news: a blocking alert refuses
    /// every user's rule changes until someone acknowledges it.
    SecurityAlertsChanged,
    // ── Settings push events ──────────────────────────────────────
    /// A revision row's status changed (candidate → active → superseded
    /// / rolled-back / rejected), or the user was reset to the baseline
    /// ([`REVISION_STATUS_RESET_TO_BASELINE`]). Clients re-read the rules.
    RevisionStatusChanged {
        revision_id: String,
        status: String,
        /// Whose revision it is. `None` for the admin baseline: every user who
        /// has not diverged runs it, so its change is news for all of them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sid: Option<String>,
    },
    /// A SID's routing-pause state flipped. GUI flips the chip / tray
    /// menu without a re-snapshot.
    RoutingPauseStateChanged {
        sid: String,
        paused: bool,
        /// When the pause began (epoch seconds); absent on resume.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paused_at: Option<u64>,
        /// When a temporary pause ends by itself (wall clock, UTC ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resumes_at_ms: Option<i64>,
        /// The pause ends when the service next starts.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        until_restart: bool,
    },
    /// The service-wide `ApplyFailurePolicy` was changed.
    ApplyFailurePolicyChanged { policy: String },
    /// Autostart configuration changed (toggle, registry observation,
    /// or external-override detection). GUI re-renders the General
    /// settings panel. Autostart lives in the user's own registry hive, so
    /// it is only ever that user's news.
    AutostartStateChanged {
        sid: String,
        enabled: bool,
        last_known_state: String,
    },
    /// Retention settings row was rewritten.
    RetentionSettingsChanged,
    // ── Mutation push events ────────────────────────────────────────
    /// A `MutationSubmit` correlation-id reached a new lifecycle phase
    /// (`started`, `completed`, `failed`), so the GUI drives
    /// `MutationsModel.hasInFlight` without polling. Keyed by the caller's
    /// correlation id, matched to the `rpcMutationSubmit` callback.
    MutationProgress {
        /// Caller-supplied correlation id from `rpcMutationSubmit`.
        correlation_id: String,
        /// Mutation kind slug (matches `MutationKind::as_slug`):
        /// `"rules-update"`, `"route-bindings-update"`, etc.
        mutation_kind: String,
        /// One of: `"started"`, `"completed"`, `"failed"`.
        phase: String,
        /// Wire error code for `phase == "failed"` (matches
        /// `IpcErrorCode` slugs).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        /// Placeholder values for the localized text of `error_code`, the same
        /// map `OperationErrorResponse::args` carries; absent when none.
        #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
        error_args: std::collections::BTreeMap<String, String>,
        /// Whose rules the mutation changes. `None` for the admin baseline,
        /// which every un-diverged user runs, and for machine-wide kinds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sid: Option<String>,
    },
    /// A SID's pending auto-rule candidates changed: new offers were parked
    /// for review, or only the count moved. `top_anchor` is the routed host
    /// most of the candidates were seen alongside, used to name the site.
    AutoRuleCandidatesChanged {
        sid: String,
        /// Offers the inbox shows by default — the same number as
        /// `AutoRuleCandidatesListResponse::pending_count`.
        pending_count: u64,
        top_anchor: String,
        /// `true` when the push carries offers the user has not been told
        /// about; `false` when only the count moved, which updates every badge
        /// and raises no notice.
        #[serde(default = "default_true")]
        announces: bool,
    },
    /// This SID's active rules name the same traffic on BOTH routes, with both
    /// copies enabled. Which one wins is then decided by evaluation order
    /// rather than by the user, and nothing in the running policy says so —
    /// hence a notice rather than a screen they would have to visit.
    ///
    /// `sample` is what one of the duplicated rules matches, for a notice that
    /// names something recognisable instead of a bare count.
    RuleDuplicatesDetected {
        sid: String,
        count: u64,
        sample: String,
    },
    /// A host that stalls on the main link did not answer the probe through
    /// the additional one either, so no offer was shown: moving it would change
    /// nothing. Said quietly, in the notice list only — it is somebody else's
    /// outage — so that "why was nothing offered" has an answer.
    HostUnreachableOnBothRoutes { sid: String, host: String },
    /// This SID's link for `role` keeps dropping for a few seconds and coming
    /// back — too briefly for each drop to be announced. Said once, and again
    /// only after the link has stayed up for a while.
    LinkKeepsDropping { sid: String, role: String },
    /// An application rule reached this SID for the first time.
    ///
    /// The route for an application is built from the addresses the service has
    /// SEEN it use, so the app's first contact with each new address has no
    /// route yet, egresses the main link and is refused — that refusal is what
    /// teaches the address. A program with a large address pool spends that as
    /// a run of failures, and one that gives up after the first is simply
    /// broken until it is restarted. The user is told rather than left to
    /// guess.
    AppRuleLearningDestinations { sid: String, apps: Vec<String> },
    /// Programs named like a VPN client sit outside the protected program
    /// folders, so leak protection does not exempt them by name. Published on
    /// change with the caller's whole pending list (empty when the last one
    /// was confirmed or left); the client offers to confirm each as the link
    /// provider, and the snapshot carries the same list for a later connect.
    VpnClientAwaitingConfirmation {
        sid: String,
        clients: Vec<PendingVpnClientDto>,
    },
    /// Leak protection stopped what looks like another VPN reaching its
    /// gateway over the main link. Published on change with the caller's whole
    /// pending list (empty once answered); the client asks whether to let that
    /// VPN through, and the snapshot carries the same list for a later connect.
    VpnGatewayAwaitingConfirmation {
        sid: String,
        gateways: Vec<VpnGatewayDto>,
    },
    /// The additional route (re)connected and the service observed the address
    /// the outside world sees behind it. The tray shows it for a few seconds —
    /// an additional link whose own client cannot report its exit address is
    /// common, and this is the only place the user learns it without leaving
    /// the product.
    ///
    /// Only ever published WITH an address: a probe that found nothing is a
    /// diagnostic, not a notification, so there is no "unknown" spelling here
    /// for a client to have to render.
    SecondaryExternalAddressObserved {
        sid: String,
        /// Human-readable adapter description (the name the interfaces list
        /// shows), so the notice says which link the address belongs to.
        adapter_name: String,
        /// Dotted-quad IPv4 as observed from outside the local NAT.
        external_address: String,
        /// A reconnect inside the quiet period after the previous notice:
        /// the value is current again, but nothing is announced.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        quiet: bool,
    },
    /// The additional route this SID was told the external address of went
    /// down or changed identity, so that address no longer describes it.
    /// Clients stop showing it until the next `SecondaryExternalAddressObserved`.
    SecondaryExternalAddressCleared { sid: String },
    /// A tunnel came up while this SID has no additional route assigned, so
    /// nothing the rules send there can go anywhere.
    ///
    /// Only raised for a tunnel that looks like a PERSONAL VPN. A corporate
    /// client is normally installed by an employer and is not meant to become
    /// the additional route, and telling that user to assign it would be the
    /// product guessing at their IT policy. The two mistakes cost different
    /// amounts: an unwanted notice is dismissed once, a missing one leaves the
    /// user testing against a route that was never assigned.
    UnassignedTunnelDetected {
        sid: String,
        /// Adapter description as the interfaces list shows it, so the notice
        /// can name the connection the user just started.
        adapter_name: String,
    },
    /// The network handed the main link a "local" segment wider than any
    /// local network can be — half the internet, on a hostile access point.
    /// Leak protection keeps blocking it rather than let it through as the
    /// LAN, so devices on that segment stay unreachable while routed traffic
    /// is cut; the user is told which link and which number.
    LocalNetworkTooWide {
        sid: String,
        /// Adapter description as the interfaces list shows it.
        adapter_name: String,
        /// The segment as reported, with its prefix.
        network: String,
    },
    /// The additional route's bound adapter was down and the user's VPN came
    /// up on another one, so the service moved the route there and saved it;
    /// the user is told which connection their rules now use.
    AdditionalConnectionMoved {
        sid: String,
        /// Connection name as the interfaces list shows it.
        adapter_name: String,
    },
    /// A new block episode was recorded for `sid` and survived muting — the
    /// tray shows it as a notice. Fires once per episode (see
    /// `nrr_domain::block_notice`), not once per retried packet: a blocked
    /// application retries hard, and a notice per attempt would be unusable.
    BlockNoticeRaised {
        sid: String,
        /// What the user is told the destination is — the hostname when
        /// known, the raw address otherwise.
        destination: String,
        /// Image name of the process that tried; empty when unknown.
        app: String,
        /// Reason slug (`"route-unavailable"` / `"blocked-by-rule"` / `"ipv6-blocked"` / `"dns-lockdown"` /
        /// `"unattributed"`), drives the notice wording.
        reason: String,
        /// Attempts folded into this episode so far.
        attempts: u64,
        /// Image names of the processes that started `app`, nearest parent
        /// first. Absent when unknown; never paths or command lines.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        launched_by: Vec<String>,
    },
    /// `sid`'s mutes changed — set, lifted or cleared from any surface. The
    /// tray and the main window are separate clients; without this, an answer
    /// given in one reached the other only after a restart.
    BlockNoticeMutesChanged { sid: String },
    /// The set of `sid`'s check verdicts changed: a `?` rule was found not to
    /// open on the link it is written for while the other one answers, or a
    /// verdict was accepted, dismissed or dropped. Clients re-read
    /// `rules.verify.verdicts.list`; the notice goes away at zero.
    VerifyVerdictsChanged {
        sid: String,
        /// Verdicts the user has not dismissed yet.
        pending_count: u64,
    },
    /// `sid`'s confirmations of rules the protection of system programs
    /// refuses changed: granted, taken back, or ended. Clients re-read the
    /// snapshot's `rule-overrides`; `expired` names the values whose term ran
    /// out, so the protection is back for them and the user is told. `cause`
    /// is empty for an ordinary change, `crash-loop` when every confirmation
    /// was withdrawn because the service kept stopping unexpectedly, and
    /// `services-changed` when `expired` names rules whose confirmation no
    /// longer covers what they take.
    RuleOverridesChanged {
        sid: String,
        #[serde(default)]
        expired: Vec<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        cause: String,
    },
    /// Whether this SID's policy is actually being enforced, and what the user
    /// has to do when it is not.
    ///
    /// Exists because "the service is running" and "your rules are in force"
    /// are different facts, and only the first one was ever visible: a binding
    /// the service cannot resolve, or a missing primary, left the product
    /// looking healthy while it routed nothing. Published on CHANGE only —
    /// `status = "ok"` clears a standing notice; the standing value per role
    /// rides `SnapshotInitialResponse::enforcement_status`.
    EnforcementStatusChanged {
        sid: String,
        /// `"ok"` | `"adapter-choice-needed"` | `"adapter-gone"` |
        /// `"adapter-failed"` | `"no-primary-route"` | `"primary-no-way-out"` |
        /// `"no-policy"` | `"secondary-down"` | `"adapters-unreadable"`. A client that does not recognise a value
        /// shows the generic "your rules are not being applied" wording rather
        /// than nothing.
        status: String,
        /// Binding role the status is about (`"primary"` / `"secondary"`);
        /// empty when it is not about one role.
        role: String,
        /// Adapters the user could pick from, by the name the interfaces list
        /// shows. Populated for the statuses that ask the user to choose:
        /// `"adapter-choice-needed"` (too many answer to the saved name) and
        /// `"adapter-gone"` (none does) and `"adapter-failed"` (the bound one
        /// is still installed but its driver will not start).
        #[serde(default)]
        candidates: Vec<String>,
        /// When this status began (wall clock, UTC ms). Unchanged while only
        /// `candidates` change; absent from a service that predates it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since_unix_ms: Option<i64>,
        /// The additional route has not been up since the service started and
        /// the start-up wait is not over: a state to show, not news to announce.
        /// The same status arrives again without it once the wait ends.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        quiet: bool,
    },
    /// Some of this SID's routed destinations are held by another signed-in
    /// user's routing: the machine has one route table, and the user served
    /// longer keeps a destination both want through different links. Never
    /// names that user. Published on change; `count = 0` ends it, and the
    /// standing value rides `SnapshotInitialResponse::routes_held_by_another_user`.
    RoutesHeldByAnotherUser {
        sid: String,
        count: u64,
        /// A few of the destinations, as the user wrote them: an address, or a
        /// network with its prefix.
        #[serde(default)]
        sample: Vec<String>,
    },
    /// What this SID's rules do not route leaves through another signed-in
    /// user's tunnel: that user was served first and sends everything through
    /// it, and the machine has one route table. Names the connection, never
    /// the user. Published on change; `carried = false` ends it, and the
    /// standing value rides `SnapshotInitialResponse::traffic_carried_by_another_user`.
    TrafficCarriedByAnotherUser {
        sid: String,
        carried: bool,
        /// The carrying connection's name as the interfaces list shows it;
        /// empty when the service could not read it.
        #[serde(default)]
        link: String,
    },
    /// The local resolver ended without handing the system DNS back, so name
    /// resolution on this machine may fail until the network is restored.
    /// Everyone's news: the redirect is machine-wide. The standing state rides
    /// the health answer ([`SYSTEM_DNS_NOT_RESTORED`]).
    SystemDnsNotRestored,
    /// This SID's stored rule book cannot be read, so the last applied rules
    /// stay in force and a change does not apply. Published on change only;
    /// `unreadable = false` ends it, and the standing value rides
    /// `SnapshotInitialResponse::rules_book_unreadable`.
    RulesBookUnreadable { sid: String, unreadable: bool },
}

impl StatusUpdateEvent {
    /// The principal this event is ABOUT, when it is about one.
    ///
    /// An event that names a SID in its own payload is, by construction, that
    /// user's news: their pause, their coverage, their tunnel. Broadcasting it
    /// tells every other session what they are doing, and makes every other GUI
    /// react to a change that is not theirs. The bus routes on this answer, so
    /// the two cannot disagree.
    ///
    /// The match is exhaustive on purpose — a new variant does not compile until
    /// someone has said who it belongs to, which is the only way this stays true.
    #[must_use]
    pub fn addressee(&self) -> Option<&str> {
        match self {
            Self::RoutingPauseStateChanged { sid, .. }
            | Self::AutoRuleCandidatesChanged { sid, .. }
            | Self::RuleDuplicatesDetected { sid, .. }
            | Self::HostUnreachableOnBothRoutes { sid, .. }
            | Self::LinkKeepsDropping { sid, .. }
            | Self::AppRuleLearningDestinations { sid, .. }
            | Self::VpnClientAwaitingConfirmation { sid, .. }
            | Self::VpnGatewayAwaitingConfirmation { sid, .. }
            | Self::SecondaryExternalAddressObserved { sid, .. }
            | Self::SecondaryExternalAddressCleared { sid }
            | Self::UnassignedTunnelDetected { sid, .. }
            | Self::LocalNetworkTooWide { sid, .. }
            | Self::AdditionalConnectionMoved { sid, .. }
            | Self::BlockNoticeRaised { sid, .. }
            | Self::DnsCompatibilityChanged { sid, .. }
            | Self::BlockNoticeMutesChanged { sid }
            | Self::VerifyVerdictsChanged { sid, .. }
            | Self::RuleOverridesChanged { sid, .. }
            | Self::EnforcementStatusChanged { sid, .. }
            | Self::RoutesHeldByAnotherUser { sid, .. }
            | Self::TrafficCarriedByAnotherUser { sid, .. }
            | Self::RulesBookUnreadable { sid, .. }
            | Self::AutostartStateChanged { sid, .. } => Some(sid.as_str()),
            // The baseline carries no SID and reaches everyone.
            Self::RevisionStatusChanged { sid, .. } | Self::MutationProgress { sid, .. } => {
                sid.as_deref()
            }
            Self::ProtectionCoverageChanged { .. }
            | Self::AdaptersChanged { .. }
            | Self::SecurityAlertsChanged
            | Self::ApplyFailurePolicyChanged { .. }
            | Self::RetentionSettingsChanged
            | Self::SystemDnsNotRestored => None,
        }
    }
}

/// Wire frame used for *push* delivery of an event on an existing
/// subscription. Wrapped inside an `IpcResponseEnvelope` whose
/// `request_id = ""` and `correlation_id = subscription_id` (per
/// spec).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StatusUpdatePushFrame {
    pub event_id: u64,
    pub event: StatusUpdateEvent,
}

// ── StatusUpdatesPoll (deprecated) ───────────────────────────────────────────

/// Marker request type — accepts any payload shape, the handler does
/// not parse the body. Polling is deprecated by design (push events
/// via `StatusUpdatesSubscribe` are the replacement); the handler always
/// surfaces `RecoveryRequired` so a client trying to poll learns the
/// migration story explicitly.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StatusUpdatesPollRequest {}

// ── RollbackRequest ──────────────────────────────────────────────────────────

/// Two-phase like `ProductImpactDisableRequest`: the dry-run (envelope class
/// `ReadSnapshot`) mints a token bound to this operation and the caller, and
/// the rollback itself must present it. It rolls back the caller's own rules
/// (`UserScopedMutation`), or with `admin_baseline` the shared baseline
/// (`RecoveryAction`, elevation).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RollbackRequest {
    /// `None` ⇒ rollback to LKG.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_revision_id: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub admin_baseline: bool,
}

/// One of three answers: a `target` with the token that rolls back to it;
/// neither (there is nothing to roll back to); or the `error` that stops it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RollbackDryRunResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<RollbackTargetDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OperationErrorResponse>,
}

/// The revision a rollback restores, as the user remembers it: when it was
/// in effect and how many rules of their own it held.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RollbackTargetDto {
    pub revision_id: String,
    /// Unix epoch seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<i64>,
    pub rule_count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RollbackResponse {
    pub operation_id: String,
}

// ── SnapshotInitial ──────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SnapshotInitialRequest {}

/// Bundles everything the GUI's first render needs in a single
/// round-trip. Server-side composer; per-section handlers can also be
/// called individually.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SnapshotInitialResponse {
    #[serde(default)]
    pub dns_compatibility: DnsCompatibilityDto,
    pub health: ServiceHealthResponse,
    pub adapters: SnapshotInterfacesResponse,
    pub diagnostics: DiagnosticsStatusDto,
    pub active_alerts_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_revision_id: Option<String>,
    /// Per-SID route policy snapshot for the calling user.
    /// `None` if the GUI has not yet sent a `RoutePolicyUpdate` for this
    /// SID — the caller is expected to drive the migration flow in that
    /// case (read `MigrationStatusGet` first).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_policy: Option<RoutePolicyDto>,
    /// For a caller with no `route_policy` yet: what its first save starts
    /// from. Absent once a policy is stored. Wire key: `first-policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_policy: Option<FirstPolicyDto>,
    // ── Settings snapshot ────────────────────────────────────────────
    /// Compact summaries of pending and recent revisions (most recent
    /// candidate + last few terminal entries). Empty on fresh installs
    /// or when `PolicyManager::pending_revisions` returns an empty list.
    #[serde(default)]
    pub pending_revisions: Vec<RevisionSummaryDto>,
    /// Id of the most recent superseded revision suitable for rollback.
    /// `None` until a second activation has supplied an LKG.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_known_good: Option<String>,
    /// Active service-wide `ApplyFailurePolicy`. `None` is treated by
    /// the GUI as the default `"all-or-nothing"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_failure_policy: Option<ApplyFailurePolicyDto>,
    /// Whether the calling SID is currently routing-paused.
    #[serde(default)]
    pub routing_paused: bool,
    /// When the caller's pause began (epoch seconds); absent while not paused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_paused_at: Option<u64>,
    /// When the caller's temporary pause ends by itself (wall clock, UTC ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_pause_resumes_at_ms: Option<i64>,
    /// The caller's pause ends when the service next starts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub routing_pause_until_restart: bool,
    /// Caller's autostart configuration with the most recent registry
    /// observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart: Option<AutostartDto>,
    /// Active retention policy (singleton row). `None` during recovery
    /// when the storage layer is not yet open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_settings: Option<RetentionSettingsDto>,
    /// Application rules whose exe could not be resolved
    /// to an on-disk path (app not installed / not running / not in App
    /// Paths), so their per-process `ALE_APP_ID` filter was not built and the
    /// rule is silently unenforced. Each entry is the rule's app pattern
    /// (e.g. `"ab.exe"`), sorted + deduped. Surfaced so the GUI can show a
    /// banner. Empty when every app rule resolved (or there are none). Wire
    /// key: `unenforced-app-rules`.
    #[serde(default)]
    pub unenforced_app_rules: Vec<String>,
    /// Why some of `unenforced_app_rules` are not applied: the entry, then a
    /// protection reason slug (`ProtectionReason`) or `other-users-folder`.
    /// An entry absent here found no program. Wire key:
    /// `unenforced-app-reasons`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub unenforced_app_reasons: std::collections::BTreeMap<String, String>,
    /// Application rules whose program IS found but whose traffic the rule
    /// carries none of: the entry, then why (`AppTrafficElsewhere` slug). Kept
    /// apart from `unenforced_app_rules` so a client that does not know this
    /// field never reads such a rule as a missing program. Wire key:
    /// `unrouted-app-rules`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub unrouted_app_rules: std::collections::BTreeMap<String, String>,
    /// How many secondary-destined IPs the "smart"
    /// kill-switch excluded from its per-IP pin/block set this compute because
    /// the shared-IP census saw them on direct (non-rule) hosts too. `0` under
    /// the strict policy, while the leak-guard is disarmed, or when nothing is
    /// shared. Surfaced so the GUI can warn "kill-switch strictness reduced
    /// for N shared IPs". Wire key: `kill-switch-shared-ip-exemptions`.
    #[serde(default)]
    pub kill_switch_shared_ip_exemptions: u32,
    /// The excluded addresses themselves (dotted-quad IPv4 strings), for the
    /// GUI's "show details" list next to the warning above. Capped well below
    /// `kill_switch_shared_ip_exemptions` when the exclusion set is large — the
    /// count is always exact, this list may be a prefix of it. Empty when the
    /// count is zero. Wire key: `kill-switch-shared-ip-exemption-addresses`.
    #[serde(default)]
    pub kill_switch_shared_ip_exemption_addresses: Vec<String>,
    /// Whether blocking everything is currently armed for any active user
    /// (leak protection `everything` + the secondary adapter unresolved —
    /// e.g. it vanished after a reboot). The
    /// GUI shows a warning banner: unknown traffic is being cut until the VPN
    /// reconnects / the adapter is re-bound. Dismissible via a UI preference —
    /// deliberately running the service with the VPN down is a legitimate
    /// setup. Wire key: `kill-switch-block-all-armed`.
    #[serde(default)]
    pub kill_switch_block_all_armed: bool,
    /// Everything is held because the additional link cannot be found: what
    /// the "the internet waits" banner shows. The catch-all over a live tunnel
    /// arms the block-all above but is not this. Wire key:
    /// `kill-switch-holding-for-outage`.
    #[serde(default)]
    pub kill_switch_holding_for_outage: bool,
    /// Standing network filters on the machine, every signed-in user's
    /// together. Wire key: `protection-filters-on-machine`.
    #[serde(default)]
    pub protection_filters_on_machine: u32,
    /// The machine holds more filters than the platform's filtering service
    /// is known to stay stable under; the window and the terminal warn. Wire
    /// key: `protection-filters-high`.
    #[serde(default)]
    pub protection_filters_high: bool,
    /// Where the caller's APPLIED rules are enforced differently from how they
    /// read, as the last filter compute found it. Empty when nothing
    /// conflicts. Wire key: `rule-conflicts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_conflicts: Vec<RuleConflictDto>,
    /// The caller's standing `EnforcementStatusChanged` reports, one per role,
    /// as last published. The push fires on change only, so a client that
    /// connects later learns the current state from here. Empty when nothing
    /// was reported yet. Wire key: `enforcement-status`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforcement_status: Vec<EnforcementStatusDto>,
    /// The caller's standing `RoutesHeldByAnotherUser` report, for a client
    /// that connects after the push. Absent when nothing of theirs is held.
    /// Wire key: `routes-held-by-another-user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_held_by_another_user: Option<RoutesHeldDto>,
    /// The caller's standing `TrafficCarriedByAnotherUser` report, for a
    /// client that connects after the push. Absent while their traffic takes
    /// their own route. Wire key: `traffic-carried-by-another-user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_carried_by_another_user: Option<TrafficCarriedDto>,
    /// Whether the caller's own stored rule book cannot be read, so the last
    /// applied rules stay in force: the standing twin of
    /// `RulesBookUnreadable`. Wire key: `rules-book-unreadable`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rules_book_unreadable: bool,
    /// Rules in the caller's revision in force, 0 when none is; absent from a
    /// service that does not count them. Wire key: `active-rule-count`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_rule_count: Option<u32>,
    /// Enabled rules of the additional route in that revision; absent from a
    /// service that does not count them. Wire key:
    /// `active-secondary-rule-count`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_secondary_rule_count: Option<u32>,
    /// The caller's programs named like a VPN client that leak protection does
    /// not trust by place, awaiting confirmation as the link provider — the
    /// standing twin of `VpnClientAwaitingConfirmation`. Wire key:
    /// `pending-vpn-clients`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_vpn_clients: Vec<PendingVpnClientDto>,
    /// The standing twin of `VpnGatewayAwaitingConfirmation`. Wire key:
    /// `pending-vpn-gateways`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_vpn_gateways: Vec<VpnGatewayDto>,
    /// The gateways the caller let through, for the list they revoke from.
    /// Wire key: `confirmed-vpn-gateways`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_vpn_gateways: Vec<VpnGatewayDto>,
    /// The caller's rules applied despite the protection of system programs
    /// and folders, each with its term. Wire key: `rule-overrides`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_overrides: Vec<RuleOverrideDto>,
}

/// The payload of [`StatusUpdateEvent::RoutesHeldByAnotherUser`] without the SID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RoutesHeldDto {
    pub count: u64,
    #[serde(default)]
    pub sample: Vec<String>,
}

/// The payload of [`StatusUpdateEvent::TrafficCarriedByAnotherUser`] without
/// the SID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TrafficCarriedDto {
    pub carried: bool,
    #[serde(default)]
    pub link: String,
}

/// One role's standing enforcement report: the payload of the last
/// [`StatusUpdateEvent::EnforcementStatusChanged`] for it, without the SID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EnforcementStatusDto {
    pub status: String,
    pub role: String,
    #[serde(default)]
    pub candidates: Vec<String>,
    /// When this status began (wall clock, UTC ms); see the push's field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix_ms: Option<i64>,
    /// See the push's field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiet: bool,
}

/// One rule enforced differently from how it reads: because of another rule
/// that shares its addresses, or because its shape cannot be enforced. Rule values and addresses come from the caller's
/// own rules and address cache, which the on-screen views already show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RuleConflictDto {
    pub kind: RuleConflictKind,
    /// The rule enforced differently: the route (`literal-block-overrides-route`)
    /// or the Block (`block-leaks-shared-address`).
    pub rule_id: String,
    /// That rule as the rules table shows it (`*.x` for a suffix).
    pub rule_value: String,
    /// One affected address.
    pub ip: String,
    /// How many addresses of the rule are affected, `ip` included.
    pub count: u32,
    /// The literal-IP Block that wins (`literal-block-overrides-route` only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub other_rule_id: String,
    /// The route's host at `ip`, or the host left unblocked.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// The narrowly routed host (or literal address) that keeps `ip` open
    /// (`block-leaks-shared-address` only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub via_host: String,
    /// The application the rule names (`unsupported-rule-shape`,
    /// `protected-target`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app: String,
    /// Why a protected rule is not applied, as the slug of
    /// `nrr_domain::protected_places::ProtectionReason` (`protected-target`
    /// only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleConflictKind {
    /// A literal-IP Block drops an address a route rule's host resolves to.
    LiteralBlockOverridesRoute,
    /// A Block leaves an address open because a narrower route names another
    /// host on it, so the Block's own host on that address stays reachable.
    BlockLeaksSharedAddress,
    /// A rule names both an application and an address, which enforcement
    /// cannot scope to the application, so the rule is not enforced at all.
    /// `ip` is empty and `count` zero: no address was acted on.
    UnsupportedRuleShape,
    /// A network rule holds more narrower rules than can be carved out of it,
    /// so it covers its whole network and they lose to it. `ip` is empty and
    /// `count` zero.
    NetworkCarvingOverCap,
    /// A stored rule denies a program the system needs, or sends it over the
    /// additional route, so it is not applied; `reason` says which protection.
    /// `ip` is empty and `count` zero.
    ProtectedTarget,
    /// A protected rule written with `+override`: it asks to apply anyway and
    /// waits for its owner to confirm it, or to confirm it again because it
    /// now takes a critical program the confirmation did not name. `reason`
    /// says which protection. `ip` is empty and `count` zero.
    OverrideNeedsConfirmation,
    /// A rule by folder covers the first `count` programs of a folder that
    /// holds more; the rest are not covered. `ip` is empty.
    FolderOverCap,
    /// A rule by path names a folder in another user's profile, which is
    /// never read for its owner, so it is not applied. `ip` is empty and
    /// `count` zero.
    OtherUsersFolder,
}

/// Compact summary of a revision row surfaced in
/// `SnapshotInitialResponse.pending_revisions`. Field shape mirrors a
/// subset of `nrr-storage::RevisionRecord`; the full
/// `rules_json` payload stays inside the storage layer.
///
/// `status` slug values: `"candidate" | "active" | "superseded" |
/// "rolled-back" | "rejected"` (matches
/// `nrr-domain::rules_revision::RevisionStatus::as_slug`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RevisionSummaryDto {
    pub revision_id: String,
    pub status: String,
    pub source: String,
    pub correlation_id: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<String>,
    pub content_hash: String,
}

mod route_policy;
pub use route_policy::*;
mod settings;
pub use settings::*;
mod diagnostics;
pub use diagnostics::*;
mod stability;
pub use stability::*;
mod traffic;
pub use traffic::*;
mod suggestions;
pub use suggestions::*;
mod vpn_gateways;
pub use vpn_gateways::*;
mod recent_changes;
pub use recent_changes::*;
mod conn_history;
pub use conn_history::*;
mod site_check;
pub use site_check::*;
mod managed_policy;
pub use managed_policy::*;
mod app_path_coverage;
pub use app_path_coverage::*;
mod rule_override;
pub use rule_override::*;
// ── Serde defaults shared by more than one payload group ─────────────────
//
// A default named by two groups belongs to neither: a child module cannot
// reach a sibling's private item, and the glob re-export carries public
// items only. Here every group sees them through `use super::*`.

fn default_true() -> bool {
    true
}

/// Wire default for `shared_ip_policy`: `majority-of-ip` (balanced). Kept in
/// sync with `nrr_domain::shared_ip::SharedIpPolicy::default().as_slug()`.
fn shared_ip_policy_default() -> String {
    "majority-of-ip".to_string()
}

/// Every `shared_ip_policy` slug the service accepts, for the allow-lists of
/// its mirrors. Pinned 1:1 with `nrr_domain::shared_ip::SharedIpPolicy`.
pub const SHARED_IP_POLICY_SLUGS: [&str; 3] =
    ["majority-of-ip", "majority-of-rules", "any-rule-domain"];

// Probing bounds a peer that omits them agrees to. The same three numbers live
// in the stored row (`nrr-storage::route_bindings`) and in the QML defaults
// table, which cannot read Rust; `the_probe_defaults_agree_across_the_wire_and_
// the_stored_row` and `the_qml_defaults_table_mirrors_the_wire_probe_defaults`
// hold those copies to these.
fn default_probe_timeout_ms() -> u32 {
    1500
}
fn default_probe_max_targets() -> u32 {
    8
}
fn default_probe_repeat_secs() -> u32 {
    300
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
