use core::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub mod browser_dns_settings;

/// The line a runtime prints when it comes up, and the one naming what that
/// runtime is responsible for.
///
/// They live here, in the contracts crate every runtime already depends on,
/// because the background service needed exactly these two strings and nothing
/// else from `nrr-application` — and that one unused-in-practice dependency was
/// enough to link 5423 lines of UI and preview code into a service running as
/// LocalSystem. A shared string does not justify a shared dependency edge.
pub fn runtime_boot_banner(component: &str) -> String {
    format!(
        "{} {component} starting",
        crate::product_identity::PRODUCT_NAME
    )
}

/// What this process does — printed under the banner. The service carries the
/// routing engine, enforcement and the kill switch, so the old wording
/// ("starts without routing business logic") was a statement about the code
/// that stopped being true long ago; a boot line that lies is worse than none.
pub fn runtime_boot_role_message(component: &str) -> String {
    match component {
        "service" => "Applies and enforces the routing policy.".to_string(),
        _ => "Presents the routing policy; the background service enforces it.".to_string(),
    }
}

/// A cache discriminator combining the crate version and rules-file schema.
///
/// Anything that persists decoded payloads (the GUI's snapshot cache) stores it
/// alongside the data and refuses what does not match. This is not a DTO
/// schema hash or IPC negotiation: changing a DTO alone does not change it.
/// Wire compatibility is gated separately by the IPC protocol and contract
/// revision. Cache-affecting changes must consider invalidation explicitly.
pub fn contract_fingerprint() -> String {
    format!(
        "{}/rules-{}",
        env!("CARGO_PKG_VERSION"),
        rules_json::RULES_JSON_SCHEMA_VERSION
    )
}

pub mod app_identity;
pub mod app_path;
pub mod application_recovery;
pub mod auto_rule;
pub mod client_error_codes;
pub mod diagnostics_dto;
pub mod display_text;
pub mod dns_name;
pub mod docs_location;
pub mod eula;
pub mod first_run_sheet;
pub mod glob;
pub mod initiator_evidence;
pub mod ip_block;
pub mod ipc;
pub mod ipc_dto;
pub mod ipc_payloads;
pub mod ipc_transport;
pub mod ipc_wire;
pub mod launcher_rpc;
pub mod local_dns_suffixes;
pub mod localization;
pub mod merge_dto;
pub mod pagination;
pub mod platform_profile;
pub mod preset_parser;
pub mod product_identity;
pub mod recovery_script;
pub mod rule_value_class;
pub mod rules_json;
pub mod rules_overlap;
pub mod site_notice;
pub mod system_info;
pub mod user_paths;
pub mod user_settings;
pub mod version_order;
pub mod wire_fields;
// Descriptors + integrity status of the binaries we ship from third parties
// (today: WireGuard LLC's Wintun, Windows only). The GUI renders these, so
// the shapes belong to the wire contract; the port that fills them lives in
// `nrr-platform-api`.
pub mod third_party;
pub use auto_rule::{AutoRuleReason, RuleOrigin};
pub use ipc::{
    ipc_lifecycle_stages, ipc_operation_catalog, CompatibilityClientBehavior, IpcClientProfile,
    IpcContractVersionPolicy, IpcCorrelationModel, IpcCorrelationSource, IpcDataDeliveryKind,
    IpcEnvelopeField, IpcEnvelopePayloadBoundary, IpcExecutionModel, IpcIdempotencyClass,
    IpcInteractionClass, IpcLifecycleStage, IpcOperationName, IpcOperationSpec, IpcRetryPolicy,
    IpcStateUpdateModel, IpcUpdateModel, IpcVersionCompatibilityMatrix,
    IpcVersionCompatibilityRule, VersionCompatibilityCase, IPC_CONTRACT_VERSION_POLICY,
    IPC_CORRELATION_MODEL, IPC_ENVELOPE_PAYLOAD_BOUNDARY, IPC_RETRY_POLICY, IPC_STATE_UPDATE_MODEL,
    IPC_VERSION_COMPATIBILITY_MATRIX,
};
pub use ipc_dto::ReviewRiskLevel;
pub use ipc_transport::{
    ipc_endpoint_security_specs, CallerIdentityCheck, IpcAclPolicy, IpcAclPrincipal,
    IpcCallerIdentityPolicy, IpcDegradationBehavior, IpcEndpointAccessClass, IpcEndpointName,
    IpcEndpointSecuritySpec, IpcFailureAndDegradationPolicy, IpcFailureMode, IpcFailurePolicyRule,
    IpcTransportKind, IPC_ACL_POLICY, IPC_CALLER_IDENTITY_POLICY,
    IPC_FAILURE_AND_DEGRADATION_POLICY, IPC_TRANSPORT_KIND, SERVICE_ENDPOINT_ADDRESS,
};
pub use localization::{
    load_locale_catalog, load_locale_descriptors, load_locale_map, load_locale_reports,
    load_locale_state, load_tray_locale_catalog, resolve_catalog_text, translate_or,
    LocaleDescriptor, LocaleLoadReport, LocaleLoadState, LocaleLoadStatus, LocaleSource,
    LOCALE_SCHEMA_VERSION,
};

mod shell;
pub use shell::*;
mod adapters;
pub use adapters::*;
mod routing;
pub use routing::*;
mod startup;
pub use startup::*;
mod shell_model;
pub use shell_model::*;
