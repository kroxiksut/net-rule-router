//! Presentation of the configured managed-policy state. Authority stays with
//! the service, and an unavailable or inconsistent status never implies that
//! management is disabled or enforcement is verified.

use nrr_shared::ipc_payloads::{ManagedPolicyStatusResponse, ManagedPolicyTransitionPhaseDto};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedPolicyView {
    pub mode: &'static str,
    pub owner: Option<String>,
    pub can_request: bool,
    pub rules_locked: bool,
    pub configuration_supported: bool,
    pub enforcement_confirmed: bool,
    pub recovery_required: bool,
    /// A journal entry describes the last recorded step, not live enforcement.
    pub last_transition_phase: Option<&'static str>,
}

pub fn managed_policy_view(status: Option<&ManagedPolicyStatusResponse>) -> ManagedPolicyView {
    let unknown = ManagedPolicyView {
        mode: "unknown",
        owner: None,
        can_request: false,
        rules_locked: false,
        configuration_supported: false,
        enforcement_confirmed: false,
        recovery_required: false,
        last_transition_phase: None,
    };
    let Some(status) = status else {
        return unknown;
    };
    let owner = status
        .selected_owner
        .as_ref()
        .filter(|name| !name.is_empty())
        .cloned();
    if (status.enabled && owner.is_none()) || (!status.enabled && status.caller_is_owner) {
        return unknown;
    }
    let restricted = status.enabled && !status.caller_is_owner;
    ManagedPolicyView {
        mode: if status.enabled {
            "managed"
        } else {
            "independent"
        },
        owner,
        can_request: restricted && !status.recovery_required,
        rules_locked: restricted || status.recovery_required,
        configuration_supported: status.configuration_supported && !status.recovery_required,
        enforcement_confirmed: status.enforcement_confirmed && !status.recovery_required,
        recovery_required: status.recovery_required,
        last_transition_phase: status
            .recovery_required
            .then_some(status.last_transition_phase)
            .flatten()
            .and_then(|phase| {
                use ManagedPolicyTransitionPhaseDto::*;
                match phase {
                    Prepared => Some("prepared"),
                    Guarded => Some("guarded"),
                    Applying => Some("applying"),
                    Verified => Some("verified"),
                    Committed => Some("committed"),
                    Restored => Some("restored"),
                    Unknown => None,
                }
            }),
    }
}
