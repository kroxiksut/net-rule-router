//! Presentation of the configured managed-policy state. Authority stays with
//! the service, and an unavailable or inconsistent status never implies that
//! management is disabled or enforcement is verified.

use nrr_shared::ipc_payloads::{
    ManagedPolicyChangeRequest, ManagedPolicyStatusResponse, ManagedPolicyTransitionPhaseDto,
};

fn valid_revision(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 19
        && value
            .parse::<i64>()
            .is_ok_and(|revision| revision >= 0 && revision.to_string() == value)
}

/// Build a conditional administrative change from the status the caller saw.
/// The service remains the authority for canonical OS account verification.
pub fn managed_policy_change(
    status: &ManagedPolicyStatusResponse,
    reviewed_revision: &str,
    enabled: bool,
    owner_input: &str,
) -> Option<ManagedPolicyChangeRequest> {
    let view = managed_policy_view(Some(status));
    if !view.configuration_supported || status.revision != reviewed_revision {
        return None;
    }
    let owner = if enabled {
        owner_input
    } else {
        if !status.enabled {
            return None;
        }
        view.owner.as_deref()?
    };
    let decimal = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    let valid_owner = if let Some(sid) = owner.strip_prefix("S-1-") {
        sid.contains('-') && sid.split('-').all(decimal)
    } else {
        owner
            .strip_prefix("unix:uid:")
            .or_else(|| owner.strip_prefix("mac:uid:"))
            .is_some_and(decimal)
    };
    if owner.len() > 184 || !valid_owner {
        return None;
    }
    Some(ManagedPolicyChangeRequest {
        expected_revision: status.revision.clone(),
        enabled,
        selected_owner: Some(owner.to_owned()),
    })
}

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
        configuration_supported: status.configuration_supported
            && !status.recovery_required
            && valid_revision(&status.revision),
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
