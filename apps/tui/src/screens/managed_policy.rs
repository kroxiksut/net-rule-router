//! Read-only service status, shared by the rules and settings screens.

use nrr_client_logic::managed_policy::{managed_policy_view, ManagedPolicyView};
use nrr_ipc_client::{ipc_operation_timeout, IpcClient};
use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_payloads::ManagedPolicyStatusResponse;
use serde_json::json;

use crate::backend::{Job, Reply};
use crate::i18n::{key, Key};
use crate::state::AppState;

pub const TITLE: Key = key("managed-policy.title", "Managed routing policy");
pub const UNKNOWN: Key = key("managed-policy.mode.unknown", "Policy status unavailable");
pub const INDEPENDENT: Key = key("managed-policy.mode.independent", "Independent rule books");
pub const MANAGED: Key = key("managed-policy.mode.managed", "Managed policy configured");
pub const OWNER: Key = key("managed-policy.owner", "Selected policy owner: {owner}");
pub const MEMBER_HELP: Key = key("managed-policy.member-help", "Only the appointed owner can change the managed rules. You can ask the owner to review an address.");
pub const OWNER_HELP: Key = key(
    "managed-policy.owner-help",
    "Your account is the appointed policy owner.",
);
pub const INDEPENDENT_HELP: Key = key(
    "managed-policy.independent-help",
    "Managed mode is off. Each user keeps their own rules.",
);
pub const ACTIVATION_UNAVAILABLE: Key = key(
    "managed-policy.activation-unavailable",
    "Managed mode is currently unavailable. Each user keeps their own rules even if an owner is selected.",
);
pub const CONFIGURATION_UNAVAILABLE: Key = key(
    "managed-policy.configuration-unavailable",
    "Changes to managed mode are currently unavailable.",
);
pub const RECOVERY_REQUIRED: Key = key(
    "managed-policy.recovery-required",
    "Managed policy recovery is required. Rule changes, new requests and request decisions are paused until recovery completes.",
);
pub const VERIFICATION_UNCONFIRMED: Key = key(
    "managed-policy.verification-unconfirmed",
    "Enforcement of this configured mode has not been confirmed.",
);
pub const TRANSITION_NOTE: Key = key(
    "managed-policy.transition.note",
    "The journal does not confirm current network protection.",
);

pub fn transition_key(phase: &str) -> Option<Key> {
    Some(match phase {
        "prepared" => key(
            "managed-policy.transition.prepared",
            "Last recorded step: prepared",
        ),
        "guarded" => key(
            "managed-policy.transition.guarded",
            "Last recorded step: guard recorded",
        ),
        "applying" => key(
            "managed-policy.transition.applying",
            "Last recorded step: applying",
        ),
        "verified" => key(
            "managed-policy.transition.verified",
            "Last recorded step: verification recorded",
        ),
        "committed" => key(
            "managed-policy.transition.committed",
            "Last recorded step: committed",
        ),
        "restored" => key(
            "managed-policy.transition.restored",
            "Last recorded step: restored",
        ),
        _ => return None,
    })
}

pub fn mode_key(mode: &str) -> Key {
    match mode {
        "independent" => INDEPENDENT,
        "managed" => MANAGED,
        _ => UNKNOWN,
    }
}

pub fn view(app: &AppState) -> ManagedPolicyView {
    managed_policy_view(current_status(app))
}

pub fn current_status(app: &AppState) -> Option<&ManagedPolicyStatusResponse> {
    app.rules.managed_policy_status.as_ref().filter(|_| {
        app.rules.managed_policy_status_available
            && app.rules.managed_policy_status_generation == app.dns_connection_generation
            && app.link.is_connected()
    })
}

pub fn adopt(app: &mut AppState, status: Option<ManagedPolicyStatusResponse>) {
    app.rules.managed_policy_status_available =
        managed_policy_view(status.as_ref()).mode != "unknown";
    let verified = status
        .as_ref()
        .filter(|_| app.rules.managed_policy_status_available);
    crate::screens::suggestions::managed_policy_status_changed(app, verified);
    if app.rules.managed_policy_status_available {
        app.rules.managed_policy_status = status;
        app.rules.managed_policy_status_generation = app.dns_connection_generation;
    }
}

pub fn status_job(generation: u64) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        let op = IpcOperationName::ManagedPolicyStatusGet;
        let response = client
            .call(op, json!({}), ipc_operation_timeout(op))
            .ok()
            .and_then(|value| serde_json::from_value::<ManagedPolicyStatusResponse>(value).ok());
        Reply::new(move |app| {
            if app.dns_connection_generation == generation {
                adopt(app, response);
            }
        })
    })
}
