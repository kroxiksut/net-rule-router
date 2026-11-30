//! Evidence reported by the service, separate from policy enforcement.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApplicationRecoveryOutcome {
    #[default]
    Unknown,
    InProgress,
    Applied,
    Incomplete,
    Stale,
    Restored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApplicationRecoveryAttempt {
    Apply,
    Restore,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApplicationRecoveryComponentOutcome {
    #[default]
    Unknown,
    InProgress,
    Applied,
    Incomplete,
    Stale,
    NotRequired,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApplicationRecoveryAction {
    #[default]
    None,
    RestoreNetwork,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApplicationRecoveryComponents {
    pub filters: ApplicationRecoveryComponentOutcome,
    pub routes: ApplicationRecoveryComponentOutcome,
    pub dns: ApplicationRecoveryComponentOutcome,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApplicationRecoveryCard {
    pub outcome: ApplicationRecoveryOutcome,
    pub attempt: Option<ApplicationRecoveryAttempt>,
    pub components: ApplicationRecoveryComponents,
    pub recovery_action: ApplicationRecoveryAction,
}
