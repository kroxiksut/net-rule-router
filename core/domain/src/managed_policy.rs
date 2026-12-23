//! Machine-wide managed policy selection, independent of OS and transport.

use crate::user_principal::UserPrincipal;

/// A selected owner can be recorded before enabling management and retained
/// after disabling it. The effective owner exists only in managed mode.
/// The service must verify the account through the OS and authenticate the
/// administrator before persisting a selection constructed here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManagedPolicyConfiguration {
    enabled: bool,
    selected_owner: Option<UserPrincipal>,
}

/// A durable configuration read and its administrative revision. Even if a
/// later transition returns to the same mode and owner, the earlier read no
/// longer authorizes a conditional write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedPolicySnapshot {
    configuration: ManagedPolicyConfiguration,
    revision: u64,
}

impl ManagedPolicySnapshot {
    pub fn new(configuration: ManagedPolicyConfiguration, revision: u64) -> Self {
        Self {
            configuration,
            revision,
        }
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub const fn configuration(&self) -> &ManagedPolicyConfiguration {
        &self.configuration
    }

    pub const fn enabled(&self) -> bool {
        self.configuration.enabled()
    }

    pub fn selected_owner(&self) -> Option<&UserPrincipal> {
        self.configuration.selected_owner()
    }

    pub fn effective_owner(&self) -> Option<&UserPrincipal> {
        self.configuration.effective_owner()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedPolicyConfigurationError {
    OwnerRequired,
    InvalidOwner,
}

impl ManagedPolicyConfiguration {
    pub fn new(
        enabled: bool,
        selected_owner: Option<UserPrincipal>,
    ) -> Result<Self, ManagedPolicyConfigurationError> {
        if enabled && selected_owner.is_none() {
            return Err(ManagedPolicyConfigurationError::OwnerRequired);
        }
        if selected_owner
            .as_ref()
            .is_some_and(|owner| !owner.has_valid_os_user_key())
        {
            return Err(ManagedPolicyConfigurationError::InvalidOwner);
        }
        Ok(Self {
            enabled,
            selected_owner,
        })
    }

    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn selected_owner(&self) -> Option<&UserPrincipal> {
        self.selected_owner.as_ref()
    }

    pub fn effective_owner(&self) -> Option<&UserPrincipal> {
        self.selected_owner().filter(|_| self.enabled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_policy_cannot_be_enabled_without_a_concrete_user() {
        assert_eq!(
            ManagedPolicyConfiguration::new(true, None),
            Err(ManagedPolicyConfigurationError::OwnerRequired)
        );
        for invalid in ["__baseline__", "", "bad", "S-1-5-", "unix:uid:-1"] {
            let owner = UserPrincipal::OsUser(invalid.to_owned());
            assert_eq!(
                ManagedPolicyConfiguration::new(true, Some(owner)),
                Err(ManagedPolicyConfigurationError::InvalidOwner)
            );
        }
        assert_eq!(
            ManagedPolicyConfiguration::new(false, Some(UserPrincipal::baseline())),
            Err(ManagedPolicyConfigurationError::InvalidOwner)
        );
    }

    #[test]
    fn managed_policy_selecting_an_owner_does_not_enable_management() {
        let owner = UserPrincipal::from_linux_uid(1000);
        let selected =
            ManagedPolicyConfiguration::new(false, Some(owner.clone())).expect("selected");
        assert_eq!(selected.selected_owner(), Some(&owner));
        assert_eq!(selected.effective_owner(), None);
        let enabled = ManagedPolicyConfiguration::new(true, Some(owner.clone())).expect("enabled");
        assert_eq!(enabled.effective_owner(), Some(&owner));
        assert_eq!(
            ManagedPolicyConfiguration::default().effective_owner(),
            None
        );
    }
}
