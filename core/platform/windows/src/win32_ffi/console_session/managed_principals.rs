//! Read-only WTS presence for managed capture. This source covers visible
//! interactive sessions only. It does not enumerate processes, installed
//! policies, or users who signed in after the snapshot.

use crate::error::PlatformError;
use nrr_platform_api::active_principals::{ActivePrincipalError, ActivePrincipalSource};
use nrr_platform_api::enforcement::UserPrincipal;
use nrr_platform_api::types::is_user_account_sid;

/// Fresh, fallible WTS observations. No seat or sign-in-time claims are made.
/// Requires the caller to have permission to query every visible session.
pub struct ManagedWtsPrincipals {
    read: fn() -> Result<Vec<String>, PlatformError>,
}

impl ManagedWtsPrincipals {
    pub const fn new() -> Self {
        Self {
            read: super::managed_census::interactive_user_sids,
        }
    }
}

impl Default for ManagedWtsPrincipals {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivePrincipalSource for ManagedWtsPrincipals {
    fn active_principals(&self) -> Result<Vec<UserPrincipal>, ActivePrincipalError> {
        let sids = (self.read)().map_err(|error| ActivePrincipalError::new(error.to_string()))?;
        sids.into_iter()
            .map(|sid| {
                if !is_user_account_sid(&sid) {
                    return Err(ActivePrincipalError::new("invalid WTS user SID"));
                }
                UserPrincipal::from_windows_sid(&sid)
                    .map_err(|_| ActivePrincipalError::new("invalid WTS user principal"))
            })
            .collect()
    }

    fn authority(&self) -> &'static str {
        "managed-wts"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::active_principals::ActivePrincipalSource;

    #[test]
    fn managed_presence_cannot_turn_a_failed_census_into_an_empty_set() {
        let source = ManagedWtsPrincipals {
            read: || {
                Err(PlatformError::Transient {
                    operation: "managed WTS test",
                    detail: "session disappeared".into(),
                })
            },
        };
        assert!(source.active_principals().is_err());
        assert!(source.present_principals().is_err());
    }

    #[test]
    fn managed_presence_exposes_each_user_without_claiming_seat_or_time() {
        let source = ManagedWtsPrincipals {
            read: || {
                Ok(vec![
                    "S-1-5-21-1-2-3-1001".into(),
                    "S-1-5-21-1-2-3-1002".into(),
                ])
            },
        };
        let users = source.present_principals().expect("complete WTS census");
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].principal.as_stored(), "S-1-5-21-1-2-3-1001");
        assert_eq!(users[1].principal.as_stored(), "S-1-5-21-1-2-3-1002");
        assert!(users
            .iter()
            .all(|user| !user.at_seat && user.signed_in_at.is_none()));
    }

    #[test]
    fn malformed_identity_cannot_become_a_managed_principal() {
        let source = ManagedWtsPrincipals {
            read: || Ok(vec!["__baseline__".into()]),
        };
        assert!(source.active_principals().is_err());
    }
}
