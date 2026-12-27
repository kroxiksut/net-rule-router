//! A fresh, fallible logind user list for managed-policy capture. This covers
//! logind users, including closing and lingering users, not every process.

use std::collections::BTreeSet;

use nrr_platform_api::active_principals::{ActivePrincipalError, ActivePrincipalSource};
use nrr_platform_api::enforcement::UserPrincipal;

use super::{failure, to_live_user, LiveUser, LoginctlUser, LogindError, LIST_USERS_SPELLINGS};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_USERS: usize = 4096;

/// Fresh logind presence, including lingering and closing users. This is not
/// a census of installed policies or of every process on the machine.
pub struct ManagedLogindPrincipals {
    read: fn() -> Result<Vec<LiveUser>, LogindError>,
}

impl ManagedLogindPrincipals {
    pub const fn new() -> Self {
        Self {
            read: managed_login_census,
        }
    }
}

impl Default for ManagedLogindPrincipals {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivePrincipalSource for ManagedLogindPrincipals {
    fn active_principals(&self) -> Result<Vec<UserPrincipal>, ActivePrincipalError> {
        (self.read)()
            .map(|users| {
                users
                    .into_iter()
                    .map(|user| UserPrincipal::from_linux_uid(user.uid))
                    .collect()
            })
            .map_err(|error| ActivePrincipalError::new(error.to_string()))
    }

    fn authority(&self) -> &'static str {
        "managed-logind"
    }
}

/// Read a new snapshot without the best-effort cache or dropping incomplete
/// rows. Older logind versions that omit states are unsupported here.
pub fn managed_login_census() -> Result<Vec<LiveUser>, LogindError> {
    let mut last_error = None;
    for args in LIST_USERS_SPELLINGS {
        let output = crate::command::output_with_limit(
            "loginctl",
            args,
            crate::command::DEFAULT_COMMAND_TIMEOUT,
            MAX_BYTES,
        )
        .map_err(|error| LogindError::Unavailable(error.to_string()))?;
        if !output.status.success() {
            last_error = Some(failure(
                output.status.to_string(),
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
            continue;
        }
        let text = std::str::from_utf8(&output.stdout)
            .map_err(|_| LogindError::Unreadable("invalid UTF-8 in user list".into()))?;
        return parse_managed_census(text);
    }
    Err(last_error.unwrap_or_else(|| LogindError::Unreadable("no user-list command".into())))
}

fn parse_managed_census(text: &str) -> Result<Vec<LiveUser>, LogindError> {
    let invalid = |reason: &str| LogindError::Unreadable(reason.to_owned());
    if text.len() > MAX_BYTES {
        return Err(invalid("user list exceeds its size limit"));
    }
    let rows: Vec<LoginctlUser> =
        serde_json::from_str(text).map_err(|error| invalid(&error.to_string()))?;
    if rows.len() > MAX_USERS {
        return Err(invalid("user list exceeds its count limit"));
    }
    let mut seen = BTreeSet::new();
    let mut users = Vec::new();
    for mut row in rows {
        if row.uid == u32::MAX || !seen.insert(row.uid) {
            return Err(invalid("invalid or duplicate user ID"));
        }
        let state = row
            .state
            .take()
            .ok_or_else(|| invalid("user state is missing"))?;
        match state.as_str() {
            "active" | "online" | "lingering" | "closing" => {
                let user = to_live_user(row, &state)
                    .ok_or_else(|| invalid("accepted user state could not be represented"))?;
                users.push(user);
            }
            "offline" if !row.linger => {}
            _ => return Err(invalid("unknown or inconsistent user state")),
        }
    }
    Ok(users)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::active_principals::ActivePrincipalSource;

    #[test]
    fn managed_presence_cannot_turn_a_failed_census_into_an_empty_set() {
        let source = ManagedLogindPrincipals {
            read: || Err(LogindError::Unreadable("partial response".into())),
        };
        assert!(source.active_principals().is_err());
        assert!(source.present_principals().is_err());
    }

    #[test]
    fn managed_presence_exposes_the_strict_census_without_seat_claims() {
        let source = ManagedLogindPrincipals {
            read: || {
                Ok(vec![LiveUser {
                    uid: 1001,
                    name: "example".into(),
                    lingering: true,
                    leaving: false,
                }])
            },
        };
        let users = source.present_principals().expect("complete census");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].principal.as_stored(), "unix:uid:1001");
        assert!(!users[0].at_seat);
        assert_eq!(users[0].signed_in_at, None);
    }

    #[test]
    fn missing_state_cannot_silently_remove_a_managed_user() {
        let text = r#"[{"uid":1000,"state":"active"},{"uid":1001}]"#;
        assert!(parse_managed_census(text).is_err());
    }

    #[test]
    fn duplicate_or_unknown_users_cannot_be_a_complete_census() {
        assert!(parse_managed_census(
            r#"[{"uid":1000,"state":"active"},{"uid":1000,"state":"active"}]"#
        )
        .is_err());
        assert!(parse_managed_census(r#"[{"uid":1000,"state":"future-state"}]"#).is_err());
        assert!(parse_managed_census("").is_err());
    }

    #[test]
    fn known_users_and_an_explicit_empty_list_are_readable() {
        let users = parse_managed_census(
            r#"[{"uid":1000,"state":"active"},{"uid":1001,"state":"lingering"}]"#,
        )
        .expect("known states");
        assert_eq!(
            users.iter().map(|user| user.uid).collect::<Vec<_>>(),
            [1000, 1001]
        );
        assert!(parse_managed_census("[]").expect("empty list").is_empty());
    }
}
