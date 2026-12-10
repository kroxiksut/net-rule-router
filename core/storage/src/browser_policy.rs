use nrr_domain::browser_policy::{
    BrowserChoice, BrowserPolicyScope, BrowserProfile, BrowserWebRtcPreference,
};
use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{StorageError, StorageResult};

const WEBRTC_DISABLE_NON_PROXIED_UDP: &str = "disable-non-proxied-udp";
// Outside the validated language and timezone alphabets, so this cannot
// collide with an explicit user-provided value.
const FOLLOW_ROUTE: &str = "@follow-route";

pub struct BrowserPolicyRepository<'c> {
    conn: &'c Connection,
}

impl<'c> BrowserPolicyRepository<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self { conn }
    }

    /// Commits only if the stored profile still matches the editor's snapshot.
    /// SQLite serializes the read and write within one transaction.
    pub fn replace_if_unchanged(
        &self,
        principal: &UserPrincipal,
        scope: &BrowserPolicyScope,
        expected: Option<&BrowserProfile>,
        desired: &BrowserProfile,
    ) -> StorageResult<bool> {
        let transaction = self.conn.unchecked_transaction().map_err(|error| {
            StorageError::Internal(format!("begin browser policy update: {error}"))
        })?;
        let repository = BrowserPolicyRepository::new(&transaction);
        if repository.load(principal, scope)?.as_ref() != expected {
            return Ok(false);
        }
        repository.replace(principal, scope, desired)?;
        transaction.commit().map_err(|error| {
            StorageError::Internal(format!("commit browser policy update: {error}"))
        })?;
        Ok(true)
    }

    pub fn load(
        &self,
        principal: &UserPrincipal,
        scope: &BrowserPolicyScope,
    ) -> StorageResult<Option<BrowserProfile>> {
        let sid = personal_key(principal)?;
        let (kind, key) = scope_key(scope);
        let row = self
            .conn
            .query_row(
                "SELECT language, timezone, webrtc, country FROM browser_policy_profiles
                 WHERE sid = ?1 AND scope_kind = ?2 AND scope_key = ?3",
                params![sid, kind, key],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| StorageError::Internal(format!("read browser policy: {error}")))?;
        let Some((language, timezone, webrtc, country)) = row else {
            return Ok(None);
        };
        let profile = BrowserProfile {
            country: decode_text(country),
            language: decode_text(language),
            timezone: decode_text(timezone),
            webrtc: match webrtc.as_deref() {
                None => None,
                Some("") => Some(BrowserChoice::BrowserDefault),
                Some(WEBRTC_DISABLE_NON_PROXIED_UDP) => Some(BrowserChoice::Configured(
                    BrowserWebRtcPreference::DisableNonProxiedUdp,
                )),
                Some(_) => return Err(invalid_policy("invalid WebRTC preference")),
            },
        };
        profile.validate().map_err(invalid_policy)?;
        Ok(Some(profile))
    }

    /// Replaces the fields as one unit. An all-inherit profile has no row.
    pub fn replace(
        &self,
        principal: &UserPrincipal,
        scope: &BrowserPolicyScope,
        profile: &BrowserProfile,
    ) -> StorageResult<()> {
        let sid = personal_key(principal)?;
        profile.validate().map_err(invalid_policy)?;
        let (kind, key) = scope_key(scope);
        let language = encode_text(profile.language.as_ref());
        let timezone = encode_text(profile.timezone.as_ref());
        let country = encode_text(profile.country.as_ref());
        let webrtc = match profile.webrtc {
            None => None,
            Some(BrowserChoice::BrowserDefault) => Some(""),
            Some(BrowserChoice::FollowRoute) => {
                return Err(invalid_policy("WebRTC cannot follow regional data"));
            }
            Some(BrowserChoice::Configured(BrowserWebRtcPreference::DisableNonProxiedUdp)) => {
                Some(WEBRTC_DISABLE_NON_PROXIED_UDP)
            }
        };
        if language.is_none() && timezone.is_none() && webrtc.is_none() && country.is_none() {
            self.conn.execute(
                "DELETE FROM browser_policy_profiles
                 WHERE sid = ?1 AND scope_kind = ?2 AND scope_key = ?3",
                params![sid, kind, key],
            )
        } else {
            self.conn.execute(
                "INSERT INTO browser_policy_profiles
                    (sid, scope_kind, scope_key, language, timezone, webrtc, country)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(sid, scope_kind, scope_key) DO UPDATE SET
                    language = excluded.language,
                    timezone = excluded.timezone,
                    webrtc = excluded.webrtc,
                    country = excluded.country",
                params![sid, kind, key, language, timezone, webrtc, country],
            )
        }
        .map_err(|error| StorageError::Internal(format!("write browser policy: {error}")))?;
        Ok(())
    }
}

fn personal_key(principal: &UserPrincipal) -> StorageResult<&str> {
    let key = principal.as_stored();
    if principal.is_baseline() || key.is_empty() || key == UserPrincipal::baseline().as_stored() {
        return Err(invalid_policy("personal principal required"));
    }
    Ok(key)
}

fn scope_key(scope: &BrowserPolicyScope) -> (&str, &str) {
    match scope {
        BrowserPolicyScope::Global => ("global", ""),
        BrowserPolicyScope::Route(route) => ("route", route.slug()),
        BrowserPolicyScope::Site(site) => ("site", site.as_str()),
    }
}

// SQLite NULL means inherit, while empty TEXT means an explicit browser default.
fn decode_text(value: Option<String>) -> Option<BrowserChoice<String>> {
    value.map(|value| {
        if value.is_empty() {
            BrowserChoice::BrowserDefault
        } else if value == FOLLOW_ROUTE {
            BrowserChoice::FollowRoute
        } else {
            BrowserChoice::Configured(value)
        }
    })
}

fn encode_text(value: Option<&BrowserChoice<String>>) -> Option<&str> {
    match value {
        None => None,
        Some(BrowserChoice::BrowserDefault) => Some(""),
        Some(BrowserChoice::FollowRoute) => Some(FOLLOW_ROUTE),
        Some(BrowserChoice::Configured(value)) => Some(value),
    }
}

fn invalid_policy(reason: &'static str) -> StorageError {
    StorageError::Internal(format!("browser policy: {reason}"))
}
