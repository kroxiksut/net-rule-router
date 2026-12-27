//! Fallible WTS census for managed policy. This observes sessions visible to
//! the caller at enumeration time, not all processes or future logons. The
//! service must run with permission to query every relevant session.

use crate::error::PlatformError;
use nrr_platform_api::types::is_user_account_sid;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTSListen, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSION_INFOW,
};

const MAX_SESSIONS: usize = 4096;

fn collect_users(
    ids: &[u32],
    mut lookup: impl FnMut(u32) -> Result<String, PlatformError>,
) -> Result<Vec<String>, PlatformError> {
    if ids.len() > MAX_SESSIONS {
        return Err(census_error("session count exceeds the census limit"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut users = Vec::new();
    for &id in ids {
        if id == 0 || id == u32::MAX || !seen.insert(id) {
            return Err(census_error("invalid or duplicate session ID"));
        }
        let sid = lookup(id)?;
        if !valid_user_sid(&sid) {
            return Err(census_error("session has an unsupported user SID"));
        }
        if !users.contains(&sid) {
            users.push(sid);
        }
    }
    Ok(users)
}

fn valid_user_sid(sid: &str) -> bool {
    if sid.len() > 184 || !is_user_account_sid(sid) {
        return false;
    }
    let mut parts = sid.split('-').skip(2);
    (2..=16).contains(&parts.clone().count())
        && parts.all(|part| {
            part.parse::<u32>()
                .is_ok_and(|value| value.to_string() == part)
        })
}

fn census_error(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "managed WTS census",
        detail: detail.into(),
    }
}

fn native_error(operation: &'static str, error: windows::core::Error) -> PlatformError {
    PlatformError::Transient {
        operation,
        detail: error.to_string(),
    }
}

/// Read every visible non-listener, non-service session without using the
/// best-effort cache or process-account fallback. Any token or SID failure
/// invalidates the entire result, including a failure for a second session
/// belonging to an already seen user. Distinct SIDs are returned once.
pub fn interactive_user_sids() -> Result<Vec<String>, PlatformError> {
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: the output slots are writable and the local server handle is
    // documented for enumerating the current machine's sessions.
    unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) }
        .map_err(|error| native_error("WTSEnumerateSessionsW", error))?;
    let memory = SessionMemory(info);
    if count as usize > MAX_SESSIONS || memory.0.is_null() {
        return Err(census_error("invalid or oversized WTS session list"));
    }
    // SAFETY: WTS returned count contiguous entries, held by memory until
    // after their IDs have been copied.
    let entries = unsafe { std::slice::from_raw_parts(memory.0, count as usize) };
    let ids: Vec<_> = entries
        .iter()
        .filter(|entry| entry.SessionId != 0 && entry.State != WTSListen)
        .map(|entry| entry.SessionId)
        .collect();
    drop(memory);
    collect_users(&ids, session_sid)
}

fn session_sid(id: u32) -> Result<String, PlatformError> {
    let mut token = HANDLE::default();
    // SAFETY: token is a valid output slot. A successful call transfers one
    // token handle to TokenHandle, including on subsequent SID failures.
    unsafe { WTSQueryUserToken(id, &mut token) }
        .map_err(|error| native_error("WTSQueryUserToken", error))?;
    let token = TokenHandle(token);
    // SAFETY: the token remains open until the SID has been copied.
    unsafe { super::token_user_sid_string(token.0) }
        .ok_or_else(|| census_error("could not read the session token SID"))
}

struct SessionMemory(*mut WTS_SESSION_INFOW);

impl Drop for SessionMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this allocation was returned by WTSEnumerateSessionsW.
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
}

struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        // SAFETY: WTSQueryUserToken transferred this handle to us.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure() -> PlatformError {
        PlatformError::Transient {
            operation: "managed WTS census test",
            detail: "session disappeared".into(),
        }
    }

    #[test]
    fn a_failed_second_session_is_not_silently_omitted() {
        let result = collect_users(&[1, 2], |id| {
            if id == 1 {
                Ok("S-1-5-21-1-2-3-1000".into())
            } else {
                Err(failure())
            }
        });
        assert!(result.is_err());
    }

    #[test]
    fn every_session_is_checked_even_when_the_sid_repeats() {
        let mut queried = Vec::new();
        let users = collect_users(&[1, 2, 3], |id| {
            queried.push(id);
            Ok(if id == 3 {
                "S-1-5-21-1-2-3-1001".into()
            } else {
                "S-1-5-21-1-2-3-1000".into()
            })
        })
        .expect("complete census");
        assert_eq!(queried, [1, 2, 3]);
        assert_eq!(users, ["S-1-5-21-1-2-3-1000", "S-1-5-21-1-2-3-1001"]);
    }

    #[test]
    fn duplicate_ids_invalid_sids_and_excess_sessions_are_refused() {
        assert!(collect_users(&[1, 1], |_| Ok("S-1-5-21-1-2-3-1000".into())).is_err());
        assert!(collect_users(&[1], |_| Ok("S-1-5-18".into())).is_err());
        assert!(collect_users(&vec![1; MAX_SESSIONS + 1], |_| {
            panic!("must reject before lookup")
        })
        .is_err());
    }
}
