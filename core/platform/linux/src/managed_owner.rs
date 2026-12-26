//! Read-only verification of the narrow regular-account managed-owner scope.

use std::ffi::CStr;
use std::fs::File;
use std::io::Read;
use std::ptr;

use nrr_platform_api::enforcement::UserPrincipal;
use nrr_platform_api::managed_owner::ManagedOwnerVerifier;
use nrr_platform_api::PlatformError;

use crate::service_account_uids::DEFAULT_SYS_UID_MAX;

const OPERATION: &str = "verify Linux managed owner";
const MAX_LOOKUP_BYTES: usize = 64 * 1024;
const DEFAULT_MIN_UID: u32 = 1000;
const DEFAULT_MAX_UID: u32 = 60_000;

/// This admits only canonical regular Linux UID accounts, using the
/// intersection of the configured and conservative built-in regular ranges.
/// NSS can block and success does not prove account enablement, administrative
/// authorization, or that a regular account never runs as a service.
pub struct LinuxManagedOwnerVerifier;

impl ManagedOwnerVerifier for LinuxManagedOwnerVerifier {
    fn verify_managed_owner(&self, owner: &UserPrincipal) -> Result<(), PlatformError> {
        let limits = read_uid_limits()?;
        verify_against(owner, limits, confirmed_account_uid)
    }
}

fn verify_against(
    owner: &UserPrincipal,
    limits: UidLimits,
    account: impl FnOnce(u32) -> Result<Option<u32>, PlatformError>,
) -> Result<(), PlatformError> {
    let uid = owner
        .as_unix_uid()
        .filter(|&uid| {
            UserPrincipal::from_linux_uid(uid) == *owner
                && (limits.min..=limits.max).contains(&uid)
                && uid > limits.system_max
        })
        .ok_or_else(denied)?;
    if account(uid)? != Some(uid) {
        return Err(denied());
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct UidLimits {
    min: u32,
    max: u32,
    system_max: u32,
}

fn read_uid_limits() -> Result<UidLimits, PlatformError> {
    let mut text = String::new();
    File::open("/etc/login.defs")
        .and_then(|file| {
            file.take((MAX_LOOKUP_BYTES + 1) as u64)
                .read_to_string(&mut text)
        })
        .map_err(|error| PlatformError::Transient {
            operation: OPERATION,
            detail: error.to_string(),
        })?;
    if text.len() > MAX_LOOKUP_BYTES {
        return Err(denied());
    }
    parse_uid_limits(&text)
}

fn parse_uid_limits(text: &str) -> Result<UidLimits, PlatformError> {
    let mut min = None;
    let mut max = None;
    let mut system_max = None;
    for line in text.lines() {
        let content = line.split_once('#').map_or(line, |(content, _)| content);
        let mut words = content.split_whitespace();
        let slot = match words.next() {
            Some("UID_MIN") => &mut min,
            Some("UID_MAX") => &mut max,
            Some("SYS_UID_MAX") => &mut system_max,
            _ => continue,
        };
        let value = words
            .next()
            .and_then(|word| word.parse::<u32>().ok())
            .ok_or_else(denied)?;
        if slot.replace(value).is_some() || words.next().is_some() {
            return Err(denied());
        }
    }
    let limits = UidLimits {
        min: min.unwrap_or(DEFAULT_MIN_UID).max(DEFAULT_MIN_UID),
        max: max.unwrap_or(DEFAULT_MAX_UID).min(DEFAULT_MAX_UID),
        system_max: system_max.unwrap_or(DEFAULT_SYS_UID_MAX),
    };
    if limits.min > limits.max || limits.system_max >= limits.max {
        return Err(denied());
    }
    Ok(limits)
}

fn denied() -> PlatformError {
    PlatformError::AccessDenied {
        operation: OPERATION,
    }
}

fn confirmed_account_uid(uid: u32) -> Result<Option<u32>, PlatformError> {
    let mut buffer = vec![0u8; MAX_LOOKUP_BYTES];
    let Some(entry) = lookup_account(&mut buffer, |entry, buffer, length, found| {
        // SAFETY: lookup_account supplies writable outputs and the buffer length.
        #[allow(unsafe_code)]
        unsafe {
            libc::getpwuid_r(uid, entry, buffer, length, found)
        }
    })?
    else {
        return Ok(None);
    };
    if entry.pw_uid != uid {
        return Err(denied());
    }
    let offset = entry
        .pw_name
        .addr()
        .checked_sub(buffer.as_ptr().addr())
        .ok_or_else(denied)?;
    let name = CStr::from_bytes_until_nul(buffer.get(offset..).ok_or_else(denied)?)
        .map_err(|_| denied())?;
    if name.to_bytes().is_empty() {
        return Err(denied());
    }
    let mut reverse_buffer = vec![0u8; MAX_LOOKUP_BYTES];
    lookup_account(&mut reverse_buffer, |entry, buffer, length, found| {
        // SAFETY: name is NUL terminated in the separate live forward buffer.
        #[allow(unsafe_code)]
        unsafe {
            libc::getpwnam_r(name.as_ptr(), entry, buffer, length, found)
        }
    })
    .map(|entry| entry.map(|entry| entry.pw_uid))
}

fn lookup_account(
    buffer: &mut [u8],
    lookup: impl FnOnce(
        *mut libc::passwd,
        *mut libc::c_char,
        usize,
        *mut *mut libc::passwd,
    ) -> libc::c_int,
) -> Result<Option<libc::passwd>, PlatformError> {
    // SAFETY: passwd contains integers and raw pointers, all valid when zeroed.
    #[allow(unsafe_code)]
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = ptr::null_mut();
    let status = lookup(
        &mut entry,
        buffer.as_mut_ptr().cast(),
        buffer.len(),
        &mut found,
    );
    if status != 0 {
        return Err(PlatformError::Errno {
            operation: OPERATION,
            code: status,
            message: std::io::Error::from_raw_os_error(status).to_string(),
        });
    }
    if found.is_null() {
        return Ok(None);
    }
    if !ptr::eq(found, &entry) {
        return Err(denied());
    }
    Ok(Some(entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_owner_rejects_an_eligible_uid_missing_from_the_account_database() {
        let owner = UserPrincipal::from_linux_uid(1001);
        let limits = parse_uid_limits("").expect("default limits");
        assert!(verify_against(&owner, limits, |_| Ok(None)).is_err());
        assert!(verify_against(&owner, limits, |_| Ok(Some(1002))).is_err());
        assert!(verify_against(&owner, limits, |_| Err(denied())).is_err());
        assert!(verify_against(&owner, limits, |_| Ok(Some(1001))).is_ok());
    }

    #[test]
    fn managed_owner_rejects_reserved_foreign_and_out_of_policy_users_before_nss() {
        let limits = parse_uid_limits("UID_MIN 1000\nUID_MAX 3000\nSYS_UID_MAX 1500")
            .expect("custom limits");
        for owner in [
            UserPrincipal::from_linux_uid(0),
            UserPrincipal::from_linux_uid(1001),
            UserPrincipal::from_linux_uid(5000),
            UserPrincipal::from_macos_uid(2000),
        ] {
            assert!(verify_against(&owner, limits, |_| panic!("ineligible UID queried")).is_err());
        }
        assert!(parse_uid_limits("UID_MIN 1000\nUID_MIN 2000").is_err());
        assert!(parse_uid_limits("SYS_UID_MAX invalid").is_err());
    }

    #[test]
    fn managed_owner_nss_round_trips_the_test_programs_existing_uid() {
        // SAFETY: getuid has no pointers or caller preconditions.
        #[allow(unsafe_code)]
        let uid = unsafe { libc::getuid() };
        assert_eq!(
            confirmed_account_uid(uid).expect("account lookup"),
            Some(uid)
        );
    }
}
