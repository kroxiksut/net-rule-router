//! Read-only identity check for the narrow Windows managed-owner scope.

#![allow(unsafe_code)]

use nrr_platform_api::enforcement::UserPrincipal;
use nrr_platform_api::managed_owner::ManagedOwnerVerifier;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    EqualSid, GetLengthSid, IsValidSid, LookupAccountNameW, LookupAccountSidW, SidTypeUser, PSID,
    SECURITY_MAX_SID_SIZE, SID_NAME_USE,
};

use crate::error::PlatformError;

const NAME_CAP: usize = 1024;
const OPERATION: &str = "verify Windows managed owner";

/// Windows implementation of the platform-neutral managed owner check.
pub struct WindowsManagedOwnerVerifier;

impl ManagedOwnerVerifier for WindowsManagedOwnerVerifier {
    fn verify_managed_owner(&self, owner: &UserPrincipal) -> Result<(), PlatformError> {
        verify_managed_owner_identity(owner)
    }
}

fn owner_sid(principal: &UserPrincipal) -> Result<&str, PlatformError> {
    let sid = principal.as_stored();
    let Some(suffix) = sid.strip_prefix("S-1-5-21-") else {
        return Err(unconfirmed("owner is not a local or domain user SID"));
    };
    if !principal.has_valid_os_user_key() {
        return Err(unconfirmed("owner SID is not canonical"));
    }
    let mut components = suffix.rsplit('-');
    // The existing canonical parser makes the RID decimal. Four digits or
    // more restrict this v1 scope to accounts created outside reserved RIDs.
    if components.next().is_none_or(|rid| rid.len() < 4) || components.count() != 3 {
        return Err(unconfirmed(
            "owner SID has a reserved or unsupported account shape",
        ));
    }
    Ok(sid)
}

/// Confirm the resolver reports this exact SID as a local or domain user.
///
/// The qualified name must resolve back to the same binary SID. This rejects
/// SID history, unresolved domains and service/virtual/well-known SID shapes.
/// A normal user SID can still be configured as a service's logon account.
/// This does not establish logon availability, account enablement or role.
/// Domain lookups may block on Windows account resolution.
pub fn verify_managed_owner_identity(principal: &UserPrincipal) -> Result<(), PlatformError> {
    let account = NativeSid::parse(owner_sid(principal)?)?;
    let forward = account.lookup_name()?;
    confirm_account(&forward, |qualified| account.lookup_sid(qualified))
}

struct Forward {
    name: [u16; NAME_CAP],
    domain: [u16; NAME_CAP],
    kind: SID_NAME_USE,
}

struct Reverse {
    kind: SID_NAME_USE,
    exact_sid: bool,
}

fn confirm_account(
    forward: &Forward,
    reverse: impl FnOnce(&[u16]) -> Result<Reverse, PlatformError>,
) -> Result<(), PlatformError> {
    if forward.kind != SidTypeUser {
        return Err(unconfirmed("SID is not an OS user account"));
    }
    let name = component(&forward.name)?;
    let domain = component(&forward.domain)?;
    if name.ends_with('$')
        || ["BUILTIN", "NT AUTHORITY", "NT SERVICE"]
            .iter()
            .any(|reserved| domain.eq_ignore_ascii_case(reserved))
    {
        return Err(unconfirmed("unsupported managed-owner account name"));
    }
    let qualified: Vec<u16> = domain
        .encode_utf16()
        .chain(['\\' as u16])
        .chain(name.encode_utf16())
        .chain([0])
        .collect();
    let reverse = reverse(&qualified)?;
    if reverse.kind != SidTypeUser || !reverse.exact_sid {
        return Err(unconfirmed(
            "qualified account resolves to a different primary SID or type",
        ));
    }
    Ok(())
}

fn component(buffer: &[u16; NAME_CAP]) -> Result<String, PlatformError> {
    let Some(end) = buffer.iter().position(|&unit| unit == 0) else {
        return Err(unconfirmed("unterminated OS account component"));
    };
    let text = String::from_utf16(&buffer[..end])
        .map_err(|_| unconfirmed("invalid UTF-16 in OS account lookup"))?;
    if text.is_empty()
        || text.trim() != text
        || text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '/' | '@'))
    {
        return Err(unconfirmed("ambiguous OS account component"));
    }
    Ok(text)
}

struct NativeSid(PSID);

impl NativeSid {
    fn parse(sid: &str) -> Result<Self, PlatformError> {
        let wide: Vec<u16> = sid.encode_utf16().chain([0]).collect();
        let mut native = PSID::default();
        // SAFETY: the bounded canonical input is NUL terminated; the successful
        // call returns a SID allocation freed by NativeSid.
        unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut native) }
            .map_err(|error| win32("ConvertStringSidToSidW", error))?;
        if native.0.is_null() {
            return Err(unconfirmed("Windows returned an empty SID"));
        }
        Ok(Self(native))
    }

    fn lookup_name(&self) -> Result<Forward, PlatformError> {
        let mut result = Forward {
            name: [0xffff; NAME_CAP],
            domain: [0xffff; NAME_CAP],
            kind: SID_NAME_USE::default(),
        };
        let mut name_len = NAME_CAP as u32;
        let mut domain_len = NAME_CAP as u32;
        // SAFETY: the original SID and bounded output buffers stay live.
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                self.0,
                PWSTR(result.name.as_mut_ptr()),
                &mut name_len,
                PWSTR(result.domain.as_mut_ptr()),
                &mut domain_len,
                &mut result.kind,
            )
        }
        .map_err(|error| win32("LookupAccountSidW", error))?;
        if name_len as usize > NAME_CAP || domain_len as usize > NAME_CAP {
            return Err(unconfirmed("OS account name exceeds fixed buffers"));
        }
        Ok(result)
    }

    fn lookup_sid(&self, qualified: &[u16]) -> Result<Reverse, PlatformError> {
        if qualified.last() != Some(&0) || qualified.len() > NAME_CAP * 2 {
            return Err(unconfirmed("invalid qualified account lookup input"));
        }
        let mut sid_buffer = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
        let mut sid_len = SECURITY_MAX_SID_SIZE;
        let mut domain = [0xffffu16; NAME_CAP];
        let mut domain_len = NAME_CAP as u32;
        let mut kind = SID_NAME_USE::default();
        let sid = PSID(sid_buffer.as_mut_ptr().cast());
        // SAFETY: confirm_account builds a bounded NUL-terminated qualified
        // name; the aligned SID and domain buffers are writable for the call.
        unsafe {
            LookupAccountNameW(
                PCWSTR::null(),
                PCWSTR(qualified.as_ptr()),
                sid,
                &mut sid_len,
                PWSTR(domain.as_mut_ptr()),
                &mut domain_len,
                &mut kind,
            )
        }
        .map_err(|error| win32("LookupAccountNameW", error))?;
        if !(8..=SECURITY_MAX_SID_SIZE).contains(&sid_len) || domain_len as usize > NAME_CAP {
            return Err(unconfirmed("OS returned invalid SID or domain length"));
        }
        // SAFETY: sid points into the live, fully initialized Windows-sized
        // buffer. EqualSid is called only after validating the returned SID.
        let exact_sid = unsafe {
            IsValidSid(sid).as_bool()
                && GetLengthSid(sid) <= sid_len
                && EqualSid(self.0, sid).is_ok()
        };
        Ok(Reverse { kind, exact_sid })
    }
}

impl Drop for NativeSid {
    fn drop(&mut self) {
        // SAFETY: the allocation comes from ConvertStringSidToSidW.
        let _ = unsafe { LocalFree(HLOCAL(self.0 .0)) };
    }
}

fn win32(operation: &'static str, error: windows::core::Error) -> PlatformError {
    PlatformError::Win32 {
        operation,
        code: error.code().0 as u32,
        message: error.to_string(),
    }
}

fn unconfirmed(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: OPERATION,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Security::{SidTypeAlias, SidTypeComputer};

    fn field(value: &str) -> [u16; NAME_CAP] {
        let mut buffer = [0xffff; NAME_CAP];
        for (index, item) in value.encode_utf16().chain([0]).enumerate() {
            buffer[index] = item;
        }
        buffer
    }

    fn forward(domain: &str, name: &str, kind: SID_NAME_USE) -> Forward {
        Forward {
            name: field(name),
            domain: field(domain),
            kind,
        }
    }

    #[test]
    fn service_special_malformed_and_non_windows_identities_are_refused() {
        for sid in [
            "S-1-5-18",
            "S-1-5-80-1234",
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-01-2-3-1000",
            "S-1-5-21-1-2-1000",
            "unix:uid:1000",
            "__baseline__",
            "S-1-12-1-1-2-3-4",
        ] {
            let principal = UserPrincipal::from_stored(sid).expect("fixture");
            assert!(owner_sid(&principal).is_err(), "{sid}");
        }
        let exact = "S-1-5-21-1-2-3-1000";
        assert_eq!(
            owner_sid(&UserPrincipal::from_windows_sid(exact).expect("fixture"))
                .expect("ordinary SID"),
            exact
        );
    }

    #[test]
    fn exact_user_requires_a_qualified_reverse_lookup_and_rejects_sid_history() {
        let resolved = forward("LAB", "alice", SidTypeUser);
        let called = std::cell::Cell::new(false);
        assert!(confirm_account(&resolved, |name| {
            called.set(true);
            assert_eq!(String::from_utf16(name).expect("name"), "LAB\\alice\0");
            Ok(Reverse {
                kind: SidTypeUser,
                exact_sid: true,
            })
        })
        .is_ok());
        assert!(called.get());
        assert!(confirm_account(&resolved, |_| Ok(Reverse {
            kind: SidTypeUser,
            exact_sid: false
        }))
        .is_err());
        assert!(confirm_account(&resolved, |_| Ok(Reverse {
            kind: SidTypeAlias,
            exact_sid: true
        }))
        .is_err());
        assert!(confirm_account(&resolved, |_| Err(unconfirmed("domain unavailable"))).is_err());
    }

    #[test]
    fn unsupported_account_kind_or_ambiguous_names_stop_before_reverse_lookup() {
        for resolved in [
            forward("LAB", "machine$", SidTypeComputer),
            forward("LAB", "managed$", SidTypeUser),
            forward("", "alice", SidTypeUser),
            forward("NT SERVICE", "alice", SidTypeUser),
            forward("LAB", "OTHER\\alice", SidTypeUser),
            Forward {
                domain: [b'A' as u16; NAME_CAP],
                ..forward("LAB", "alice", SidTypeUser)
            },
        ] {
            assert!(confirm_account(&resolved, |_| panic!("unexpected lookup")).is_err());
        }
    }
}
