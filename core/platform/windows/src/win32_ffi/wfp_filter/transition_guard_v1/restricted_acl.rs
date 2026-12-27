//! Strict shape of one proposed persistent guard object's owner and DACL.
//! This can reject an unsafe descriptor. It cannot certify who created an
//! object, who can create a replacement, or whether release is safe.

use super::*;
use std::ptr::NonNull;
use windows::Win32::Foundation::BOOL;
use windows::Win32::Security::{
    EqualSid, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, IsValidAcl, IsValidSecurityDescriptor, ACE_HEADER, ACL, PSID,
    SE_DACL_AUTO_INHERITED, SE_DACL_AUTO_INHERIT_REQ, SE_DACL_PROTECTED,
};

const RESTRICTED_OBJECT_SDDL: &str = "O:SYD:P(A;;GA;;;SY)";

pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(super) fn restricted() -> Result<Self, PlatformError> {
        Self::new(RESTRICTED_OBJECT_SDDL)
    }

    pub(super) fn handle(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    fn new(sddl: &str) -> Result<Self, PlatformError> {
        let (descriptor, _) = descriptor_from_sddl(sddl, "guard object ACL")?;
        if descriptor.0.is_null() {
            return Err(unconfirmed("object descriptor missing"));
        }
        Ok(Self(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        free_sd_if_owned(self.0);
    }
}

/// # Safety
/// The descriptor and referenced native buffers must be valid and remain
/// live for the comparison apart from a null descriptor, which is rejected.
#[cfg(test)]
pub(super) unsafe fn matches_restricted_acl(
    observed: PSECURITY_DESCRIPTOR,
) -> Result<bool, PlatformError> {
    let expected = Descriptor::new(RESTRICTED_OBJECT_SDDL)?;
    // SAFETY: the caller keeps observed live; expected owns its descriptor.
    unsafe { matches_descriptor(observed, expected.handle()) }
}

/// # Safety
/// Both descriptors and their referenced native buffers must remain live
/// throughout the comparison.
pub(super) unsafe fn matches_descriptor(
    observed: PSECURITY_DESCRIPTOR,
    expected: PSECURITY_DESCRIPTOR,
) -> Result<bool, PlatformError> {
    // SAFETY: caller provides a live observed descriptor; expected owns its
    // own allocation throughout this comparison.
    let Some(actual) = (unsafe { protected_parts(observed) }) else {
        return Ok(false);
    };
    // SAFETY: expected owns the descriptor and keeps its parts live.
    let Some(reference) = (unsafe { protected_parts(expected) }) else {
        return Err(unconfirmed("reference descriptor is not protected"));
    };
    // SAFETY: both sets of pointers came from live validated descriptors.
    if unsafe { EqualSid(actual.owner, reference.owner) }.is_err() {
        return Ok(false);
    }
    // SAFETY: the validated lengths belong to the same live ACL buffers.
    Ok(unsafe { acls_equal(actual.dacl, reference.dacl) })
}

struct ProtectedParts {
    owner: PSID,
    dacl: NonNull<ACL>,
}

unsafe fn protected_parts(descriptor: PSECURITY_DESCRIPTOR) -> Option<ProtectedParts> {
    // SAFETY: the caller keeps the native descriptor alive and readable.
    if descriptor.0.is_null() || !unsafe { IsValidSecurityDescriptor(descriptor) }.as_bool() {
        return None;
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: a validated descriptor with fresh out locals.
    unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }.ok()?;
    let inheritance = SE_DACL_PROTECTED.0 | SE_DACL_AUTO_INHERIT_REQ.0 | SE_DACL_AUTO_INHERITED.0;
    if control & inheritance != SE_DACL_PROTECTED.0 {
        return None;
    }

    let mut owner = PSID::default();
    let mut owner_defaulted = BOOL::default();
    let mut present = BOOL::default();
    let mut dacl = std::ptr::null_mut();
    let mut dacl_defaulted = BOOL::default();
    // SAFETY: a validated descriptor with fresh out locals.
    unsafe {
        GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted).ok()?;
        GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut dacl_defaulted).ok()?;
    }
    if owner.0.is_null()
        || owner_defaulted.as_bool()
        || !present.as_bool()
        || dacl_defaulted.as_bool()
    {
        return None;
    }
    let dacl = NonNull::new(dacl)?;
    // SAFETY: GetSecurityDescriptorDacl returned a pointer within the live descriptor.
    unsafe { IsValidAcl(dacl.as_ptr()) }
        .as_bool()
        .then_some(ProtectedParts { owner, dacl })
}

unsafe fn acls_equal(actual: NonNull<ACL>, reference: NonNull<ACL>) -> bool {
    // SAFETY: caller provides both native buffers validated by IsValidAcl.
    let (actual_header, reference_header) = unsafe { (actual.as_ref(), reference.as_ref()) };
    if actual_header.AceCount != 1
        || reference_header.AceCount != 1
        || actual_header.AclRevision != reference_header.AclRevision
        || actual_header.AclSize != reference_header.AclSize
    {
        return false;
    }
    let mut actual_ace = std::ptr::null_mut();
    let mut reference_ace = std::ptr::null_mut();
    // SAFETY: validated ACLs each report exactly one ACE and the outputs are writable.
    unsafe {
        if GetAce(actual.as_ptr(), 0, &mut actual_ace).is_err()
            || GetAce(reference.as_ptr(), 0, &mut reference_ace).is_err()
        {
            return false;
        }
    }
    // SAFETY: successful GetAce gives a pointer to a live ACE header.
    let (Some(actual), Some(reference)) = (unsafe {
        (
            actual_ace.cast::<ACE_HEADER>().as_ref(),
            reference_ace.cast::<ACE_HEADER>().as_ref(),
        )
    }) else {
        return false;
    };
    let size = usize::from(reference.AceSize);
    if actual.AceType != reference.AceType
        || actual.AceFlags != reference.AceFlags
        || actual.AceSize != reference.AceSize
        || !(std::mem::size_of::<ACE_HEADER>()..=64).contains(&size)
    {
        return false;
    }
    // SAFETY: neither comparison reads padding outside its validated ACE.
    let actual = unsafe { std::slice::from_raw_parts(actual_ace.cast::<u8>(), size) };
    let reference = unsafe { std::slice::from_raw_parts(reference_ace.cast::<u8>(), size) };
    actual == reference
}

#[cfg(test)]
fn matches(sddl: &str) -> bool {
    let descriptor = Descriptor::new(sddl).expect("fixture descriptor");
    // SAFETY: descriptor owns its native buffers through the comparison.
    unsafe { matches_restricted_acl(descriptor.0) }.expect("compare descriptor")
}

#[test]
fn owner_matching_system_does_not_make_an_inheritable_acl_restricted() {
    assert!(matches(RESTRICTED_OBJECT_SDDL));
    assert!(!matches("O:SYD:(A;;GA;;;SY)"));
    assert!(!matches("O:SYD:PAI(A;ID;GA;;;SY)"));
}

#[test]
fn system_owned_acl_with_a_foreign_grant_is_refused() {
    assert!(!matches("O:SYD:P(A;;GA;;;SY)(A;;GR;;;BU)"));
    assert!(!matches("O:SYD:P(A;;GA;;;SY)(A;;GW;;;NO)"));
}

#[test]
fn missing_empty_or_changed_dacl_cannot_confirm_restricted_shape() {
    assert!(!matches("O:SY"));
    assert!(!matches("O:SYD:P"));
    assert!(!matches("O:SYD:P(A;;GR;;;SY)"));
}

#[test]
fn system_grant_is_insufficient_when_the_owner_is_not_system() {
    assert!(!matches("O:BUD:P(A;;GA;;;SY)"));
}
