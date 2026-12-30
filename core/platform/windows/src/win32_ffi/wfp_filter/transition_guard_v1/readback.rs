//! Read-only native evidence for a bound batch. No mutation or release
//! authority is exposed here.

use super::bound_batch::SUBLAYER;
use super::*;
use crate::error::win32_codes::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND};
use crate::win32_ffi::{wfp_engine, wfp_transaction};
use std::ptr::NonNull;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterGetSecurityInfoByKey0, FwpmSubLayerGetByKey0, FwpmSubLayerGetSecurityInfoByKey0,
    FWPM_SUBLAYER0,
};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};

pub(in crate::win32_ffi::wfp_filter) mod inventory;

/// Observations visible to the caller, not proof of complete WFP inventory or
/// packet classification. An unreadable object is reported as an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotReport {
    pub sublayer_matches: bool,
    pub visible_inventory_matches: bool,
    pub reserved_keys_match: bool,
}

impl SnapshotReport {
    pub fn matches_visible_configuration(&self) -> bool {
        self.sublayer_matches && self.visible_inventory_matches && self.reserved_keys_match
    }
}

/// Read every reserved key, including the empty slots. A failed lookup is
/// never interpreted as an absent object.
#[cfg(test)]
pub(super) fn read_snapshot(
    sublayer_matches: bool,
    keys: impl IntoIterator<Item = GUID>,
    expected_inventory: impl IntoIterator<Item = GUID>,
    visible_inventory: impl IntoIterator<Item = GUID>,
    matches: impl FnMut(GUID) -> Result<bool, PlatformError>,
) -> Result<bool, PlatformError> {
    read_snapshot_report(
        sublayer_matches,
        keys,
        expected_inventory,
        visible_inventory,
        matches,
    )
    .map(|report| report.matches_visible_configuration())
}

pub(super) fn read_snapshot_report(
    sublayer_matches: bool,
    keys: impl IntoIterator<Item = GUID>,
    expected_inventory: impl IntoIterator<Item = GUID>,
    visible_inventory: impl IntoIterator<Item = GUID>,
    mut matches: impl FnMut(GUID) -> Result<bool, PlatformError>,
) -> Result<SnapshotReport, PlatformError> {
    let visible_inventory_matches = inventory_matches(expected_inventory, visible_inventory);
    let mut reserved_keys_match = true;
    for key in keys {
        reserved_keys_match &= matches(key)?;
    }
    Ok(SnapshotReport {
        sublayer_matches,
        visible_inventory_matches,
        reserved_keys_match,
    })
}

fn inventory_matches(
    expected: impl IntoIterator<Item = GUID>,
    visible: impl IntoIterator<Item = GUID>,
) -> bool {
    let limit = bound_batch::SLOT_COUNT + 1;
    let expected: Vec<_> = expected.into_iter().take(limit).collect();
    let visible: Vec<_> = visible.into_iter().take(limit).collect();
    expected.len() < limit
        && expected.len() == visible.len()
        && expected.iter().enumerate().all(|(index, key)| {
            !expected[..index].contains(key)
                && visible.iter().filter(|candidate| *candidate == key).count() == 1
        })
}

pub(super) fn read_bound_native(expected: &BoundBatch) -> Result<bool, PlatformError> {
    read_bound_native_report(expected).map(|report| report.matches_visible_configuration())
}

pub(super) fn read_bound_native_report(
    expected: &BoundBatch,
) -> Result<SnapshotReport, PlatformError> {
    let token = wfp_engine::engine_open()?;
    let result = read_transaction(&token, expected);
    let close = wfp_engine::engine_close(token);
    let report = result?;
    close?;
    Ok(report)
}

fn read_transaction(
    token: &WfpEngineToken,
    expected: &BoundBatch,
) -> Result<SnapshotReport, PlatformError> {
    wfp_transaction::transaction_begin_read_only(token)?;
    let mut transaction = ReadTransaction { token, armed: true };
    let report = read_in_transaction(token, expected)?;
    wfp_transaction::transaction_commit(token)?;
    transaction.armed = false;
    Ok(report)
}

/// Read under the caller's already-open transaction. Visible inventory
/// remains diagnostic; deleting the sublayer is the final veto for hidden
/// references in a write transaction.
pub(super) fn read_in_transaction(
    token: &WfpEngineToken,
    expected: &BoundBatch,
) -> Result<SnapshotReport, PlatformError> {
    let layer = lookup("FwpmSubLayerGetByKey0", FWP_E_SUBLAYER_NOT_FOUND, |out| {
        // SAFETY: token, key and output slot remain valid for the call.
        unsafe { FwpmSubLayerGetByKey0(token_to_handle(token), &SUBLAYER, out) }
    })?;
    let layer_matches = layer
        .as_ref()
        .is_some_and(|row: &OwnedRow<FWPM_SUBLAYER0>| expected.matches_sublayer(row.as_ref()));
    let layer_acl = if layer_matches {
        read_acl(token, SUBLAYER, true, expected)?
    } else {
        false
    };
    // Enumeration includes only filters readable by this caller. It can
    // disprove completeness, but cannot prove visibility of hidden objects.
    let visible = inventory::visible_sublayer_keys(token)?;
    let report = read_snapshot_report(
        layer_matches && layer_acl,
        expected.reserved_keys(),
        expected.keys(),
        visible,
        |key| {
            let row = lookup("FwpmFilterGetByKey0", FWP_E_FILTER_NOT_FOUND, |out| {
                // SAFETY: token, key and output slot remain valid for the call.
                unsafe { FwpmFilterGetByKey0(token_to_handle(token), &key, out) }
            })?;
            let pair_slot = expected.pairs.iter().find_map(|pair| {
                [Slot::Permit, Slot::Block]
                    .into_iter()
                    .find(|&slot| pair.key(slot) == key)
                    .map(|slot| (pair, slot))
            });
            let (Some(row), Some((pair, slot))) = (row.as_ref(), pair_slot) else {
                return Ok(row.is_none() && pair_slot.is_none());
            };
            // SAFETY: the BFE allocation and its condition buffers remain live
            // throughout the synchronous comparison.
            if !unsafe { pair.matches_row(slot, row.as_ref()) } {
                return Ok(false);
            }
            read_acl(token, key, false, expected)
        },
    )?;
    Ok(report)
}

fn read_acl(
    token: &WfpEngineToken,
    key: GUID,
    sublayer: bool,
    expected: &BoundBatch,
) -> Result<bool, PlatformError> {
    let info = (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0;
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let handle = token_to_handle(token);
    // SAFETY: the handle, key and output slots remain live for the call.
    let code = unsafe {
        if sublayer {
            FwpmSubLayerGetSecurityInfoByKey0(
                handle,
                Some(&key),
                info,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        } else {
            FwpmFilterGetSecurityInfoByKey0(
                handle,
                Some(&key),
                info,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        }
    };
    if code != 0 {
        return Err(PlatformError::Win32 {
            operation: if sublayer {
                "FwpmSubLayerGetSecurityInfoByKey0"
            } else {
                "FwpmFilterGetSecurityInfoByKey0"
            },
            code,
            message: format!("Win32 error 0x{code:08X}"),
        });
    }
    let allocation = NonNull::new(descriptor.0)
        .map(OwnedRow)
        .ok_or_else(|| unconfirmed("WFP returned no object security descriptor"))?;
    // SAFETY: the BFE allocation and the expected descriptor remain live.
    unsafe {
        restricted_acl::matches_descriptor(
            PSECURITY_DESCRIPTOR(allocation.0.as_ptr()),
            expected.object_acl.handle(),
        )
    }
}

struct ReadTransaction<'a> {
    token: &'a WfpEngineToken,
    armed: bool,
}

impl Drop for ReadTransaction<'_> {
    fn drop(&mut self) {
        if self.armed {
            wfp_transaction::transaction_abort(self.token);
        }
    }
}

fn lookup<T>(
    operation: &'static str,
    not_found: u32,
    read: impl FnOnce(&mut *mut T) -> u32,
) -> Result<Option<OwnedRow<T>>, PlatformError> {
    let mut raw = std::ptr::null_mut();
    let code = read(&mut raw);
    if code == not_found {
        return Ok(None);
    }
    if code != 0 {
        return Err(PlatformError::Win32 {
            operation,
            code,
            message: format!("Win32 error 0x{code:08X}"),
        });
    }
    NonNull::new(raw)
        .map(|row| Some(OwnedRow(row)))
        .ok_or_else(|| unconfirmed("successful WFP lookup returned no object"))
}

struct OwnedRow<T>(NonNull<T>);

impl<T> OwnedRow<T> {
    fn as_ref(&self) -> &T {
        // SAFETY: only a successful BFE lookup constructs this owner.
        unsafe { self.0.as_ref() }
    }
}

impl<T> Drop for OwnedRow<T> {
    fn drop(&mut self) {
        let mut ptr = self.0.as_ptr().cast();
        // SAFETY: the allocation came from a successful BFE lookup.
        unsafe { FwpmFreeMemory0(&mut ptr) };
    }
}
