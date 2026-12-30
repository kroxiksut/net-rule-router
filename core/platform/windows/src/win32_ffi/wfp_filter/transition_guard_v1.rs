//! Version-one read-only expectation for one exact outbound ALE address pin.
//! This contract has no installation or classification authority.

use super::*;
use nrr_platform_api::enforcement::UserPrincipal;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_FLAG_PERSISTENT;

mod bound_batch;
mod native_batch;
pub(super) mod readback;
pub use bound_batch::{BoundBatch, BoundScope};
pub use native_batch::{
    BoundBatchInstallAuthority, BoundBatchPolicyAuthority, BoundBatchReleaseAuthority,
};
pub use readback::SnapshotReport;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Slot {
    Permit,
    Block,
}

// Compile the native adapter with the synthetic tests. Managed transitions
// have no callable native installation path until live enforcement is proven.
#[cfg(test)]
mod lifecycle;
mod restricted_acl;

/// The v1 sublayer is independent of the normal NRR and experimental sublayers.
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x4822_7fa7_5b2e_40ed_804d_58a3_3279_2074);
/// Intended position below the ordinary NRR sublayer. Live arbitration needs
/// separate proof, including action rights and callouts in other sublayers.
pub const SUBLAYER_WEIGHT: u16 = 0xfffe;
const KEY_NAMESPACE: u128 = 0x4822_7fa7_5b2f_40ed << 64;
const SLOT_BITS: u32 = 2;
const BLOCK_WEIGHT: u64 = 0x100;
const PERMIT_WEIGHT: u64 = 0x200;
const PERSISTENT: FWPM_FILTER_FLAGS = FWPM_FILTER_FLAG_PERSISTENT;
const HARD_PERSISTENT: FWPM_FILTER_FLAGS =
    FWPM_FILTER_FLAGS(PERSISTENT.0 | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0);

/// Expected ALE filters derived from one verified SID, address and the same
/// approved LUID in both phases. Only ordinary Windows account-shaped SIDs
/// and outbound unicast destinations are in scope. This validates input shape
/// only. The caller must attest the actual account and fresh LUID bindings.
pub struct ExpectedPairV1 {
    base: u128,
    descriptor: Vec<u8>,
    destination: IpAddr,
    approved_luid: u64,
}

impl ExpectedPairV1 {
    /// Both LUIDs must have been confirmed independently for their phases.
    pub fn new(
        attempt: u64,
        sid: &str,
        destination: IpAddr,
        old_luid: Option<u64>,
        new_luid: Option<u64>,
    ) -> Result<Self, PlatformError> {
        let approved_luid = old_luid
            .filter(|&luid| luid != 0 && Some(luid) == new_luid)
            .ok_or_else(|| {
                unconfirmed("approved interface is unknown or changes between phases")
            })?;
        if attempt == 0
            || attempt > u64::MAX >> SLOT_BITS
            || !ordinary_sid_shape(sid)
            || !unicast(destination)
        {
            return Err(unconfirmed("unsupported attempt, principal or destination"));
        }
        let (descriptor, size) = sddl_for_sid(sid)?;
        let bytes = if !descriptor.0.is_null() && (1..=65536).contains(&size) {
            // SAFETY: the OS returned this many bytes, valid until the free below.
            Some(
                unsafe { std::slice::from_raw_parts(descriptor.0.cast::<u8>(), size as usize) }
                    .to_vec(),
            )
        } else {
            None
        };
        free_sd_if_owned(descriptor);
        Ok(Self {
            base: KEY_NAMESPACE | (u128::from(attempt) << SLOT_BITS),
            descriptor: bytes
                .ok_or_else(|| unconfirmed("could not prepare exact SID descriptor"))?,
            destination,
            approved_luid,
        })
    }

    /// Permit, block and the two reserved empty slots, in that order.
    pub fn keys(&self) -> [GUID; 4] {
        std::array::from_fn(|slot| GUID::from_u128(self.base + slot as u128))
    }

    /// Check only the attempt's reserved key space. A lookup failure must be
    /// reported as an error and never encoded as an empty slot.
    /// A positive comparison of separate reads gives no proof the rows
    /// coexisted, or that WFP classified any packet using them.
    ///
    /// # Safety
    /// Each row and its nested condition and value buffers must be valid
    /// native WFP data and stay live for the duration of this call.
    pub unsafe fn matches_readback<'a>(
        &self,
        read: impl FnMut(GUID) -> Result<Option<&'a FWPM_FILTER0>, PlatformError>,
    ) -> Result<bool, PlatformError> {
        // SAFETY: the public caller supplies the same live buffers to the
        // common layout verifier.
        unsafe { self.matches_layout(SUBLAYER_KEY, &[], read) }
    }

    unsafe fn matches_layout<'a>(
        &self,
        sublayer: GUID,
        marker: &[u8],
        mut read: impl FnMut(GUID) -> Result<Option<&'a FWPM_FILTER0>, PlatformError>,
    ) -> Result<bool, PlatformError> {
        let [permit_key, block_key, spare1, spare2] = self.keys();
        let permit = read(permit_key)?;
        let block = read(block_key)?;
        let extra1 = read(spare1)?;
        let extra2 = read(spare2)?;
        let (Some(permit), Some(block), None, None) = (permit, block, extra1, extra2) else {
            return Ok(false);
        };
        // SAFETY: the caller keeps the native WFP rows and pointed-to
        // condition values live and valid for this synchronous comparison.
        Ok(unsafe {
            self.matches_row(
                permit,
                permit_key,
                Some(self.approved_luid),
                sublayer,
                marker,
            ) && self.matches_row(block, block_key, None, sublayer, marker)
        })
    }

    unsafe fn matches_row(
        &self,
        row: &FWPM_FILTER0,
        key: GUID,
        luid: Option<u64>,
        sublayer: GUID,
        marker: &[u8],
    ) -> bool {
        let layer = match self.destination {
            IpAddr::V4(_) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            IpAddr::V6(_) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        };
        let (action, flags, weight, count) = if luid.is_some() {
            (FWP_ACTION_PERMIT, PERSISTENT, PERMIT_WEIGHT, 3)
        } else {
            (FWP_ACTION_BLOCK, HARD_PERSISTENT, BLOCK_WEIGHT, 2)
        };
        if row.filterKey != key
            || row.layerKey != layer
            || row.subLayerKey != sublayer
            || row.action.r#type != action
            || row.flags != flags
            || !row.providerKey.is_null()
            || !provider_data_matches(&row.providerData, marker)
            || read_weight(&row.weight) != Some(weight)
            || read_weight(&row.effectiveWeight) != Some(weight)
            || row.numFilterConditions != count
            || row.filterCondition.is_null()
        {
            return false;
        }
        // SAFETY: exact flags exclude HAS_PROVIDER_CONTEXT.
        if unsafe { row.Anonymous.rawContext } != 0 {
            return false;
        }
        // SAFETY: caller provides the live row and its bounded condition array.
        let conditions = unsafe { std::slice::from_raw_parts(row.filterCondition, count as usize) };
        conditions.iter().all(|c| c.matchType == FWP_MATCH_EQUAL)
            && conditions.iter().any(|c| self.address_matches(c))
            && conditions.iter().any(|c| {
                c.fieldKey == FWPM_CONDITION_ALE_USER_ID
                    && c.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
                    // SAFETY: the value type selects the live descriptor blob.
                    && condition_blob_matches(unsafe { c.conditionValue.Anonymous.sd }, &self.descriptor)
            })
            && luid.is_none_or(|expected| conditions.iter().any(|c| {
                c.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE
                    && c.conditionValue.r#type == FWP_UINT64
                    // SAFETY: the checked tag selects the live u64 pointer.
                    && unsafe { c.conditionValue.Anonymous.uint64.as_ref() } == Some(&expected)
            }))
    }

    fn address_matches(&self, condition: &FWPM_FILTER_CONDITION0) -> bool {
        if condition.fieldKey != FWPM_CONDITION_IP_REMOTE_ADDRESS {
            return false;
        }
        match self.destination {
            IpAddr::V4(ip) if condition.conditionValue.r#type == FWP_UINT32 => {
                // SAFETY: the tag selects the inline address.
                unsafe { condition.conditionValue.Anonymous.uint32 == u32::from(ip) }
            }
            IpAddr::V6(ip) if condition.conditionValue.r#type == FWP_V6_ADDR_MASK => {
                // SAFETY: the tag selects a pointer owned by the live row.
                unsafe { condition.conditionValue.Anonymous.v6AddrMask.as_ref() }
                    .is_some_and(|mask| mask.prefixLength == 128 && mask.addr == ip.octets())
            }
            _ => false,
        }
    }
}

fn provider_data_matches(observed: &FWP_BYTE_BLOB, marker: &[u8]) -> bool {
    if marker.is_empty() {
        observed.size == 0
    } else {
        condition_blob_matches(std::ptr::from_ref(observed).cast_mut(), marker)
    }
}

fn ordinary_sid_shape(sid: &str) -> bool {
    if sid.len() > 53 {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut parts = rest.rsplit('-');
    // The existing principal validation makes the final component canonical.
    // Four or more digits then implies a RID of at least 1000.
    parts.next().is_some_and(|rid| rid.len() >= 4)
        && parts.count() == 3
        && UserPrincipal::from_windows_sid(sid).is_ok_and(|user| user.has_valid_os_user_key())
}

fn unicast(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

fn unconfirmed(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "managed WFP guard expectation v1",
        detail: detail.into(),
    }
}

#[cfg(test)]
#[path = "transition_guard_v1_tests.rs"]
mod tests;
