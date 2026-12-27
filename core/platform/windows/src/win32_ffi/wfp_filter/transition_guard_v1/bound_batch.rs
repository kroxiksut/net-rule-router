//! Bound WFP object expectations. Constructing a batch does not install it or
//! attest its ownership. The caller must independently verify SID and LUID
//! provenance and persist the attempt binding before any mutation.

use super::restricted_acl::Descriptor;
use super::*;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
};

pub(super) const MAX_PAIRS: usize = 16;
pub(super) const SLOT_COUNT: usize = MAX_PAIRS * 4;
const SLOT_BITS: u32 = SLOT_COUNT.trailing_zeros();
pub(super) const NAMESPACE: u128 = 0x4822_7fa7_5b31_40ed << 64;
pub(super) const SUBLAYER: GUID = GUID::from_u128(0x4822_7fa7_5b2e_40ed_804d_58a3_3279_2076);
pub(super) const SUBLAYER_SLOT: u8 = u8::MAX;

pub struct BoundScope<'a> {
    pub sid: &'a str,
    pub destination: IpAddr,
    pub old_luid: Option<u64>,
    pub new_luid: Option<u64>,
}

pub struct BoundBatch {
    pub(super) base: u128,
    pub(super) pairs: Vec<BoundPair>,
    pub(super) marker: [u8; 52],
    pub(super) object_acl: Descriptor,
}

pub(super) struct BoundPair {
    pub(super) expected: ExpectedPairV1,
    pub(super) marker: [u8; 52],
}

impl BoundPair {
    pub(super) fn key(&self, slot: Slot) -> GUID {
        let [permit, block, _, _] = self.expected.keys();
        if slot == Slot::Permit {
            permit
        } else {
            block
        }
    }

    // The row and its pointed-to buffers must be live native WFP data.
    pub(super) unsafe fn matches_row(&self, slot: Slot, row: &FWPM_FILTER0) -> bool {
        let luid = (slot == Slot::Permit).then_some(self.expected.approved_luid);
        // SAFETY: the caller keeps the row and its condition/value buffers live.
        unsafe {
            self.expected
                .matches_row(row, self.key(slot), luid, SUBLAYER, &self.marker)
        }
    }
}

impl BoundBatch {
    pub fn new(
        attempt: u64,
        binding_version: u8,
        nonce: [u8; 32],
        mut scopes: Vec<BoundScope<'_>>,
    ) -> Result<Self, PlatformError> {
        if attempt == 0
            || attempt > u64::MAX >> SLOT_BITS
            || !(1..=MAX_PAIRS).contains(&scopes.len())
            || binding_version != 1
            || nonce == [0; 32]
        {
            return Err(unconfirmed("unsupported batch binding or scope count"));
        }
        scopes.sort_unstable_by_key(|scope| (scope.sid, scope.destination));
        if scopes
            .windows(2)
            .any(|pair| pair[0].sid == pair[1].sid && pair[0].destination == pair[1].destination)
        {
            return Err(unconfirmed(
                "duplicate principal and destination in guard batch",
            ));
        }
        let base = NAMESPACE | (u128::from(attempt) << SLOT_BITS);
        let mut marker = [0; 52];
        marker[0] = 2;
        marker[1] = binding_version;
        marker[2..18].copy_from_slice(&base.to_be_bytes());
        marker[18..50].copy_from_slice(&nonce);
        marker[50] = scopes.len() as u8;
        marker[51] = SUBLAYER_SLOT;
        let mut pairs = Vec::with_capacity(scopes.len());
        for (index, scope) in scopes.into_iter().enumerate() {
            let mut expected = ExpectedPairV1::new(
                attempt,
                scope.sid,
                scope.destination,
                scope.old_luid,
                scope.new_luid,
            )?;
            expected.base = base + (index as u128) * 4;
            let mut pair_marker = marker;
            pair_marker[51] = index as u8;
            pairs.push(BoundPair {
                expected,
                marker: pair_marker,
            });
        }
        Ok(Self {
            base,
            pairs,
            marker,
            object_acl: Descriptor::restricted()?,
        })
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = GUID> + '_ {
        self.pairs
            .iter()
            .flat_map(|pair| [pair.key(Slot::Permit), pair.key(Slot::Block)])
    }

    pub(super) fn reserved_keys(&self) -> impl Iterator<Item = GUID> + '_ {
        (0..SLOT_COUNT).map(|slot| GUID::from_u128(self.base + slot as u128))
    }

    #[cfg(test)]
    pub(super) fn matches_inventory(&self, inventory: &[GUID]) -> bool {
        inventory.len() == self.pairs.len() * 2 && self.keys().all(|key| inventory.contains(&key))
    }

    pub(super) fn matches_sublayer(&self, row: &FWPM_SUBLAYER0) -> bool {
        row.subLayerKey == SUBLAYER
            && row.weight == SUBLAYER_WEIGHT
            && row.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
            && row.providerKey.is_null()
            && provider_data_matches(&row.providerData, &self.marker)
    }
}

impl BoundBatch {
    /// Compare reserved objects, their ACLs and the readable sublayer inventory
    /// in one native read transaction. WFP may hide unreadable filters, so this
    /// does not establish complete inventory, ownership continuity, packet
    /// classification, or authorization to release a hold.
    pub fn read_native_configuration(&self) -> Result<bool, PlatformError> {
        super::readback::read_bound_native(self)
    }

    /// Report which visible parts match. This cannot attest hidden filters,
    /// packet classification, or authorize release.
    pub fn read_native_configuration_report(
        &self,
    ) -> Result<super::readback::SnapshotReport, PlatformError> {
        super::readback::read_bound_native_report(self)
    }
}
