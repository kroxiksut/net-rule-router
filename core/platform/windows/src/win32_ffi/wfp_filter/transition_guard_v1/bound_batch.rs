//! Bound WFP object expectations. Constructing a batch does not install it or
//! attest its ownership. The caller must independently verify SID and LUID
//! provenance and persist the attempt binding before any mutation.

use super::restricted_acl::Descriptor;
use super::*;
use std::num::NonZeroU64;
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
    sid: String,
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
    /// Validate the shape supported by this native batch before a journal is
    /// prepared. This does not resolve interfaces or authorize installation.
    pub fn validate_scope<'a>(
        scopes: impl IntoIterator<Item = (&'a str, IpAddr)>,
    ) -> Result<(), PlatformError> {
        let scopes: Vec<_> = scopes.into_iter().take(MAX_PAIRS + 1).collect();
        if !(1..=MAX_PAIRS).contains(&scopes.len()) {
            return Err(unconfirmed("unsupported native guard scope count"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (sid, destination) in scopes {
            if !ordinary_sid_shape(sid) || !unicast(destination) {
                return Err(unconfirmed(
                    "unsupported native guard principal or destination",
                ));
            }
            if !seen.insert((sid, destination)) {
                return Err(unconfirmed(
                    "duplicate principal and destination in guard batch",
                ));
            }
        }
        Ok(())
    }

    /// Compare the full native binding, including SID descriptors and approved
    /// interfaces. Matching a nonce or the reserved keys alone is insufficient.
    pub fn same_binding(&self, other: &Self) -> bool {
        self.base == other.base
            && self.marker == other.marker
            && self.pairs.len() == other.pairs.len()
            && self.pairs.iter().zip(&other.pairs).all(|(a, b)| {
                a.marker == b.marker
                    && a.sid == b.sid
                    && a.expected.base == b.expected.base
                    && a.expected.descriptor == b.expected.descriptor
                    && a.expected.destination == b.expected.destination
                    && a.expected.approved_luid == b.expected.approved_luid
            })
    }

    /// Return the interface expected in both phases for this exact user and host.
    /// This does not observe the interface or installed WFP filters.
    pub fn expected_luid(&self, sid: &str, destination: IpAddr) -> Option<NonZeroU64> {
        self.pairs
            .iter()
            .find(|pair| pair.sid == sid && pair.expected.destination == destination)
            .and_then(|pair| NonZeroU64::new(pair.expected.approved_luid))
    }

    pub fn new(
        attempt: u64,
        binding_version: u8,
        nonce: [u8; 32],
        mut scopes: Vec<BoundScope<'_>>,
    ) -> Result<Self, PlatformError> {
        Self::validate_scope(scopes.iter().map(|scope| (scope.sid, scope.destination)))?;
        if attempt == 0
            || attempt > u64::MAX >> SLOT_BITS
            || binding_version != 1
            || nonce == [0; 32]
        {
            return Err(unconfirmed("unsupported batch binding or scope count"));
        }
        scopes.sort_unstable_by_key(|scope| (scope.sid, scope.destination));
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
                sid: scope.sid.to_owned(),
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

#[cfg(test)]
mod scope_validation_tests {
    use super::*;

    #[test]
    fn expected_luid_matches_the_bound_sid_and_address_family() {
        let first = "S-1-5-21-1-2-3-1001";
        let second = "S-1-5-21-1-2-3-1002";
        let ipv4 = std::net::Ipv4Addr::new(192, 0, 2, 55);
        let host = IpAddr::V4(ipv4);
        let host_v6: IpAddr = "2001:db8::55".parse().expect("IPv6 destination");
        let binding = |sid, destination, luid| BoundScope {
            sid,
            destination,
            old_luid: Some(luid),
            new_luid: Some(luid),
        };
        let batch = BoundBatch::new(
            7,
            1,
            [5; 32],
            vec![
                binding(second, host_v6, 21),
                binding(first, host, 19),
                binding(second, host, 20),
            ],
        )
        .expect("bound scope");

        assert_eq!(batch.expected_luid(first, host_v6), None);
        assert_eq!(batch.expected_luid("S-1-5-21-1-2-3-1003", host), None);
        assert_eq!(batch.expected_luid("S-1-5-21-1-2-3-01001", host), None);
        assert_eq!(
            batch.expected_luid(first, IpAddr::V6(ipv4.to_ipv6_mapped())),
            None
        );
        assert_eq!(batch.expected_luid(first, host), NonZeroU64::new(19));
        assert_eq!(batch.expected_luid(second, host), NonZeroU64::new(20));
        assert_eq!(batch.expected_luid(second, host_v6), NonZeroU64::new(21));
    }

    #[test]
    fn native_scope_rejects_empty_excessive_duplicate_and_special_destinations() {
        let sid = "S-1-5-21-1-2-3-1001";
        let address = |last| IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last));
        assert!(BoundBatch::validate_scope(std::iter::empty()).is_err());
        assert!(BoundBatch::validate_scope((1..=16).map(|n| (sid, address(n)))).is_ok());
        assert!(BoundBatch::validate_scope((1..=17).map(|n| (sid, address(n)))).is_err());
        assert!(BoundBatch::validate_scope([(sid, address(1)), (sid, address(1))]).is_err());
        assert!(BoundBatch::validate_scope([("S-1-5-18", address(1))]).is_err());
        assert!(
            BoundBatch::validate_scope([(sid, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))]).is_err()
        );
    }
}
