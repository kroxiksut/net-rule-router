//! Test-only bound WFP layout. A matching binding is configuration evidence.

use super::*;
use crate::win32_ffi::wfp_filter::transition_guard_v1::restricted_acl::Descriptor;

pub(super) const SUBLAYER: GUID = GUID::from_u128(0x4822_7fa7_5b2e_40ed_804d_58a3_3279_2075);
const NAMESPACE: u128 = 0x4822_7fa7_5b30_40ed << 64;

pub(super) struct BoundGuard {
    pub(super) pair: ExpectedPairV1,
    pub(super) marker: [u8; 50],
    pub(super) object_acl: Descriptor,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum AclObject {
    Sublayer(GUID),
    Filter(GUID),
}

impl BoundGuard {
    pub(super) fn new(
        mut pair: ExpectedPairV1,
        binding_version: u8,
        nonce: [u8; 32],
    ) -> Result<Self, PlatformError> {
        if binding_version != 1 || nonce == [0; 32] {
            return Err(unconfirmed("unsupported durable WFP guard binding"));
        }
        pair.base = NAMESPACE | (pair.base & u128::from(u64::MAX));
        let mut marker = [0; 50];
        marker[0] = 2;
        marker[1] = binding_version;
        marker[2..18].copy_from_slice(&pair.base.to_be_bytes());
        marker[18..].copy_from_slice(&nonce);
        Ok(Self {
            pair,
            marker,
            object_acl: Descriptor::restricted()?,
        })
    }

    pub(super) fn check_acls(
        &self,
        mut read: impl FnMut(AclObject) -> Result<bool, PlatformError>,
    ) -> Result<bool, PlatformError> {
        let [permit, block, _, _] = self.pair.keys();
        for object in [
            AclObject::Sublayer(SUBLAYER),
            AclObject::Filter(permit),
            AclObject::Filter(block),
        ] {
            if !read(object)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn pair(attempt: u64) -> ExpectedPairV1 {
    ExpectedPairV1::new(
        attempt,
        "S-1-5-21-1-2-3-1000",
        "192.0.2.55".parse().expect("address"),
        Some(17),
        Some(17),
    )
    .expect("fixture")
}

#[test]
fn v2_requires_the_supported_durable_binding_version_and_nonzero_nonce() {
    assert!(BoundGuard::new(pair(7), 2, [1; 32]).is_err());
    assert!(BoundGuard::new(pair(7), 1, [0; 32]).is_err());
}

#[test]
fn v2_namespace_and_marker_cannot_alias_v1_or_another_attempt() {
    let first = BoundGuard::new(pair(7), 1, [1; 32]).expect("first");
    let second = BoundGuard::new(pair(8), 1, [1; 32]).expect("second");
    assert_ne!(first.pair.keys(), pair(7).keys());
    assert_ne!(first.marker, second.marker);
    assert_eq!(&first.marker[18..], &[1; 32]);
}

#[test]
fn v2_refuses_an_acl_mismatch_on_any_of_the_three_objects() {
    let bound = BoundGuard::new(pair(7), 1, [1; 32]).expect("binding");
    let [permit, block, _, _] = bound.pair.keys();
    let objects = [
        AclObject::Sublayer(SUBLAYER),
        AclObject::Filter(permit),
        AclObject::Filter(block),
    ];
    let mut observed = Vec::new();
    assert!(bound
        .check_acls(|object| {
            observed.push(object);
            Ok(true)
        })
        .expect("read"));
    assert_eq!(observed, objects);
    for rejected in objects {
        assert!(!bound
            .check_acls(|object| Ok(object != rejected))
            .expect("read"));
    }
}

#[test]
fn v2_native_rows_are_bound_and_use_explicit_object_security() {
    let _: fn(&BoundGuard) -> Result<(), PlatformError> = create_bound_with_wfp;
    let bound = BoundGuard::new(pair(7), 1, [1; 32]).expect("binding");
    let wrong = BoundGuard::new(pair(7), 1, [2; 32]).expect("other nonce");
    let layout = Layout::Bound(&bound);
    // SAFETY: bound owns the native object descriptor through this check.
    assert!(
        unsafe { super::super::restricted_acl::matches_restricted_acl(layout.descriptor()) }
            .expect("descriptor")
    );
    with_sublayer(&bound.pair, layout, |layer| {
        assert!(matches_sublayer(layer, &bound.pair, layout));
        assert!(!matches_sublayer(layer, &wrong.pair, Layout::Bound(&wrong)));
    });
    with_filter(&bound.pair, layout, Slot::Permit, |permit| {
        with_filter(&bound.pair, layout, Slot::Block, |block| {
            let mut permit = *permit;
            let mut block = *block;
            permit.effectiveWeight = permit.weight;
            block.effectiveWeight = block.weight;
            let verifies = |permit: &FWPM_FILTER0, block: &FWPM_FILTER0| {
                let mut records = [Some(permit), Some(block), None, None].into_iter();
                // SAFETY: both native rows and their data remain in the builder callbacks.
                unsafe {
                    bound
                        .pair
                        .matches_layout(SUBLAYER, &bound.marker, |_| Ok(records.next().flatten()))
                }
                .expect("exact native layout")
            };
            assert!(verifies(&permit, &block));
            permit.providerData = marker_blob(&wrong.marker);
            assert!(!verifies(&permit, &block));
        });
    });
}
