//! Compile-only native delete calls. No engine implements batch release.

use super::*;
use crate::error::win32_codes::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmSubLayerDeleteByKey0;

const DELETE_FILTER_OP: &str = "FwpmFilterDeleteByKey0";
const DELETE_SUBLAYER_OP: &str = "FwpmSubLayerDeleteByKey0";

fn request_filter_delete(
    batch: &BoundBatch,
    key: GUID,
    delete: impl FnOnce(&GUID) -> u32,
) -> Result<(), PlatformError> {
    if !batch.keys().any(|expected| key == expected) {
        return Err(unconfirmed("attempt filter key is not in the exact batch"));
    }
    check_status(DELETE_FILTER_OP, delete(&key))
}

fn request_sublayer_delete(
    key: GUID,
    delete: impl FnOnce(&GUID) -> u32,
) -> Result<(), PlatformError> {
    if key != SUBLAYER {
        return Err(unconfirmed(
            "sublayer key is not the reserved batch sublayer",
        ));
    }
    check_status(DELETE_SUBLAYER_OP, delete(&key))
}

// These compile-only entry points are unconnected. A future adapter must
// supply the same live read-write transaction used for ownership checks.
fn stage_batch_filter_delete(
    token: &WfpEngineToken,
    batch: &BoundBatch,
    key: GUID,
) -> Result<(), PlatformError> {
    request_filter_delete(batch, key, |exact_key| {
        // SAFETY: token names the caller's WFP session and the key lives
        // throughout the synchronous native call.
        unsafe { FwpmFilterDeleteByKey0(token_to_handle(token), exact_key) }
    })
}

fn stage_batch_sublayer_delete(token: &WfpEngineToken, key: GUID) -> Result<(), PlatformError> {
    request_sublayer_delete(key, |exact_key| {
        // SAFETY: token names the caller's WFP session and the key lives
        // throughout the synchronous native call.
        unsafe { FwpmSubLayerDeleteByKey0(token_to_handle(token), exact_key) }
    })
}

fn fixture() -> BoundBatch {
    BoundBatch::new(
        7,
        1,
        [1; 32],
        vec![Scope {
            sid: "S-1-5-21-1-2-3-1000",
            destination: "192.0.2.55".parse().expect("address"),
            old_luid: Some(19),
            new_luid: Some(19),
        }],
    )
    .expect("exact batch")
}

#[test]
fn spare_foreign_and_nonbatch_sublayer_keys_never_reach_the_native_call() {
    let batch = fixture();
    for key in [
        batch.reserved_keys().last().expect("spare"),
        GUID::from_u128(8),
    ] {
        assert!(
            request_filter_delete(&batch, key, |_| panic!("unexpected filter deletion")).is_err()
        );
    }
    assert!(
        request_sublayer_delete(v2::SUBLAYER, |_| panic!("unexpected sublayer deletion")).is_err()
    );
}

#[test]
fn exact_deletion_preserves_not_found_and_in_use_as_errors() {
    let batch = fixture();
    let key = batch.keys().next().expect("filter key");
    let error = request_filter_delete(&batch, key, |observed| {
        assert_eq!(*observed, key);
        FWP_E_FILTER_NOT_FOUND
    });
    assert!(matches!(
        error,
        Err(PlatformError::Win32 {
            operation: DELETE_FILTER_OP,
            code: FWP_E_FILTER_NOT_FOUND,
            ..
        })
    ));
    for code in [FWP_E_SUBLAYER_NOT_FOUND, 0x8032_000A, 5] {
        let error = request_sublayer_delete(SUBLAYER, |observed| {
            assert_eq!(*observed, SUBLAYER);
            code
        });
        assert!(
            matches!(error, Err(PlatformError::Win32 { operation: DELETE_SUBLAYER_OP, code: actual, .. }) if actual == code)
        );
    }
}

#[test]
fn success_is_only_reported_for_the_exact_key_and_zero_status() {
    // Link the native entry points without running them.
    let _: fn(&WfpEngineToken, &BoundBatch, GUID) -> Result<(), PlatformError> =
        stage_batch_filter_delete;
    let _: fn(&WfpEngineToken, GUID) -> Result<(), PlatformError> = stage_batch_sublayer_delete;
    let batch = fixture();
    let key = batch.keys().next().expect("filter key");
    assert!(request_filter_delete(&batch, key, |observed| {
        assert_eq!(*observed, key);
        0
    })
    .is_ok());
    assert!(request_sublayer_delete(SUBLAYER, |observed| {
        assert_eq!(*observed, SUBLAYER);
        0
    })
    .is_ok());
}
