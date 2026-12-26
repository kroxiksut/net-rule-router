use super::*;
mod batch;
mod v2;
use crate::error::win32_codes::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND};
use crate::win32_ffi::{wfp_engine, wfp_transaction};
use std::ptr::NonNull;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterGetSecurityInfoByKey0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0,
    FwpmSubLayerGetSecurityInfoByKey0, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Access {
    Read,
    Write,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Permit,
    Block,
}

trait TransactionEngine {
    fn begin(&mut self, access: Access) -> Result<(), PlatformError>;
    fn commit(&mut self) -> Result<(), PlatformError>;
    fn abort(&mut self);
}

trait GuardEngine: TransactionEngine {
    fn sublayer_exists(&mut self) -> Result<bool, PlatformError>;
    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError>;
    fn add_sublayer(&mut self, expected: &ExpectedPairV1) -> Result<(), PlatformError>;
    fn add_filter(&mut self, expected: &ExpectedPairV1, slot: Slot) -> Result<(), PlatformError>;
    fn verify_sublayer(&mut self, expected: &ExpectedPairV1) -> Result<bool, PlatformError>;
    fn verify_filters(&mut self, expected: &ExpectedPairV1) -> Result<bool, PlatformError>;
    fn verify_acls(&mut self) -> Result<bool, PlatformError>;
}

fn create_exclusive(
    engine: &mut impl GuardEngine,
    expected: &ExpectedPairV1,
) -> Result<(), PlatformError> {
    in_transaction(engine, Access::Write, |engine| {
        if engine.sublayer_exists()? {
            return Err(unconfirmed("reserved guard sublayer already exists"));
        }
        for key in expected.keys() {
            if engine.key_exists(key)? {
                return Err(unconfirmed("reserved attempt key already exists"));
            }
        }
        engine.add_sublayer(expected)?;
        engine.add_filter(expected, Slot::Permit)?;
        engine.add_filter(expected, Slot::Block)
    })
}

fn verify_existing(
    engine: &mut impl GuardEngine,
    expected: &ExpectedPairV1,
) -> Result<(), PlatformError> {
    in_transaction(engine, Access::Read, |engine| {
        if !engine.verify_sublayer(expected)?
            || !engine.verify_filters(expected)?
            || !engine.verify_acls()?
        {
            return Err(unconfirmed("guard readback was incomplete or different"));
        }
        Ok(())
    })
}

fn in_transaction<T: TransactionEngine, Output>(
    engine: &mut T,
    access: Access,
    operation: impl FnOnce(&mut T) -> Result<Output, PlatformError>,
) -> Result<Output, PlatformError> {
    engine.begin(access)?;
    let mut transaction = Pending {
        engine,
        armed: true,
    };
    let output = operation(transaction.engine)?;
    transaction.engine.commit()?;
    transaction.armed = false;
    Ok(output)
}

struct Pending<'a, T: TransactionEngine> {
    engine: &'a mut T,
    armed: bool,
}

impl<T: TransactionEngine> Drop for Pending<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            // A lost commit reply may mean the transaction already committed.
            // Abort only a pending transaction in this session. Never delete
            // individual objects as compensation.
            self.engine.abort();
        }
    }
}

/// This prototype has no activation caller or release operation. An error
/// after attempting creation can leave a committed hold in place.
fn create_with_wfp(expected: &ExpectedPairV1) -> Result<(), PlatformError> {
    with_session(Layout::Legacy, |engine| create_exclusive(engine, expected))?;
    verify_with_wfp(expected)
}

/// Read back after a crash or a lost commit reply. This confirms only the
/// configured native objects; classification and route proof are separate.
fn verify_with_wfp(expected: &ExpectedPairV1) -> Result<(), PlatformError> {
    with_session(Layout::Legacy, |engine| verify_existing(engine, expected))
}

fn create_bound_with_wfp(bound: &v2::BoundGuard) -> Result<(), PlatformError> {
    let layout = Layout::Bound(bound);
    with_session(layout, |engine| create_exclusive(engine, &bound.pair))?;
    verify_bound_with_wfp(bound)
}

fn verify_bound_with_wfp(bound: &v2::BoundGuard) -> Result<(), PlatformError> {
    with_session(Layout::Bound(bound), |engine| {
        verify_existing(engine, &bound.pair)
    })
}

fn with_session<Output>(
    layout: Layout<'_>,
    call: impl FnOnce(&mut NativeEngine<'_>) -> Result<Output, PlatformError>,
) -> Result<Output, PlatformError> {
    let mut session = Session(Some(wfp_engine::engine_open()?));
    let token = session
        .0
        .as_ref()
        .ok_or_else(|| unconfirmed("WFP session missing"))?;
    let result = call(&mut NativeEngine(token, layout));
    let close = session.close();
    let output = result?;
    close?;
    Ok(output)
}

struct Session(Option<WfpEngineToken>);

impl Session {
    fn close(&mut self) -> Result<(), PlatformError> {
        self.0.take().map_or(Ok(()), wfp_engine::engine_close)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[derive(Clone, Copy)]
enum Layout<'a> {
    Legacy,
    Bound(&'a v2::BoundGuard),
    Batch {
        marker: &'a [u8; 52],
        acl: &'a super::restricted_acl::Descriptor,
    },
}

impl<'a> Layout<'a> {
    fn sublayer(self) -> GUID {
        match self {
            Self::Legacy => SUBLAYER_KEY,
            Self::Bound(_) => v2::SUBLAYER,
            Self::Batch { .. } => batch::SUBLAYER,
        }
    }

    fn marker(self, legacy: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Legacy => legacy,
            Self::Bound(bound) => &bound.marker,
            Self::Batch { marker, .. } => marker,
        }
    }

    fn descriptor(self) -> PSECURITY_DESCRIPTOR {
        match self {
            Self::Legacy => PSECURITY_DESCRIPTOR::default(),
            Self::Bound(bound) => bound.object_acl.handle(),
            Self::Batch { acl, .. } => acl.handle(),
        }
    }
}

struct NativeEngine<'a>(&'a WfpEngineToken, Layout<'a>);

impl TransactionEngine for NativeEngine<'_> {
    fn begin(&mut self, access: Access) -> Result<(), PlatformError> {
        match access {
            Access::Read => wfp_transaction::transaction_begin_read_only(self.0),
            Access::Write => wfp_transaction::transaction_begin(self.0),
        }
    }

    fn commit(&mut self) -> Result<(), PlatformError> {
        wfp_transaction::transaction_commit(self.0)
    }

    fn abort(&mut self) {
        wfp_transaction::transaction_abort(self.0);
    }
}

impl GuardEngine for NativeEngine<'_> {
    fn sublayer_exists(&mut self) -> Result<bool, PlatformError> {
        self.sublayer().map(|layer| layer.is_some())
    }

    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError> {
        self.filter(key).map(|filter| filter.is_some())
    }

    fn add_sublayer(&mut self, expected: &ExpectedPairV1) -> Result<(), PlatformError> {
        let code = with_sublayer(expected, self.1, |row| {
            // SAFETY: the session and all row buffers live for this call.
            unsafe { FwpmSubLayerAdd0(token_to_handle(self.0), row, self.1.descriptor()) }
        });
        check_status("FwpmSubLayerAdd0", code)
    }

    fn add_filter(&mut self, expected: &ExpectedPairV1, slot: Slot) -> Result<(), PlatformError> {
        let code = with_filter(expected, self.1, slot, |row| {
            // SAFETY: the session and all row buffers live for this call.
            unsafe { FwpmFilterAdd0(token_to_handle(self.0), row, self.1.descriptor(), None) }
        });
        check_status("FwpmFilterAdd0", code)
    }

    fn verify_sublayer(&mut self, expected: &ExpectedPairV1) -> Result<bool, PlatformError> {
        Ok(self
            .sublayer()?
            .is_some_and(|row| matches_sublayer(row.as_ref(), expected, self.1)))
    }

    fn verify_filters(&mut self, expected: &ExpectedPairV1) -> Result<bool, PlatformError> {
        let rows = expected.keys().map(|key| self.filter(key));
        let [a, b, c, d] = rows;
        let rows = [a?, b?, c?, d?];
        let mut rows = rows.iter();
        // SAFETY: each successful lookup returns an owned BFE buffer; the
        // allocations remain live until matches_readback returns.
        unsafe {
            expected.matches_layout(self.1.sublayer(), self.1.marker(&[]), |_| {
                rows.next()
                    .map(|row| row.as_ref().map(OwnedRow::as_ref))
                    .ok_or_else(|| unconfirmed("unexpected lookup from verifier"))
            })
        }
    }

    fn verify_acls(&mut self) -> Result<bool, PlatformError> {
        match self.1 {
            Layout::Legacy => Ok(true),
            Layout::Bound(bound) => bound.check_acls(|object| self.verify_acl(object)),
            Layout::Batch { .. } => Err(unconfirmed("single-pair ACL check cannot verify a batch")),
        }
    }
}

impl NativeEngine<'_> {
    fn sublayer(&self) -> Result<Option<OwnedRow<FWPM_SUBLAYER0>>, PlatformError> {
        self.sublayer_at(self.1.sublayer())
    }

    fn sublayer_at(&self, key: GUID) -> Result<Option<OwnedRow<FWPM_SUBLAYER0>>, PlatformError> {
        lookup("FwpmSubLayerGetByKey0", FWP_E_SUBLAYER_NOT_FOUND, |out| {
            // SAFETY: the engine and key are live and out is writable.
            unsafe { FwpmSubLayerGetByKey0(token_to_handle(self.0), &key, out) }
        })
    }

    fn filter(&self, key: GUID) -> Result<Option<OwnedRow<FWPM_FILTER0>>, PlatformError> {
        lookup("FwpmFilterGetByKey0", FWP_E_FILTER_NOT_FOUND, |out| {
            // SAFETY: the engine and key are live and out is writable.
            unsafe { FwpmFilterGetByKey0(token_to_handle(self.0), &key, out) }
        })
    }

    fn verify_acl(&self, object: v2::AclObject) -> Result<bool, PlatformError> {
        let handle = token_to_handle(self.0);
        let info = (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let (operation, code) = match object {
            v2::AclObject::Sublayer(key) => (
                "FwpmSubLayerGetSecurityInfoByKey0",
                // SAFETY: key and output address are live for the BFE call.
                unsafe {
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
                },
            ),
            v2::AclObject::Filter(key) => (
                "FwpmFilterGetSecurityInfoByKey0",
                // SAFETY: key and output address are live for the BFE call.
                unsafe {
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
                },
            ),
        };
        check_status(operation, code)?;
        let allocation = NonNull::new(descriptor.0)
            .map(OwnedRow)
            .ok_or_else(|| unconfirmed("WFP returned no object security descriptor"))?;
        // SAFETY: the successful BFE call owns the returned descriptor through
        // validation, then OwnedRow returns the allocation to BFE.
        unsafe {
            super::restricted_acl::matches_restricted_acl(PSECURITY_DESCRIPTOR(
                allocation.0.as_ptr(),
            ))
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
    check_status(operation, code)?;
    NonNull::new(raw)
        .map(|row| Some(OwnedRow(row)))
        .ok_or_else(|| unconfirmed("successful lookup returned no object"))
}

struct OwnedRow<T>(NonNull<T>);

impl<T> OwnedRow<T> {
    fn as_ref(&self) -> &T {
        // SAFETY: only successful BFE object lookups construct OwnedRow.
        unsafe { self.0.as_ref() }
    }
}

impl<T> Drop for OwnedRow<T> {
    fn drop(&mut self) {
        let mut ptr = self.0.as_ptr().cast();
        // SAFETY: this allocation came from a successful BFE get-by-key call.
        unsafe { FwpmFreeMemory0(&mut ptr) };
    }
}

fn check_status(operation: &'static str, code: u32) -> Result<(), PlatformError> {
    if code == 0 {
        Ok(())
    } else {
        Err(PlatformError::Win32 {
            operation,
            code,
            message: format!("Win32 error 0x{code:08X}"),
        })
    }
}

fn with_sublayer<T>(
    expected: &ExpectedPairV1,
    layout: Layout<'_>,
    call: impl FnOnce(&FWPM_SUBLAYER0) -> T,
) -> T {
    let mut name = display_name();
    // The persistent sublayer belongs to a single attempt in this format.
    let legacy_marker = expected.base.to_le_bytes();
    call(&FWPM_SUBLAYER0 {
        subLayerKey: layout.sublayer(),
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            ..Default::default()
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerData: marker_blob(layout.marker(&legacy_marker)),
        weight: SUBLAYER_WEIGHT,
        ..Default::default()
    })
}

fn matches_sublayer(row: &FWPM_SUBLAYER0, expected: &ExpectedPairV1, layout: Layout<'_>) -> bool {
    row.subLayerKey == layout.sublayer()
        && row.weight == SUBLAYER_WEIGHT
        && row.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
        && row.providerKey.is_null()
        && provider_data_matches(
            &row.providerData,
            layout.marker(&expected.base.to_le_bytes()),
        )
}

fn marker_blob(marker: &[u8]) -> FWP_BYTE_BLOB {
    if marker.is_empty() {
        FWP_BYTE_BLOB::default()
    } else {
        FWP_BYTE_BLOB {
            size: marker.len() as u32,
            data: marker.as_ptr().cast_mut(),
        }
    }
}

fn with_filter<T>(
    expected: &ExpectedPairV1,
    layout: Layout<'_>,
    slot: Slot,
    call: impl FnOnce(&FWPM_FILTER0) -> T,
) -> T {
    let mut name = display_name();
    let mut v6 = FWP_V6_ADDR_AND_MASK::default();
    let (layer, address) = match expected.destination {
        IpAddr::V4(ip) => (FWPM_LAYER_ALE_AUTH_CONNECT_V4, condition_remote_ip_v4(ip)),
        IpAddr::V6(ip) => {
            v6.addr = ip.octets();
            v6.prefixLength = 128;
            (
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                condition_remote_subnet_v6(&mut v6),
            )
        }
    };
    let mut descriptor = FWP_BYTE_BLOB {
        size: expected.descriptor.len() as u32,
        data: expected.descriptor.as_ptr().cast_mut(),
    };
    let mut luid = expected.approved_luid;
    let mut conditions = [
        address,
        condition_user_id(&mut descriptor),
        condition_local_interface(&mut luid),
    ];
    let [permit_key, block_key, _, _] = expected.keys();
    let (filter_key, action, flags, mut weight, count) = match slot {
        Slot::Permit => (permit_key, FWP_ACTION_PERMIT, PERSISTENT, PERMIT_WEIGHT, 3),
        Slot::Block => (
            block_key,
            FWP_ACTION_BLOCK,
            HARD_PERSISTENT,
            BLOCK_WEIGHT,
            2,
        ),
    };
    call(&FWPM_FILTER0 {
        filterKey: filter_key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            ..Default::default()
        },
        flags,
        layerKey: layer,
        subLayerKey: layout.sublayer(),
        providerData: marker_blob(layout.marker(&[])),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        },
        action: FWPM_ACTION0 {
            r#type: action,
            ..Default::default()
        },
        numFilterConditions: count,
        filterCondition: conditions.as_mut_ptr(),
        ..Default::default()
    })
}

fn display_name() -> Vec<u16> {
    "NetRuleRouter managed transition guard"
        .encode_utf16()
        .chain([0])
        .collect()
}

#[test]
fn native_adapter_builds_exact_objects_for_the_shared_verifier() {
    let _: fn(&ExpectedPairV1) -> Result<(), PlatformError> = create_with_wfp;
    let expected = tests::expected();
    let other = ExpectedPairV1::new(
        72,
        "S-1-5-21-1-2-3-1000",
        "2001:db8::55".parse().expect("fixture IPv6 address"),
        Some(17),
        Some(17),
    )
    .expect("second fixture");
    let layout = Layout::Legacy;
    with_sublayer(&expected, layout, |row| {
        assert!(matches_sublayer(row, &expected, layout));
        assert!(!matches_sublayer(row, &other, layout));
        let mut wrong = *row;
        wrong.weight -= 1;
        assert!(!matches_sublayer(&wrong, &expected, layout));
        wrong.weight = row.weight;
        wrong.providerData.size = 0;
        assert!(!matches_sublayer(&wrong, &expected, layout));
    });
    for pair in [&expected, &other] {
        with_filter(pair, layout, Slot::Permit, |permit| {
            with_filter(pair, layout, Slot::Block, |block| {
                let mut permit = *permit;
                let mut block = *block;
                // Model BFE reporting the expected effective weights.
                permit.effectiveWeight = permit.weight;
                block.effectiveWeight = block.weight;
                let mut rows = [Some(&permit), Some(&block), None, None].into_iter();
                // SAFETY: the builder callbacks hold both sets of buffers live.
                let exact = unsafe { pair.matches_readback(|_| Ok(rows.next().flatten())) };
                assert!(exact.expect("synthetic readback"));
            });
        });
    }
}

#[path = "lifecycle_tests.rs"]
mod tests;
