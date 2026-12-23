//! Isolated experiment for a persistent, exact-address ALE guard. This module
//! exists only in Windows test builds. It has no production policy authority.
//! The ignored live tests are for a designated isolated VM with a dedicated
//! ordinary test user and configurable lab peer using the documentation IPs.
//! Confirm VM rollback and an independent management path before running them.

use super::*;
use crate::win32_ffi::{wfp_engine, wfp_transaction};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SUBLAYER_UNIVERSAL,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{LookupAccountSidW, SidTypeUser, PSID, SID_NAME_USE};

const COUNT: usize = 6;
const FIXTURE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 55);
const FIXTURE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55);
const WEIGHT: u64 = u64::MAX - 4096;

#[derive(Clone, Copy)]
struct GuardSpec {
    key: GUID,
    layer: GUID,
    address: IpAddr,
}

fn specs() -> [GuardSpec; COUNT] {
    // These are reserved experiment keys, outside the ordinary NRR namespace.
    // Keep them stable so recovery can find them after the test process exits.
    let rows = [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, IpAddr::V4(FIXTURE_V4)),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, IpAddr::V4(FIXTURE_V4)),
        (
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            IpAddr::V6(FIXTURE_V4.to_ipv6_mapped()),
        ),
        (
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            IpAddr::V6(FIXTURE_V4.to_ipv6_mapped()),
        ),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, IpAddr::V6(FIXTURE_V6)),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, IpAddr::V6(FIXTURE_V6)),
    ];
    std::array::from_fn(|i| GuardSpec {
        key: GUID::from_u128(0x781b_b4a9_8d72_43bb_a211_9e26_be1d_1000 + i as u128),
        layer: rows[i].0,
        address: rows[i].1,
    })
}

fn guard_flags() -> FWPM_FILTER_FLAGS {
    FWPM_FILTER_FLAGS(FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0)
}

impl GuardSpec {
    /// Keep the native condition buffers alive for a synchronous callback.
    fn with_row<T>(&self, descriptor: &[u8], callback: impl FnOnce(&mut FWPM_FILTER0) -> T) -> T {
        let mut v6 = FWP_V6_ADDR_AND_MASK::default();
        let address = match self.address {
            IpAddr::V4(ip) => condition_remote_ip_v4(ip),
            IpAddr::V6(ip) => {
                v6.addr = ip.octets();
                v6.prefixLength = 128;
                condition_remote_subnet_v6(&mut v6)
            }
        };
        let mut user = FWP_BYTE_BLOB {
            size: descriptor.len() as u32,
            data: descriptor.as_ptr() as *mut u8,
        };
        let mut conditions = [address, condition_user_id(&mut user)];
        let mut weight = WEIGHT;
        let mut name: Vec<u16> = "NetRuleRouter isolated guard experiment"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut row = FWPM_FILTER0 {
            filterKey: self.key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            layerKey: self.layer,
            subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
            flags: guard_flags(),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..FWPM_ACTION0::default()
            },
            ..FWPM_FILTER0::default()
        };
        callback(&mut row)
    }

    fn matches(&self, row: &FWPM_FILTER0, descriptor: &[u8]) -> bool {
        if row.filterKey != self.key
            || row.layerKey != self.layer
            || row.subLayerKey != FWPM_SUBLAYER_UNIVERSAL
            || !row.providerKey.is_null()
            || row.flags != guard_flags()
            || row.action.r#type != FWP_ACTION_BLOCK
            || row.weight.r#type != FWP_UINT64
            || row.numFilterConditions != 2
            || row.filterCondition.is_null()
        {
            return false;
        }
        // SAFETY: the type selects the pointer to the weight owned by WFP or
        // by the live synthetic row fixture.
        let weight = unsafe { row.weight.Anonymous.uint64 };
        if weight.is_null() || unsafe { *weight } != WEIGHT {
            return false;
        }
        // SAFETY: the caller keeps the row and its two condition buffers live.
        let conditions = unsafe { std::slice::from_raw_parts(row.filterCondition, 2) };
        conditions.iter().all(|c| c.matchType == FWP_MATCH_EQUAL)
            && conditions.iter().any(|c| {
                c.fieldKey == FWPM_CONDITION_ALE_USER_ID
                    && c.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
                    // SAFETY: the value type selects the live descriptor blob.
                    && condition_blob_matches(unsafe { c.conditionValue.Anonymous.sd }, descriptor)
            })
            && conditions.iter().any(|c| self.matches_address(c))
    }

    fn matches_address(&self, c: &FWPM_FILTER_CONDITION0) -> bool {
        if c.fieldKey != FWPM_CONDITION_IP_REMOTE_ADDRESS {
            return false;
        }
        match self.address {
            IpAddr::V4(ip) if c.conditionValue.r#type == FWP_UINT32 => {
                // SAFETY: the type selects the inline IPv4 address.
                unsafe { c.conditionValue.Anonymous.uint32 == u32::from(ip) }
            }
            IpAddr::V6(ip) if c.conditionValue.r#type == FWP_V6_ADDR_MASK => {
                // SAFETY: the type selects the pointer to the live IPv6 mask.
                let mask = unsafe { c.conditionValue.Anonymous.v6AddrMask };
                !mask.is_null()
                    // SAFETY: the caller keeps the condition buffer live.
                    && unsafe { (*mask).prefixLength == 128 && (*mask).addr == ip.octets() }
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Readback {
    Absent,
    Exact,
    Mismatched,
}

fn complete_readback(states: &[Readback], expected: Readback) -> bool {
    states.len() == COUNT && states.iter().all(|state| *state == expected)
}

fn rollback_allowed(states: &[Readback]) -> bool {
    states.len() == COUNT && !states.contains(&Readback::Mismatched)
}

fn win32(operation: &'static str, code: u32) -> PlatformError {
    PlatformError::Win32 {
        operation,
        code,
        message: format!("Win32 error 0x{code:08X}"),
    }
}

fn unconfirmed(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "isolated WFP guard experiment",
        detail: detail.into(),
    }
}

fn read_one(
    token: &WfpEngineToken,
    spec: &GuardSpec,
    descriptor: &[u8],
) -> Result<Readback, PlatformError> {
    let mut row: *mut FWPM_FILTER0 = std::ptr::null_mut();
    // SAFETY: the engine and key are live and row is an output pointer.
    let code = unsafe { FwpmFilterGetByKey0(token_to_handle(token), &spec.key, &mut row) };
    if code == FWP_E_FILTER_NOT_FOUND {
        return Ok(Readback::Absent);
    }
    if code != 0 {
        return Err(win32("FwpmFilterGetByKey0", code));
    }
    if row.is_null() {
        return Err(unconfirmed("readback returned no row"));
    }
    // SAFETY: the successful call owns a filter row until the matching free.
    let matches = spec.matches(unsafe { &*row }, descriptor);
    let mut allocation: *mut c_void = row.cast();
    // SAFETY: this pointer came from FwpmFilterGetByKey0.
    unsafe { FwpmFreeMemory0(&mut allocation) };
    Ok(if matches {
        Readback::Exact
    } else {
        Readback::Mismatched
    })
}

fn read_all(token: &WfpEngineToken, descriptor: &[u8]) -> Result<[Readback; COUNT], PlatformError> {
    let mut states = [Readback::Absent; COUNT];
    for (state, spec) in states.iter_mut().zip(specs().iter()) {
        *state = read_one(token, spec, descriptor)?;
    }
    Ok(states)
}

fn with_engine<T>(
    call: impl FnOnce(&WfpEngineToken) -> Result<T, PlatformError>,
) -> Result<T, PlatformError> {
    let token = wfp_engine::engine_open()?;
    let result = call(&token);
    let close = wfp_engine::engine_close(token);
    let result = result?;
    close?;
    Ok(result)
}

fn in_transaction(
    token: &WfpEngineToken,
    call: impl FnOnce() -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    wfp_transaction::transaction_begin(token)?;
    if let Err(error) = call() {
        wfp_transaction::transaction_abort(token);
        return Err(error);
    }
    wfp_transaction::transaction_commit(token)
}

fn install(descriptor: &[u8], owns_attempt: &mut bool) -> Result<(), PlatformError> {
    with_engine(|token| {
        in_transaction(token, || {
            if !complete_readback(&read_all(token, descriptor)?, Readback::Absent) {
                return Err(unconfirmed("reserved experiment keys already present"));
            }
            // From here, a failed/uncertain commit still needs checked recovery.
            *owns_attempt = true;
            for spec in specs() {
                let code = spec.with_row(descriptor, |row| {
                    // SAFETY: the engine and all row buffers are live throughout.
                    unsafe {
                        FwpmFilterAdd0(
                            token_to_handle(token),
                            row,
                            PSECURITY_DESCRIPTOR::default(),
                            None,
                        )
                    }
                });
                if code != 0 {
                    return Err(win32("FwpmFilterAdd0", code));
                }
            }
            Ok(())
        })
    })?;
    // Reopen the engine; an acknowledgement from the installer is insufficient.
    verify(descriptor, Readback::Exact)
}

fn verify(descriptor: &[u8], expected: Readback) -> Result<(), PlatformError> {
    with_engine(|token| {
        if !complete_readback(&read_all(token, descriptor)?, expected) {
            return Err(unconfirmed("guard readback was incomplete or different"));
        }
        Ok(())
    })
}

fn rollback(descriptor: &[u8]) -> Result<(), PlatformError> {
    with_engine(|token| {
        in_transaction(token, || {
            let states = read_all(token, descriptor)?;
            // Check every key before deleting any. A mismatched row is not ours
            // to remove; absence is acceptable for an interrupted rollback.
            if !rollback_allowed(&states) {
                return Err(unconfirmed("refusing to delete mismatched experiment keys"));
            }
            for (state, spec) in states.iter().zip(specs().iter()) {
                if *state == Readback::Exact {
                    // SAFETY: this exact key matched the test descriptor and the
                    // verification and deletion share a WFP transaction.
                    let code = unsafe { FwpmFilterDeleteByKey0(token_to_handle(token), &spec.key) };
                    if code != 0 && code != FWP_E_FILTER_NOT_FOUND {
                        return Err(win32("FwpmFilterDeleteByKey0", code));
                    }
                }
            }
            Ok(())
        })
    })?;
    verify(descriptor, Readback::Absent)
}

// Only ordinary account-shaped SID values are accepted as fixture inputs.
// The operator chooses a dedicated non-administrator account in the test VM.
fn ordinary_test_sid(sid: &str) -> bool {
    if sid.len() > 184 {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let values: Option<Vec<_>> = rest
        .split('-')
        .map(|part| part.parse::<u32>().ok().filter(|n| n.to_string() == part))
        .collect();
    matches!(values.as_deref(), Some([_, _, _, rid]) if *rid >= 1000)
}

fn resolve_ordinary_test_user(sid: &str) -> Result<(), PlatformError> {
    if !ordinary_test_sid(sid) {
        return Err(unconfirmed(
            "an ordinary dedicated test account SID is required",
        ));
    }
    let wide: Vec<u16> = sid.encode_utf16().chain([0]).collect();
    let mut account = PSID::default();
    // SAFETY: the string is NUL terminated; the returned SID is LocalAlloc'd.
    unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut account) }
        .map_err(|error| win32("ConvertStringSidToSidW", error.code().0 as u32))?;
    let lookup = (|| {
        let mut name_len = 0u32;
        let mut domain_len = 0u32;
        let mut kind = SID_NAME_USE::default();
        // SAFETY: the valid account is live; absent output buffers size the lookup.
        let _ = unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                account,
                PWSTR::null(),
                &mut name_len,
                PWSTR::null(),
                &mut domain_len,
                &mut kind,
            )
        };
        if !(1..=1024).contains(&name_len) || domain_len > 1024 {
            return Err(unconfirmed("could not resolve test user"));
        }
        let mut name = vec![0u16; name_len as usize];
        let mut domain = vec![0u16; domain_len.max(1) as usize];
        // SAFETY: both output buffers have the requested lengths.
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                account,
                PWSTR(name.as_mut_ptr()),
                &mut name_len,
                PWSTR(domain.as_mut_ptr()),
                &mut domain_len,
                &mut kind,
            )
        }
        .map_err(|error| win32("LookupAccountSidW", error.code().0 as u32))?;
        if kind != SidTypeUser {
            return Err(unconfirmed("test SID does not resolve to a user account"));
        }
        Ok(())
    })();
    // SAFETY: ConvertStringSidToSidW returned this LocalAlloc-owned SID.
    let _ = unsafe { LocalFree(HLOCAL(account.0)) };
    lookup?;
    match crate::trusted_location::is_administrator(sid) {
        Ok(false) => Ok(()),
        Ok(true) | Err(_) => Err(unconfirmed("non-administrator test account not confirmed")),
    }
}

fn test_descriptor(sid: &str) -> Result<Vec<u8>, PlatformError> {
    if !ordinary_test_sid(sid) {
        return Err(unconfirmed(
            "an ordinary dedicated test account SID is required",
        ));
    }
    let (descriptor, size) = sddl_for_sid(sid)?;
    let bytes = if !descriptor.0.is_null() && (1..=65536).contains(&size) {
        // SAFETY: the descriptor helper returns this many bytes, freed below.
        Some(
            unsafe { std::slice::from_raw_parts(descriptor.0.cast::<u8>(), size as usize) }
                .to_vec(),
        )
    } else {
        None
    };
    free_sd_if_owned(descriptor);
    bytes.ok_or_else(|| unconfirmed("could not read test user descriptor"))
}

#[test]
fn transition_guard_experiment_rejects_missing_or_mismatched_readback() {
    let mut states = [Readback::Exact; COUNT];
    assert!(complete_readback(&states, Readback::Exact));
    assert!(!complete_readback(&states[..COUNT - 1], Readback::Exact));
    states[0] = Readback::Absent;
    assert!(!complete_readback(&states, Readback::Exact));
    assert!(rollback_allowed(&states));
    states[1] = Readback::Mismatched;
    assert!(!rollback_allowed(&states));
    assert!(!rollback_allowed(&states[..COUNT - 1]));
}

#[test]
fn transition_guard_experiment_requires_exact_persistent_scoping() {
    let descriptor = test_descriptor("S-1-5-21-1-2-3-1001").expect("synthetic SID");
    let other = test_descriptor("S-1-5-21-1-2-3-1002").expect("another synthetic SID");
    for spec in specs() {
        assert!(filter_id_from_guid(&spec.key).is_none());
        spec.with_row(&descriptor, |row| {
            assert!(spec.matches(row, &descriptor));
            assert!(!spec.matches(row, &other));
            row.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            assert!(!spec.matches(row, &descriptor));
            row.flags = guard_flags();
            row.numFilterConditions = 1;
            assert!(!spec.matches(row, &descriptor));
            row.numFilterConditions = 2;
            // SAFETY: the synthetic row's condition buffers are live.
            let address = unsafe { &mut *row.filterCondition };
            address.matchType =
                windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_NOT_EQUAL;
            assert!(!spec.matches(row, &descriptor));
        });
    }
    assert!(ordinary_test_sid("S-1-5-21-1-2-3-1001"));
    assert!(!ordinary_test_sid("S-1-5-18"));
    assert!(!ordinary_test_sid("S-1-5-32-544"));
}

#[test]
#[ignore = "isolated Windows VM only: needs elevated WFP access, dedicated ordinary test user SID, lab documentation-IP peer, independent rollback access; never on the test-device host"]
fn transition_guard_experiment_live_roundtrip() {
    let sid = std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("dedicated test VM user SID");
    resolve_ordinary_test_user(&sid).expect("existing ordinary test account");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    let mut owns_attempt = false;
    let installed = install(&descriptor, &mut owns_attempt);
    // Perform checked rollback even when installation or readback failed.
    let restored = if owns_attempt {
        rollback(&descriptor)
    } else {
        Ok(())
    };
    restored.expect("rollback must confirm every reserved test key absent; if it fails, recover the isolated VM");
    installed.expect("persistent exact-address guard readback");
}

#[test]
#[ignore = "recovery of this experiment only in its designated isolated VM, with the original dedicated user SID and separate rollback access"]
fn transition_guard_experiment_live_recover() {
    let sid =
        std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("original dedicated test VM user SID");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    rollback(&descriptor).expect("exact test-key rollback must be confirmed");
}
