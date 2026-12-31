//! Isolated experiment for a persistent, exact-address ALE guard. This module
//! exists only in Windows test builds. It has no production policy authority.
//! The ignored live tests are for a designated isolated VM with a dedicated
//! ordinary test user and configurable lab peer using the documentation IPs.
//! Confirm VM rollback and an independent management path before running them.
//! Set NRR_ISOLATED_WFP_TEST_ATTEMPT to a positive decimal ID. Keep the same
//! ID and fixture SID throughout recovery. Allocate a fresh ID for each new
//! experiment in this guest, even after the preceding experiment is released.
//! To check persistence across a process exit, run `live_hold`, then
//! `live_verify_held` in a fresh process. To check restart persistence, run the
//! same verification after restarting the guest. Always finish with
//! `live_recover` using the original attempt ID and fixture SID. Filter
//! readback alone does not show when the guard became active or how WFP
//! classified any packet.

use super::*;
use crate::win32_ffi::{wfp_engine, wfp_transaction};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER0_0, FWPM_FILTER_FLAG_INDEXED, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_SUBLAYER_UNIVERSAL,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{LookupAccountSidW, SidTypeUser, PSID, SID_NAME_USE};

const COUNT: usize = 6;
const ATTEMPT_NAMESPACE: u128 = 0x781b_b4a9_8d72_43bc << 64;
const LEGACY_KEYS_BASE: u128 = 0x781b_b4a9_8d72_43bb_a211_9e26_be1d_1000;
const ROW_BITS: u32 = 3;
const MAX_ATTEMPT_ID: u64 = u64::MAX >> ROW_BITS;
const _: () = assert!(COUNT <= 1 << ROW_BITS);
const FIXTURE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 55);
const FIXTURE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55);
const WEIGHT: u64 = u64::MAX - 4096;

#[derive(Clone, Copy)]
struct GuardSpec {
    key: GUID,
    layer: GUID,
    address: IpAddr,
}

fn specs_with_keys(base: u128) -> [GuardSpec; COUNT] {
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
        key: GUID::from_u128(base + i as u128),
        layer: rows[i].0,
        address: rows[i].1,
    })
}

fn specs_for_attempt(attempt: u64) -> Result<[GuardSpec; COUNT], PlatformError> {
    if !(1..=MAX_ATTEMPT_ID).contains(&attempt) {
        return Err(unconfirmed(
            "attempt ID must be positive and fit the guard namespace",
        ));
    }
    // Keep attempt and row bits disjoint so keys are reproducible without a
    // process-local ID map or collisions between two supported attempt IDs.
    Ok(specs_with_keys(
        ATTEMPT_NAMESPACE | (u128::from(attempt) << ROW_BITS),
    ))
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
        self.classify(row, descriptor).0 == Readback::Exact
    }

    fn matches_configuration(&self, row: &FWPM_FILTER0, descriptor: &[u8]) -> bool {
        self.check_configuration(row, descriptor).is_ok()
    }

    fn classify(&self, row: &FWPM_FILTER0, descriptor: &[u8]) -> (Readback, String) {
        match self.check_configuration(row, descriptor) {
            Err(field) => (Readback::Mismatched, field),
            Ok(()) if !matches_weight(&row.effectiveWeight) => (
                Readback::OwnedWrongEffectiveWeight,
                "effective_weight".into(),
            ),
            Ok(()) => (Readback::Exact, "exact".into()),
        }
    }

    fn check_configuration(&self, row: &FWPM_FILTER0, descriptor: &[u8]) -> Result<(), String> {
        if row.filterKey != self.key {
            return Err("key".into());
        }
        if row.layerKey != self.layer {
            return Err("layer".into());
        }
        if row.subLayerKey != FWPM_SUBLAYER_UNIVERSAL {
            return Err("sublayer".into());
        }
        if !row.providerKey.is_null() || row.providerData.size != 0 {
            return Err("provider".into());
        }
        // BFE may index a filter on insertion. Only that addition is allowed:
        // neither persistence nor CLEAR_ACTION_RIGHT may disappear on readback.
        let requested = guard_flags().0;
        if row.flags.0 != requested && row.flags.0 != (requested | FWPM_FILTER_FLAG_INDEXED.0) {
            return Err("flags".into());
        }
        if row.action.r#type != FWP_ACTION_BLOCK {
            return Err("action".into());
        }
        if !matches_weight(&row.weight) {
            return Err("weight".into());
        }
        if row.numFilterConditions != 2 || row.filterCondition.is_null() {
            return Err("conditions".into());
        }
        // SAFETY: the exact flags above exclude HAS_PROVIDER_CONTEXT, so
        // Windows defines rawContext as the active value of the union.
        if unsafe { row.Anonymous.rawContext } != 0 {
            return Err("context".into());
        }
        // SAFETY: the caller keeps the row and its two condition buffers live.
        let conditions = unsafe { std::slice::from_raw_parts(row.filterCondition, 2) };
        if conditions.iter().any(|c| c.matchType != FWP_MATCH_EQUAL) {
            return Err("match_type".into());
        }
        let Some(user) = conditions
            .iter()
            .find(|c| c.fieldKey == FWPM_CONDITION_ALE_USER_ID)
        else {
            return Err("user".into());
        };
        if user.conditionValue.r#type != FWP_SECURITY_DESCRIPTOR_TYPE {
            return Err("user_type".into());
        }
        // SAFETY: the value type selects the live descriptor blob.
        let blob = unsafe { user.conditionValue.Anonymous.sd };
        if !condition_blob_matches(blob, descriptor) {
            // SAFETY: non-null blobs belong to the live condition. Log sizes only.
            let size = unsafe { blob.as_ref() }.map_or(0, |sd| sd.size);
            return Err(format!("sd_bytes_{}_{size}", descriptor.len()));
        }
        let Some(address) = conditions
            .iter()
            .find(|c| c.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS)
        else {
            return Err("address".into());
        };
        if !self.matches_address(address) {
            return Err(format!("address_type_{}", address.conditionValue.r#type.0));
        }
        Ok(())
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

fn matches_weight(value: &FWP_VALUE0) -> bool {
    if value.r#type != FWP_UINT64 {
        return false;
    }
    // SAFETY: FWP_UINT64 selects the pointer owned by the live WFP row or
    // synthetic fixture.
    let weight = unsafe { value.Anonymous.uint64 };
    // SAFETY: the live owner retains the pointed-to value for this check.
    !weight.is_null() && unsafe { *weight == WEIGHT }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Readback {
    Absent,
    Exact,
    OwnedWrongEffectiveWeight,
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
    key: GUID,
    expected: Option<&GuardSpec>,
    descriptor: &[u8],
) -> Result<Readback, PlatformError> {
    let mut row: *mut FWPM_FILTER0 = std::ptr::null_mut();
    // SAFETY: the engine and key are live and row is an output pointer.
    let code = unsafe { FwpmFilterGetByKey0(token_to_handle(token), &key, &mut row) };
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
    let row_ref = unsafe { &*row };
    let flags = row_ref.flags.0;
    let (state, field) = match expected {
        Some(spec) => spec.classify(row_ref, descriptor),
        None => (Readback::Mismatched, "reserved".into()),
    };
    let mut allocation: *mut c_void = row.cast();
    // SAFETY: this pointer came from FwpmFilterGetByKey0.
    unsafe { FwpmFreeMemory0(&mut allocation) };
    eprintln!(
        "NRR_GUARD slot={} requested=0x{:X} actual=0x{flags:X} field={field}",
        key.to_u128() & ((1 << ROW_BITS) - 1),
        guard_flags().0
    );
    Ok(state)
}

fn read_all(
    token: &WfpEngineToken,
    specs: &[GuardSpec; COUNT],
    descriptor: &[u8],
) -> Result<[Readback; COUNT], PlatformError> {
    read_guard_set(specs, |key, expected| {
        read_one(token, key, expected, descriptor)
    })
}

fn read_guard_set(
    specs: &[GuardSpec; COUNT],
    mut query: impl FnMut(GUID, Option<&GuardSpec>) -> Result<Readback, PlatformError>,
) -> Result<[Readback; COUNT], PlatformError> {
    let mut states = [Readback::Absent; COUNT];
    for (state, spec) in states.iter_mut().zip(specs) {
        *state = query(spec.key, Some(spec))?;
    }
    // The full attempt key space has eight slots. Slots six and seven carry
    // no guard rule in this format and must remain empty before any action.
    // Legacy fixed keys never reserved slots beyond their six known keys.
    let base = specs[0].key.to_u128();
    if base >> 64 == ATTEMPT_NAMESPACE >> 64 {
        for slot in COUNT..(1 << ROW_BITS) {
            if query(GUID::from_u128(base + slot as u128), None)? != Readback::Absent {
                return Err(unconfirmed("unexpected filter in a reserved attempt slot"));
            }
        }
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

fn install(
    specs: &[GuardSpec; COUNT],
    descriptor: &[u8],
    resume: bool,
) -> Result<(), PlatformError> {
    with_engine(|token| {
        in_transaction(token, || {
            let states = read_all(token, specs, descriptor)?;
            if resume && complete_readback(&states, Readback::Exact) {
                return Ok(());
            }
            if !complete_readback(&states, Readback::Absent) {
                return Err(unconfirmed(
                    "attempt keys are already present but cannot be resumed",
                ));
            }
            for spec in specs {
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
    verify(specs, descriptor, Readback::Exact)
}

fn verify(
    specs: &[GuardSpec; COUNT],
    descriptor: &[u8],
    expected: Readback,
) -> Result<(), PlatformError> {
    with_engine(|token| {
        wfp_transaction::transaction_begin_read_only(token)?;
        let rows = read_all(token, specs, descriptor)?;
        wfp_transaction::transaction_commit(token)?;
        if !complete_readback(&rows, expected) {
            return Err(unconfirmed("guard readback was incomplete or different"));
        }
        Ok(())
    })
}

fn rollback(specs: &[GuardSpec; COUNT], descriptor: &[u8]) -> Result<(), PlatformError> {
    with_engine(|token| {
        in_transaction(token, || {
            let states = read_all(token, specs, descriptor)?;
            // Check every key before deleting any. A mismatched row is not ours
            // to remove; absence is acceptable for an interrupted rollback.
            if !rollback_allowed(&states) {
                return Err(unconfirmed("refusing to delete mismatched experiment keys"));
            }
            for (state, spec) in states.iter().zip(specs) {
                if matches!(state, Readback::Exact | Readback::OwnedWrongEffectiveWeight) {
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
    verify(specs, descriptor, Readback::Absent)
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

pub(super) fn test_descriptor(sid: &str) -> Result<Vec<u8>, PlatformError> {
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
    states[0] = Readback::OwnedWrongEffectiveWeight;
    assert!(!complete_readback(&states, Readback::Exact));
    assert!(rollback_allowed(&states));
    states[1] = Readback::Mismatched;
    assert!(!rollback_allowed(&states));
    assert!(!rollback_allowed(&states[..COUNT - 1]));
}

#[test]
fn transition_guard_experiment_attempt_keys_cannot_alias() {
    let first = specs_for_attempt(1).expect("first attempt");
    let second = specs_for_attempt(2).expect("second attempt");
    assert!(first
        .iter()
        .all(|before| second.iter().all(|after| before.key != after.key)));
    let reopened = specs_for_attempt(1).expect("reopen first attempt");
    assert_eq!(first.map(|row| row.key), reopened.map(|row| row.key));
    let legacy = specs_with_keys(LEGACY_KEYS_BASE);
    let last = specs_for_attempt(MAX_ATTEMPT_ID).expect("largest supported attempt");
    let descriptor = test_descriptor("S-1-5-21-1-2-3-1001").expect("synthetic SID");
    for (index, row) in first.iter().enumerate() {
        assert!(filter_id_from_guid(&row.key).is_none());
        assert!(legacy.iter().all(|other| other.key != row.key));
        assert!(last.iter().all(|other| other.key != row.key));
        assert!(first[..index].iter().all(|other| other.key != row.key));
        row.with_row(&descriptor, |native| {
            assert!(reopened[index].matches_configuration(native, &descriptor));
            assert!(!second[index].matches_configuration(native, &descriptor));
        });
    }
    assert!(specs_for_attempt(0).is_err());
    assert!(specs_for_attempt(MAX_ATTEMPT_ID + 1).is_err());
    assert!(specs_for_attempt(u64::MAX).is_err());
}

#[test]
fn transition_guard_experiment_rejects_foreign_context_on_an_attempt_key() {
    let descriptor = test_descriptor("S-1-5-21-1-2-3-1001").expect("synthetic SID");
    let spec = specs_for_attempt(1).expect("fixture attempt")[0];
    spec.with_row(&descriptor, |row| {
        assert!(spec.matches_configuration(row, &descriptor));
        row.Anonymous = FWPM_FILTER0_0 { rawContext: 1 };
        assert!(!spec.matches_configuration(row, &descriptor));
        row.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };
        let mut provider_data = [1u8];
        row.providerData = FWP_BYTE_BLOB {
            size: 1,
            data: provider_data.as_mut_ptr(),
        };
        assert!(!spec.matches_configuration(row, &descriptor));
    });
}

#[test]
fn transition_guard_experiment_rejects_an_extra_attempt_slot() {
    let specs = specs_for_attempt(17).expect("fixture attempt");
    let rows = read_guard_set(&specs, |_, expected| {
        Ok(if expected.is_some() {
            Readback::Exact
        } else {
            Readback::Absent
        })
    })
    .expect("exact set with vacant reserved slots");
    assert!(complete_readback(&rows, Readback::Exact));
    for slot in COUNT..(1 << ROW_BITS) {
        let extra = GUID::from_u128(specs[0].key.to_u128() + slot as u128);
        assert!(read_guard_set(&specs, |key, expected| {
            Ok(if key == extra {
                Readback::Mismatched
            } else if expected.is_some() {
                Readback::Exact
            } else {
                Readback::Absent
            })
        })
        .is_err());
    }
}

#[test]
fn transition_guard_experiment_accepts_only_the_bfe_index_bit_on_an_otherwise_exact_row() {
    let descriptor = test_descriptor("S-1-5-21-1-2-3-1001").expect("synthetic SID");
    let other = test_descriptor("S-1-5-21-1-2-3-1002").expect("other SID");
    for spec in specs_for_attempt(42).expect("fixture attempt") {
        spec.with_row(&descriptor, |row| {
            row.effectiveWeight = row.weight;
            assert!(spec.matches(row, &descriptor));
            let indexed = guard_flags().0 | FWPM_FILTER_FLAG_INDEXED.0;
            row.flags = FWPM_FILTER_FLAGS(indexed);
            assert!(spec.matches(row, &descriptor), "only BFE indexing changed");
            assert!(!spec.matches_configuration(row, &other));
            for bit in 0..32 {
                let changed = indexed ^ (1 << bit);
                if changed != guard_flags().0 {
                    row.flags = FWPM_FILTER_FLAGS(changed);
                    assert!(!spec.matches_configuration(row, &descriptor), "bit {bit}");
                }
            }
            row.flags = FWPM_FILTER_FLAGS(indexed);
            row.action.r#type = FWP_ACTION_PERMIT;
            assert!(!spec.matches_configuration(row, &descriptor));
        });
    }
}

#[test]
fn transition_guard_experiment_requires_effective_weight() {
    let descriptor = test_descriptor("S-1-5-21-1-2-3-1001").expect("synthetic SID");
    let spec = specs_for_attempt(1).expect("fixture attempt")[0];
    spec.with_row(&descriptor, |row| {
        let mut effective_weight = WEIGHT;
        row.effectiveWeight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut effective_weight,
            },
        };
        assert!(spec.matches(row, &descriptor));

        let mut other_effective_weight = WEIGHT - 1;
        row.effectiveWeight.Anonymous.uint64 = &mut other_effective_weight;
        assert!(!spec.matches(row, &descriptor));

        row.effectiveWeight = FWP_VALUE0::default();
        assert!(!spec.matches(row, &descriptor));
    });
}

#[test]
fn transition_guard_experiment_requires_exact_persistent_scoping() {
    let descriptor = test_descriptor("S-1-5-21-1-2-3-1001").expect("synthetic SID");
    let other = test_descriptor("S-1-5-21-1-2-3-1002").expect("another synthetic SID");
    for spec in specs_for_attempt(1).expect("fixture attempt") {
        assert!(filter_id_from_guid(&spec.key).is_none());
        spec.with_row(&descriptor, |row| {
            assert!(spec.matches_configuration(row, &descriptor));
            assert!(!spec.matches_configuration(row, &other));
            row.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            assert!(!spec.matches_configuration(row, &descriptor));
            row.flags = guard_flags();
            row.numFilterConditions = 1;
            assert!(!spec.matches_configuration(row, &descriptor));
            row.numFilterConditions = 2;
            // SAFETY: the synthetic row's condition buffers are live.
            let address = unsafe { &mut *row.filterCondition };
            address.matchType =
                windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_NOT_EQUAL;
            assert!(!spec.matches_configuration(row, &descriptor));
        });
    }
    assert!(ordinary_test_sid("S-1-5-21-1-2-3-1001"));
    assert!(!ordinary_test_sid("S-1-5-18"));
    assert!(!ordinary_test_sid("S-1-5-32-544"));
}

fn live_attempt_specs() -> [GuardSpec; COUNT] {
    let attempt = std::env::var("NRR_ISOLATED_WFP_TEST_ATTEMPT").expect("original attempt ID");
    let attempt = attempt.parse::<u64>().expect("positive decimal attempt ID");
    specs_for_attempt(attempt).expect("supported attempt ID")
}

#[test]
#[ignore = "isolated Windows VM only: needs elevated WFP access, dedicated ordinary test user SID, lab documentation-IP peer, independent rollback access; never on the test-device host"]
fn transition_guard_experiment_live_roundtrip() {
    let specs = live_attempt_specs();
    let sid = std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("dedicated test VM user SID");
    resolve_ordinary_test_user(&sid).expect("existing ordinary test account");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    install(&specs, &descriptor, false).expect(
        "install fresh attempt; if the outcome is uncertain run live_recover for this attempt",
    );
    rollback(&specs, &descriptor).expect("every owned test key must be absent");
}

#[test]
#[ignore = "isolated Windows VM only: intentionally leaves documentation-IP filters installed for fresh-process verification; requires independent rollback access"]
fn transition_guard_experiment_live_hold() {
    let specs = live_attempt_specs();
    let sid = std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("dedicated test VM user SID");
    resolve_ordinary_test_user(&sid).expect("existing ordinary test account");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    install(&specs, &descriptor, true)
        .expect("hold attempt; an uncertain result needs explicit readback or recovery");
}

#[test]
#[ignore = "isolated Windows VM only: read-only verification after live_hold, using the original dedicated user SID"]
fn transition_guard_experiment_live_verify_held() {
    let specs = live_attempt_specs();
    let sid =
        std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("original dedicated test VM user SID");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    verify(&specs, &descriptor, Readback::Exact)
        .expect("all persistent experiment filters still match");
}

#[test]
#[ignore = "recovery of this experiment only in its designated isolated VM, with the original dedicated user SID and separate rollback access"]
fn transition_guard_experiment_live_recover() {
    let specs = live_attempt_specs();
    let sid =
        std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("original dedicated test VM user SID");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    rollback(&specs, &descriptor).expect("exact test-key rollback must be confirmed");
}

#[test]
#[ignore = "isolated Windows VM only: explicit cleanup of the original fixed-key experiment using its original fixture SID"]
fn transition_guard_experiment_live_recover_legacy() {
    let sid =
        std::env::var("NRR_ISOLATED_WFP_TEST_SID").expect("original dedicated test VM user SID");
    let descriptor = test_descriptor(&sid).expect("test user descriptor");
    rollback(&specs_with_keys(LEGACY_KEYS_BASE), &descriptor)
        .expect("exact legacy test-key rollback must be confirmed");
}
