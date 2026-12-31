use super::*;
use std::cell::RefCell;
use std::collections::HashSet;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmSubLayerGetByKey0, FWPM_SUBLAYER0, FWPM_SUBLAYER_UNIVERSAL, FWP_EMPTY,
};

use transition_guard_v1::readback::inventory::visible_filter_keys;

const MAX_MANAGED_STATIC_FILTERS: usize = 256;

fn unconfirmed(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "managed static WFP readback",
        detail: detail.into(),
    }
}

// WFP projects a one-member address set as a single address. Normalize both
// representations while rejecting duplicates and oversized condition lists.
fn static_v4_addresses(single: Option<Ipv4Addr>, set: &[Ipv4Addr]) -> Option<Vec<Ipv4Addr>> {
    if single.is_some() && !set.is_empty() {
        return None;
    }
    let count = usize::from(single.is_some()) + set.len();
    if !(1..=nrr_platform_api::wfp_slotting::SET_MAX_CONDITIONS).contains(&count) {
        return None;
    }
    let mut addresses: Vec<_> = single.into_iter().chain(set.iter().copied()).collect();
    addresses.sort_unstable();
    if addresses.windows(2).any(|pair| pair[0] == pair[1])
        || addresses
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
    {
        return None;
    }
    Some(addresses)
}

// WFP projects one IPv6 host (/128) as a subnet record on read-back. Accept
// that projection and the packed host-set form, while keeping real prefixes
// outside this narrow verifier.
fn static_v6_addresses(single: Option<(Ipv6Addr, u8)>, set: &[Ipv6Addr]) -> Option<Vec<Ipv6Addr>> {
    if single.is_some_and(|(_, prefix)| prefix != 128) || (single.is_some() && !set.is_empty()) {
        return None;
    }
    let count = usize::from(single.is_some()) + set.len();
    if !(1..=nrr_platform_api::wfp_slotting::SET_MAX_CONDITIONS).contains(&count) {
        return None;
    }
    let mut addresses: Vec<_> = single
        .into_iter()
        .map(|(address, _)| address)
        .chain(set.iter().copied())
        .collect();
    addresses.sort_unstable();
    if addresses.windows(2).any(|pair| pair[0] == pair[1])
        || addresses
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_multicast())
    {
        return None;
    }
    Some(addresses)
}

fn supported(spec: &WfpFilterSpec) -> bool {
    let Some(sid) = spec.user_sid.as_deref() else {
        return false;
    };
    if sid.len() > 80 {
        return false;
    }
    let Some(suffix) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<_> = suffix.split('-').collect();
    let valid_sid = parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 10
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        });
    valid_sid
        && match spec.layer {
            WfpLayerKey::AleAuthConnectV4 => {
                static_v4_addresses(spec.remote_ip, &spec.remote_ip_set).is_some()
                    && spec.remote_ip_set_v6.is_empty()
                    && spec.remote_subnet_v6.is_none()
            }
            WfpLayerKey::AleAuthConnectV6 => {
                spec.remote_ip.is_none()
                    && spec.remote_ip_set.is_empty()
                    && static_v6_addresses(spec.remote_subnet_v6, &spec.remote_ip_set_v6).is_some()
            }
            _ => false,
        }
        && spec.remote_port.is_none()
        && spec.app_pattern.is_none()
        && spec.remote_subnet.is_none()
        && spec.remote_subnet_set.is_empty()
        && spec.ip_protocol.is_none()
        && spec.local_interface_luid != Some(0)
}

fn supported_set(specs: &[WfpFilterSpec]) -> bool {
    if specs.is_empty() || specs.len() > MAX_MANAGED_STATIC_FILTERS {
        return false;
    }
    let mut keys = HashSet::with_capacity(specs.len());
    specs
        .iter()
        .all(|spec| supported(spec) && keys.insert(spec.id))
}

/// Validate the bounded static-policy shape. An empty complete policy is valid
/// for a rollback only if the independent inventory is also empty.
pub fn validate_static_policy_set(specs: &[WfpFilterSpec]) -> Result<(), PlatformError> {
    if specs.is_empty() || supported_set(specs) {
        return Ok(());
    }
    Err(unconfirmed(
        "unsupported or duplicate static filter specifications",
    ))
}

/// Compare the complete visible namespace inventory with the expected static
/// set. Native row verification is still required: the projection alone
/// cannot prove descriptor or raw condition equality.
fn complete_set_matches(specs: &[WfpFilterSpec], rows: &[WfpFilterRecord]) -> bool {
    if validate_static_policy_set(specs).is_err() || rows.len() != specs.len() {
        return false;
    }
    let expected: std::collections::HashMap<_, _> =
        specs.iter().map(|spec| (spec.id, spec)).collect();
    let mut seen = HashSet::with_capacity(rows.len());
    rows.iter().all(|row| {
        let Some(spec) = expected.get(&row.id) else {
            return false;
        };
        seen.insert(row.id)
            && row.address_projection_complete
            && row.layer == spec.layer
            && row.action == spec.action
            && match spec.layer {
                WfpLayerKey::AleAuthConnectV4 => {
                    row.remote_ip_set_v6.is_empty()
                        && row.remote_subnet_v6.is_none()
                        && static_v4_addresses(row.remote_ip, &row.remote_ip_set)
                            == static_v4_addresses(spec.remote_ip, &spec.remote_ip_set)
                }
                WfpLayerKey::AleAuthConnectV6 => {
                    row.remote_ip.is_none()
                        && row.remote_ip_set.is_empty()
                        && static_v6_addresses(row.remote_subnet_v6, &row.remote_ip_set_v6)
                            == static_v6_addresses(spec.remote_subnet_v6, &spec.remote_ip_set_v6)
                }
                _ => false,
            }
            && row.remote_port == spec.remote_port
            && row.weight == spec.weight
            && row.user_sid == spec.user_sid
            && row.app_pattern == spec.app_pattern
            && row.local_interface_luid == spec.local_interface_luid
            && row.remote_subnet == spec.remote_subnet
            && row.remote_subnet_set == spec.remote_subnet_set
            && row.ip_protocol == spec.ip_protocol
    })
}

/// Verify exactly the supplied static IPv4 ALE filters in one read-only WFP
/// transaction. This does not establish that no other filters exist, or that
/// WFP classified any packet using these filters.
pub fn verify_managed_static_filters(specs: &[WfpFilterSpec]) -> Result<(), PlatformError> {
    verify_static_transaction(specs, false)
}

/// Verify the visible NRR namespace and exact native rows in one read-only
/// transaction. Any visible filter in the namespace outside the eight NRR
/// layers causes a refusal. An empty expectation still requires both full
/// inventory reads. Unreadable objects, other sublayers and actual packet
/// classification are outside this observation's scope.
pub fn verify_managed_static_filter_set(specs: &[WfpFilterSpec]) -> Result<(), PlatformError> {
    verify_static_transaction(specs, true)
}

/// Configured legacy startup protection observed in the native read
/// snapshot. This does not establish packet classification or continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupBootGuardReadback {
    Absent,
    Complete,
}

/// Compare the complete visible ordinary filter set and, separately, both
/// legacy boot-guard keys in the same read-only transaction. Only startup
/// measurement accepts the exact legacy pair in the universal sublayer.
pub fn verify_managed_static_filter_set_at_startup(
    specs: &[WfpFilterSpec],
) -> Result<StartupBootGuardReadback, PlatformError> {
    validate_static_policy_set(specs)?;
    read_only_filter_transaction(|token| verify_startup_static_policy_in_transaction(token, specs))
}

/// Observe under the caller's existing BFE transaction. Native release must
/// use this entry point for both observations around the staged deletion.
pub(super) fn verify_startup_static_policy_in_transaction(
    token: &WfpEngineToken,
    specs: &[WfpFilterSpec],
) -> Result<StartupBootGuardReadback, PlatformError> {
    let (rows, guard) = read_startup_ordinary_rows(token)?;
    if !complete_set_matches(specs, &rows) {
        return Err(unconfirmed(
            "visible startup WFP rows differ from the static plan",
        ));
    }
    verify_policy_rows(token, specs)?;
    Ok(guard)
}

fn read_startup_ordinary_rows(
    token: &WfpEngineToken,
) -> Result<(Vec<WfpFilterRecord>, StartupBootGuardReadback), PlatformError> {
    // The global inventory callback is synchronous. Project ordinary rows
    // from the same native pages whose keys are used for coverage.
    let rows = RefCell::new(Vec::new());
    let keys = visible_filter_keys(
        token,
        MAX_MANAGED_STATIC_FILTERS + BOOT_GUARD_IDS.len(),
        |row| {
            let key = bound_static_inventory_key(row)?;
            if row.subLayerKey == NRR_SUBLAYER_GUID {
                let projected = decode_enumerated_filter(Some(row), true)?
                    .ok_or_else(|| unconfirmed("managed startup filter cannot be projected"))?;
                rows.borrow_mut().push(projected);
            }
            Ok(key.is_some())
        },
    )?;
    let rows = rows.into_inner();
    let ordinary: Vec<_> = rows.iter().map(|row| filter_id_to_guid(row.id)).collect();
    let guard = startup_key_inventory(&ordinary, &keys)?;
    verify_startup_boot_guard(token, guard)?;
    Ok((rows, guard))
}

fn verify_static_transaction(specs: &[WfpFilterSpec], complete: bool) -> Result<(), PlatformError> {
    if complete {
        validate_static_policy_set(specs)?;
    } else if !supported_set(specs) {
        return Err(unconfirmed(
            "unsupported, empty or duplicate filter specifications",
        ));
    }
    read_only_filter_transaction(|token| {
        if complete {
            verify_static_policy_in_transaction(token, specs)
        } else {
            verify_rows(token, specs)
        }
    })
}

fn read_only_filter_transaction<T>(
    read: impl FnOnce(&WfpEngineToken) -> Result<T, PlatformError>,
) -> Result<T, PlatformError> {
    let token = wfp_engine::engine_open()?;
    let result = (|| {
        wfp_transaction::transaction_begin_read_only(&token)?;
        match read(&token) {
            Ok(observation) => {
                if let Err(error) = wfp_transaction::transaction_commit(&token) {
                    wfp_transaction::transaction_abort(&token);
                    return Err(error);
                }
                Ok(observation)
            }
            Err(error) => {
                wfp_transaction::transaction_abort(&token);
                Err(error)
            }
        }
    })();
    let close = wfp_engine::engine_close(token);
    let observation = result?;
    close?;
    Ok(observation)
}

fn read_complete_rows(token: &WfpEngineToken) -> Result<Vec<WfpFilterRecord>, PlatformError> {
    let keys = visible_filter_keys(token, MAX_MANAGED_STATIC_FILTERS, |row| {
        if !managed_namespace_allowed(row) {
            return Err(unconfirmed("WFP namespace and sublayer disagree"));
        }
        Ok(row.subLayerKey == NRR_SUBLAYER_GUID)
    })?;
    let rows = enumerate_our_filters_in_scope(token, true, true)?;
    let projected_keys: HashSet<_> = rows.iter().map(|row| filter_id_to_guid(row.id)).collect();
    if rows.len() != keys.len()
        || projected_keys.len() != keys.len()
        || keys.iter().copied().collect::<HashSet<_>>() != projected_keys
    {
        return Err(unconfirmed("visible NRR filter inventory is incomplete"));
    }
    Ok(rows)
}

pub(super) fn verify_static_policy_in_transaction(
    token: &WfpEngineToken,
    specs: &[WfpFilterSpec],
) -> Result<(), PlatformError> {
    if !complete_set_matches(specs, &read_complete_rows(token)?) {
        return Err(unconfirmed(
            "visible NRR WFP set differs from the static plan",
        ));
    }
    verify_policy_rows(token, specs)
}

pub(super) fn verify_bound_static_replacement_in_transaction(
    token: &WfpEngineToken,
    source: &[WfpFilterSpec],
    target: &[WfpFilterSpec],
) -> Result<bool, PlatformError> {
    let (rows, boot_guard) = read_startup_ordinary_rows(token)?;
    require_complete_startup_boot_guard(boot_guard)?;
    if complete_set_matches(target, &rows) {
        verify_policy_rows(token, target)?;
        return Ok(false);
    }
    if !complete_set_matches(source, &rows) {
        return Err(unconfirmed(
            "live filters match neither pinned static policy",
        ));
    }
    verify_policy_rows(token, source)?;
    Ok(true)
}

pub(super) fn require_complete_startup_boot_guard(
    observed: StartupBootGuardReadback,
) -> Result<(), PlatformError> {
    if observed != StartupBootGuardReadback::Complete {
        return Err(unconfirmed(
            "managed WFP change requires the complete legacy boot guard",
        ));
    }
    Ok(())
}

/// Classify a row for the startup inventory before the dedicated boot-guard
/// checks. An unclassified row aborts the complete read.
fn startup_namespace_allowed(row: &FWPM_FILTER0) -> bool {
    match boot_guard_slot(&row.filterKey) {
        Some(slot) => {
            row.subLayerKey == FWPM_SUBLAYER_UNIVERSAL && row.layerKey == BOOT_GUARD_LAYERS[slot]
        }
        None => managed_namespace_allowed(row),
    }
}

fn boot_guard_slot(key: &GUID) -> Option<usize> {
    BOOT_GUARD_IDS
        .iter()
        .position(|id| filter_id_to_guid(*id) == *key)
}

pub(super) fn bound_static_inventory_key(
    row: &FWPM_FILTER0,
) -> Result<Option<GUID>, PlatformError> {
    if !startup_namespace_allowed(row) {
        return Err(unconfirmed("WFP namespace and startup sublayer disagree"));
    }
    Ok(
        (row.subLayerKey == NRR_SUBLAYER_GUID || boot_guard_slot(&row.filterKey).is_some())
            .then_some(row.filterKey),
    )
}

pub(super) fn startup_key_inventory(
    ordinary: &[GUID],
    keys: &[GUID],
) -> Result<StartupBootGuardReadback, PlatformError> {
    let visible: HashSet<_> = keys.iter().copied().collect();
    let projected: HashSet<_> = ordinary.iter().copied().collect();
    if visible.len() != keys.len()
        || projected.len() != ordinary.len()
        || !projected
            .iter()
            .all(|key| boot_guard_slot(key).is_none() && visible.contains(key))
    {
        return Err(unconfirmed(
            "visible startup WFP inventory differs from the static plan",
        ));
    }
    if visible.len() == ordinary.len() {
        return Ok(StartupBootGuardReadback::Absent);
    }
    if visible.len() == ordinary.len() + BOOT_GUARD_IDS.len()
        && BOOT_GUARD_IDS
            .iter()
            .all(|id| visible.contains(&filter_id_to_guid(*id)))
    {
        return Ok(StartupBootGuardReadback::Complete);
    }
    Err(unconfirmed(
        "unexpected startup WFP filters or incomplete boot guard",
    ))
}

fn verify_startup_boot_guard(
    token: &WfpEngineToken,
    observed: StartupBootGuardReadback,
) -> Result<(), PlatformError> {
    let (descriptor, size) = descriptor_from_sddl(BOOT_GUARD_SDDL, "INTERACTIVE")?;
    let user = if descriptor.0.is_null() || !(1..=65536).contains(&size) {
        None
    } else {
        // SAFETY: the conversion allocated size bytes, copied before LocalFree.
        Some(
            unsafe { std::slice::from_raw_parts(descriptor.0.cast::<u8>(), size as usize) }
                .to_vec(),
        )
    };
    free_sd_if_owned(descriptor);
    let user = user.ok_or_else(|| unconfirmed("invalid boot guard SID descriptor"))?;
    for id in BOOT_GUARD_IDS {
        let key = filter_id_to_guid(id);
        let mut row: *mut FWPM_FILTER0 = std::ptr::null_mut();
        // SAFETY: token, key and native output slot are valid for the call.
        let code = unsafe { FwpmFilterGetByKey0(token_to_handle(token), &key, &mut row) };
        if code == FWP_E_FILTER_NOT_FOUND && observed == StartupBootGuardReadback::Absent {
            continue;
        }
        if code != 0 {
            return Err(PlatformError::Win32 {
                operation: "FwpmFilterGetByKey0 (startup guard)",
                code,
                message: format!("Win32 error 0x{code:08X}"),
            });
        }
        // SAFETY: a successful lookup owns the row and its nested values until freed.
        let matched = observed == StartupBootGuardReadback::Complete
            && unsafe { row.as_ref() }.is_some_and(|row| {
                row.filterKey == key && unsafe { startup_boot_guard_row_matches(row, &user) }
            });
        let mut allocation: *mut c_void = row.cast();
        if !allocation.is_null() {
            // SAFETY: this allocation came from FwpmFilterGetByKey0.
            unsafe { FwpmFreeMemory0(&mut allocation) };
        }
        if !matched {
            return Err(unconfirmed(
                "boot guard differs from the startup inventory or specification",
            ));
        }
    }
    Ok(())
}

/// The row and its nested WFP values must stay live for the comparison.
unsafe fn startup_boot_guard_row_matches(row: &FWPM_FILTER0, user: &[u8]) -> bool {
    if boot_guard_slot(&row.filterKey).is_none()
        || !startup_namespace_allowed(row)
        || row.flags != BOOT_GUARD_FLAGS
        || row.action.r#type != FWP_ACTION_BLOCK
        || !row.providerKey.is_null()
        || row.providerData.size != 0
        || row.weight.r#type != FWP_EMPTY
        || read_weight(&row.effectiveWeight).is_none_or(|weight| weight >= (1u64 << 60))
        || row.numFilterConditions != 2
        || row.filterCondition.is_null()
    {
        return false;
    }
    // SAFETY: the checked flags exclude a provider context.
    if unsafe { row.Anonymous.rawContext } != 0 {
        return false;
    }
    // SAFETY: the live row has exactly two conditions, as checked above.
    let conditions = unsafe { std::slice::from_raw_parts(row.filterCondition, 2) };
    let user_condition = |condition: &FWPM_FILTER_CONDITION0| {
        condition.fieldKey == FWPM_CONDITION_ALE_USER_ID
            && condition.matchType == FWP_MATCH_EQUAL
            && condition.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
            // SAFETY: the checked WFP tag selects the descriptor arm.
            && condition_blob_matches(unsafe { condition.conditionValue.Anonymous.sd }, user)
    };
    let loopback = boot_guard_non_loopback_condition();
    let loopback_condition = |condition: &FWPM_FILTER_CONDITION0| {
        condition.fieldKey == loopback.fieldKey
            && condition.matchType == loopback.matchType
            && condition.conditionValue.r#type == FWP_UINT32
            // SAFETY: both WFP tags select the inline UINT32 arm.
            && unsafe { condition.conditionValue.Anonymous.uint32 == loopback.conditionValue.Anonymous.uint32 }
    };
    (user_condition(&conditions[0]) && loopback_condition(&conditions[1]))
        || (user_condition(&conditions[1]) && loopback_condition(&conditions[0]))
}

fn verify_policy_rows(
    token: &WfpEngineToken,
    specs: &[WfpFilterSpec],
) -> Result<(), PlatformError> {
    if !specs.is_empty() {
        let mut row: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
        // SAFETY: token, key and native allocation slot are live for the call.
        let status =
            unsafe { FwpmSubLayerGetByKey0(token_to_handle(token), &NRR_SUBLAYER_GUID, &mut row) };
        if status != 0 {
            return Err(PlatformError::Win32 {
                operation: "FwpmSubLayerGetByKey0",
                code: status,
                message: format!("Win32 error 0x{status:08X}"),
            });
        }
        // SAFETY: a nonnull row belongs to the successful BFE allocation.
        let matches = unsafe { row.as_ref() }.is_some_and(|row| {
            row.subLayerKey == NRR_SUBLAYER_GUID
                && row.weight == crate::constants::WFP_SUBLAYER_WEIGHT as u16
                && row.flags == 0
                && row.providerKey.is_null()
                && row.providerData.size == 0
        });
        if !row.is_null() {
            let mut allocation = row.cast();
            // SAFETY: the successful call returned this allocation.
            unsafe { FwpmFreeMemory0(&mut allocation) };
        }
        if !matches {
            return Err(unconfirmed("unexpected ordinary NRR WFP sublayer"));
        }
    }
    verify_rows(token, specs)
}

fn verify_rows(token: &WfpEngineToken, specs: &[WfpFilterSpec]) -> Result<(), PlatformError> {
    let started = Instant::now();
    for spec in specs {
        if started.elapsed() >= COMPLETE_ENUM_BUDGET {
            return Err(unconfirmed("WFP readback exceeded its time budget"));
        }
        let sid = spec
            .user_sid
            .as_deref()
            .ok_or_else(|| unconfirmed("missing SID"))?;
        let (descriptor, size) = sddl_for_sid(sid)?;
        let bytes = if descriptor.0.is_null() || size == 0 || size > 65536 {
            None
        } else {
            // SAFETY: sddl_for_sid allocated size bytes, copied before LocalFree.
            Some(
                unsafe { std::slice::from_raw_parts(descriptor.0.cast::<u8>(), size as usize) }
                    .to_vec(),
            )
        };
        free_sd_if_owned(descriptor);
        let bytes = bytes.ok_or_else(|| unconfirmed("invalid SID descriptor"))?;
        let key = filter_id_to_guid(spec.id);
        let mut row: *mut FWPM_FILTER0 = std::ptr::null_mut();
        // SAFETY: token and key are live, and row is the output allocation.
        let code = unsafe { FwpmFilterGetByKey0(token_to_handle(token), &key, &mut row) };
        if code != 0 {
            return Err(PlatformError::Win32 {
                operation: "FwpmFilterGetByKey0",
                code,
                message: format!("Win32 error 0x{code:08X}"),
            });
        }
        if row.is_null() {
            return Err(unconfirmed("WFP returned an empty filter row"));
        }
        // SAFETY: successful GetByKey returns a live row and its nested
        // condition values until the allocation is freed below.
        let matched = unsafe { row_matches(&*row, spec, &bytes) };
        let mut allocation: *mut c_void = row.cast();
        // SAFETY: allocation came from FwpmFilterGetByKey0.
        unsafe { FwpmFreeMemory0(&mut allocation) };
        if !matched {
            return Err(unconfirmed(
                "installed WFP filter differs from its specification",
            ));
        }
    }
    if started.elapsed() >= COMPLETE_ENUM_BUDGET {
        return Err(unconfirmed("WFP readback exceeded its time budget"));
    }
    Ok(())
}

/// The row and all nested values must remain live for this comparison.
unsafe fn row_matches(row: &FWPM_FILTER0, spec: &WfpFilterSpec, user: &[u8]) -> bool {
    let (addresses_v4, addresses_v6, address_count) = match spec.layer {
        WfpLayerKey::AleAuthConnectV4 => {
            if !spec.remote_ip_set_v6.is_empty() || spec.remote_subnet_v6.is_some() {
                return false;
            }
            let Some(addresses) = static_v4_addresses(spec.remote_ip, &spec.remote_ip_set) else {
                return false;
            };
            let count = addresses.len();
            (Some(addresses), None, count)
        }
        WfpLayerKey::AleAuthConnectV6 => {
            if spec.remote_ip.is_some() || !spec.remote_ip_set.is_empty() {
                return false;
            }
            let Some(addresses) =
                static_v6_addresses(spec.remote_subnet_v6, &spec.remote_ip_set_v6)
            else {
                return false;
            };
            let count = addresses.len();
            (None, Some(addresses), count)
        }
        _ => return false,
    };
    let (action, flags) = match spec.action {
        WfpAction::Permit => (FWP_ACTION_PERMIT, FWPM_FILTER_FLAGS(0)),
        WfpAction::Block => (FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT),
    };
    let count = address_count + 1 + usize::from(spec.local_interface_luid.is_some());
    if row.filterKey != filter_id_to_guid(spec.id)
        || row.layerKey
            != match spec.layer {
                WfpLayerKey::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WfpLayerKey::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                _ => return false,
            }
        || row.subLayerKey != NRR_SUBLAYER_GUID
        || row.action.r#type != action
        || !ordinary_flags_match(row, flags)
        || !row.providerKey.is_null()
        || row.providerData.size != 0
        || read_weight(&row.weight) != Some(spec.weight)
        || read_weight(&row.effectiveWeight) != Some(spec.weight)
        || row.numFilterConditions as usize != count
        || row.filterCondition.is_null()
    {
        return false;
    }
    // SAFETY: flags exclude provider context, so rawContext is the active arm.
    if unsafe { row.Anonymous.rawContext } != 0 {
        return false;
    }
    // SAFETY: the live WFP row has exactly count conditions.
    let conditions = unsafe { std::slice::from_raw_parts(row.filterCondition, count) };
    let mut addresses_seen_v4 = HashSet::with_capacity(address_count);
    let mut addresses_seen_v6 = HashSet::with_capacity(address_count);
    let mut user_seen = false;
    let mut interface_seen = false;
    for condition in conditions {
        if condition.matchType != FWP_MATCH_EQUAL {
            return false;
        }
        if condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS
            && condition.conditionValue.r#type == FWP_UINT32
            && addresses_v4.is_some()
        {
            // SAFETY: FWP_UINT32 selects the inline address.
            let address = Ipv4Addr::from(unsafe { condition.conditionValue.Anonymous.uint32 });
            if !addresses_v4
                .as_ref()
                .is_some_and(|expected| expected.contains(&address))
                || !addresses_seen_v4.insert(address)
            {
                return false;
            }
        } else if condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS
            && condition.conditionValue.r#type == FWP_V6_ADDR_MASK
            && addresses_v6.is_some()
        {
            // SAFETY: the checked WFP type selects the live IPv6 mask pointer.
            let mask = unsafe { condition.conditionValue.Anonymous.v6AddrMask };
            // SAFETY: the pointer was returned by the live WFP row and is
            // checked before reading its bounded prefix field.
            if mask.is_null() || unsafe { (*mask).prefixLength } != 128 {
                return false;
            }
            // SAFETY: the pointer was checked above and remains live with row.
            let address = Ipv6Addr::from(unsafe { (*mask).addr });
            if !addresses_v6
                .as_ref()
                .is_some_and(|expected| expected.contains(&address))
                || !addresses_seen_v6.insert(address)
            {
                return false;
            }
        } else if condition.fieldKey == FWPM_CONDITION_ALE_USER_ID
            && condition.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
            && !user_seen
        {
            // SAFETY: the checked type selects the live descriptor blob.
            if !condition_blob_matches(unsafe { condition.conditionValue.Anonymous.sd }, user) {
                return false;
            }
            user_seen = true;
        } else if condition.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE
            && condition.conditionValue.r#type == FWP_UINT64
            && !interface_seen
        {
            // SAFETY: the checked type selects the live u64 pointer.
            let luid = unsafe { condition.conditionValue.Anonymous.uint64 };
            if luid.is_null() || Some(unsafe { *luid }) != spec.local_interface_luid {
                return false;
            }
            interface_seen = true;
        } else {
            return false;
        }
    }
    (addresses_v4
        .as_ref()
        .is_some_and(|expected| addresses_seen_v4.len() == expected.len())
        || addresses_v6
            .as_ref()
            .is_some_and(|expected| addresses_seen_v6.len() == expected.len()))
        && user_seen
        && interface_seen == spec.local_interface_luid.is_some()
}
