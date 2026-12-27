use super::*;
use std::collections::HashSet;

const MAX_MANAGED_STATIC_FILTERS: usize = 256;

fn unconfirmed(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "managed static WFP readback",
        detail: detail.into(),
    }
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
        && spec.layer == WfpLayerKey::AleAuthConnectV4
        && spec
            .remote_ip
            .is_some_and(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
        && spec.remote_ip_set.is_empty()
        && spec.remote_ip_set_v6.is_empty()
        && spec.remote_port.is_none()
        && spec.app_pattern.is_none()
        && spec.remote_subnet.is_none()
        && spec.remote_subnet_v6.is_none()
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

/// Compare the complete visible namespace inventory with the expected static
/// set. Native row verification is still required: the projection alone
/// cannot prove descriptor or raw condition equality.
fn complete_set_matches(specs: &[WfpFilterSpec], rows: &[WfpFilterRecord]) -> bool {
    if !supported_set(specs) || rows.len() != specs.len() {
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
            && row.remote_ip == spec.remote_ip
            && row.remote_ip_set == spec.remote_ip_set
            && row.remote_ip_set_v6 == spec.remote_ip_set_v6
            && row.remote_port == spec.remote_port
            && row.weight == spec.weight
            && row.user_sid == spec.user_sid
            && row.app_pattern == spec.app_pattern
            && row.local_interface_luid == spec.local_interface_luid
            && row.remote_subnet == spec.remote_subnet
            && row.remote_subnet_v6 == spec.remote_subnet_v6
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

/// Verify the complete visible NRR filter namespace in the eight layers
/// enumerated by this backend, plus the exact native rows for each expected
/// static filter, in one read-only transaction. Other layers, unreadable WFP
/// objects, other sublayers and actual packet classification are outside this
/// observation's scope.
pub fn verify_managed_static_filter_set(specs: &[WfpFilterSpec]) -> Result<(), PlatformError> {
    verify_static_transaction(specs, true)
}

fn verify_static_transaction(specs: &[WfpFilterSpec], complete: bool) -> Result<(), PlatformError> {
    if !supported_set(specs) {
        return Err(unconfirmed(
            "unsupported, empty or duplicate filter specifications",
        ));
    }
    let token = wfp_engine::engine_open()?;
    let result = (|| {
        wfp_transaction::transaction_begin_read_only(&token)?;
        let checked = (|| {
            if complete {
                let rows = enumerate_our_filters_in_scope(&token, true, true)?;
                if !complete_set_matches(specs, &rows) {
                    return Err(unconfirmed("visible NRR WFP set differs from the static plan"));
                }
            }
            verify_rows(&token, specs)
        })();
        match checked {
            Ok(()) => {
                if let Err(error) = wfp_transaction::transaction_commit(&token) {
                    wfp_transaction::transaction_abort(&token);
                    return Err(error);
                }
                Ok(())
            }
            Err(error) => {
                wfp_transaction::transaction_abort(&token);
                Err(error)
            }
        }
    })();
    let close = wfp_engine::engine_close(token);
    result?;
    close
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
    let (action, flags) = match spec.action {
        WfpAction::Permit => (FWP_ACTION_PERMIT, FWPM_FILTER_FLAGS(0)),
        WfpAction::Block => (FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT),
    };
    let count = if spec.local_interface_luid.is_some() {
        3
    } else {
        2
    };
    if row.filterKey != filter_id_to_guid(spec.id)
        || row.layerKey != FWPM_LAYER_ALE_AUTH_CONNECT_V4
        || row.subLayerKey != NRR_SUBLAYER_GUID
        || row.action.r#type != action
        || row.flags != flags
        || !row.providerKey.is_null()
        || row.providerData.size != 0
        || read_weight(&row.weight) != Some(spec.weight)
        || read_weight(&row.effectiveWeight) != Some(spec.weight)
        || row.numFilterConditions != count
        || row.filterCondition.is_null()
    {
        return false;
    }
    // SAFETY: flags exclude provider context, so rawContext is the active arm.
    if unsafe { row.Anonymous.rawContext } != 0 {
        return false;
    }
    // SAFETY: the live WFP row has exactly count conditions.
    let conditions = unsafe { std::slice::from_raw_parts(row.filterCondition, count as usize) };
    let mut address_seen = false;
    let mut user_seen = false;
    let mut interface_seen = false;
    for condition in conditions {
        if condition.matchType != FWP_MATCH_EQUAL {
            return false;
        }
        if condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS
            && condition.conditionValue.r#type == FWP_UINT32
            && !address_seen
        {
            // SAFETY: FWP_UINT32 selects the inline address.
            if spec.remote_ip.map(u32::from)
                != Some(unsafe { condition.conditionValue.Anonymous.uint32 })
            {
                return false;
            }
            address_seen = true;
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
    address_seen && user_seen && interface_seen == spec.local_interface_luid.is_some()
}
