//! Additional evidence required for a managed DNS answer. Input rows have
//! already been compared with their submitted specs. Ordinary reconciliation
//! can still use the separate permit-only membership set.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroU64;

use nrr_platform_api::types::{WfpAction, WfpFilterRecord, WfpLayerKey};

use crate::wfp_bands::{KILLSWITCH_BLOCK_BASE, KILLSWITCH_PERMIT_BASE, NETWORK_INDEX_BASE};

fn hosts(row: &WfpFilterRecord) -> Option<HashSet<IpAddr>> {
    if !row.address_projection_complete
        || row.remote_port.is_some()
        || row.ip_protocol.is_some()
        || row.app_pattern.is_some()
        || row.remote_subnet.is_some()
        || !row.remote_subnet_set.is_empty()
    {
        return None;
    }
    let mut hosts = HashSet::new();
    let v4 = row.remote_ip.is_some() || !row.remote_ip_set.is_empty();
    let v6 = row.remote_subnet_v6.is_some() || !row.remote_ip_set_v6.is_empty();
    match row.layer {
        WfpLayerKey::AleAuthConnectV4 if v4 && !v6 => {
            if row.remote_ip.is_some() && !row.remote_ip_set.is_empty() {
                return None;
            }
            for address in row
                .remote_ip
                .into_iter()
                .chain(row.remote_ip_set.iter().copied())
            {
                if !hosts.insert(IpAddr::V4(address)) {
                    return None;
                }
            }
        }
        WfpLayerKey::AleAuthConnectV6 if v6 && !v4 => {
            if let Some((ip, prefix)) = row.remote_subnet_v6 {
                if prefix != 128 || !row.remote_ip_set_v6.is_empty() {
                    return None;
                }
                hosts.insert(IpAddr::V6(ip));
            }
            for &address in &row.remote_ip_set_v6 {
                if !hosts.insert(IpAddr::V6(address)) {
                    return None;
                }
            }
        }
        _ => return None,
    }
    Some(hosts)
}

#[derive(Default)]
struct Pair<'a> {
    permit: Option<&'a WfpFilterRecord>,
    block: Option<&'a WfpFilterRecord>,
}

/// An ALE permit on the VPN has to have its matching off-interface block
/// for the same principal, family, weight slot and complete host set.
pub(super) fn paired_hosts(sid: &str, rows: &[WfpFilterRecord]) -> HashSet<(IpAddr, NonZeroU64)> {
    let mut pairs = HashMap::new();
    for row in rows {
        if row.user_sid.as_deref() != Some(sid)
            || !matches!(
                row.layer,
                WfpLayerKey::AleAuthConnectV4 | WfpLayerKey::AleAuthConnectV6
            )
        {
            continue;
        }
        let base = match row.action {
            WfpAction::Permit => KILLSWITCH_PERMIT_BASE,
            WfpAction::Block => KILLSWITCH_BLOCK_BASE,
        };
        let Some(slot) = row
            .weight
            .checked_sub(base)
            .filter(|n| *n < NETWORK_INDEX_BASE)
        else {
            continue;
        };
        let pair = pairs
            .entry((row.layer == WfpLayerKey::AleAuthConnectV6, slot))
            .or_insert_with(Pair::default);
        let half = match row.action {
            WfpAction::Permit => &mut pair.permit,
            WfpAction::Block => &mut pair.block,
        };
        if half.replace(row).is_some() {
            return HashSet::new();
        }
    }
    let mut result = HashMap::new();
    for pair in pairs.values() {
        let (Some(permit), Some(block)) = (pair.permit, pair.block) else {
            return HashSet::new();
        };
        let Some(link) = permit.local_interface_luid.and_then(NonZeroU64::new) else {
            return HashSet::new();
        };
        let (Some(allowed), Some(blocked)) = (hosts(permit), hosts(block)) else {
            return HashSet::new();
        };
        if permit.id.raw == block.id.raw
            || block.local_interface_luid.is_some()
            || allowed != blocked
        {
            return HashSet::new();
        }
        for address in allowed {
            if result.insert(address, link).is_some() {
                return HashSet::new();
            }
        }
    }
    result.into_iter().collect()
}
