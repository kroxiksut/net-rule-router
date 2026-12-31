//! WFP filter add/delete/enumerate
//! (`FwpmFilterAdd0`, `FwpmFilterDeleteByKey0`,
//! `FwpmFilterCreateEnumHandle0` + `FwpmFilterEnum0` +
//! `FwpmFilterDestroyEnumHandle0`).
//!
//! This is the elevated, transactional surface of the WFP FFI — the
//! point where a [`WfpFilterSpec`] becomes an actual kernel-side filter
//! that classifies connections at the
//! [`FWPM_LAYER_ALE_AUTH_CONNECT_V4`] layer.
//!
//! ## Filter identity (`WfpFilterId` ↔ `GUID`)
//!
//! Win32 keys filters by `filterKey: GUID`. We need a stable, two-way
//! mapping between our `u64` [`WfpFilterId::raw`] and a 128-bit GUID
//! so that enumeration can recover the original id without consulting
//! storage.
//!
//! Layout:
//! ```text
//! data1 = NRR_FILTER_KEY_DATA1   (u32, fixed signature)
//! data2 = NRR_FILTER_KEY_DATA2   (u16, fixed signature)
//! data3 = NRR_FILTER_KEY_DATA3   (u16, fixed signature)
//! data4 = WfpFilterId.raw.to_be_bytes() — 8 bytes, unique per filter
//! ```
//!
//! The fixed 64-bit signature (data1/2/3) is the "namespace marker" the
//! enumeration path matches against to filter out kernel objects that
//! aren't ours. The 64 bits of `data4` give 2^64 distinct filter ids,
//! more than enough for any practical apply plan.
//!
//! ## Conditions
//!
//! Up to six conditions are emitted per filter, matching the optional
//! fields on [`WfpFilterSpec`]:
//!
//! | Field | Filter key | Data type | Match semantics |
//! |-------|-----------|-----------|-----------------|
//! | `remote_ip` | `FWPM_CONDITION_IP_REMOTE_ADDRESS` | `FWP_UINT32` (host order) | exact IPv4 |
//! | `remote_subnet` | `FWPM_CONDITION_IP_REMOTE_ADDRESS` | `FWP_V4_ADDR_MASK` (addr+mask, by pointer) | IPv4 subnet — catch-all kill-switch |
//! | `remote_port` | `FWPM_CONDITION_IP_REMOTE_PORT` | `FWP_UINT16` | exact port |
//! | `app_pattern` | `FWPM_CONDITION_ALE_APP_ID` | `FWP_BYTE_BLOB_TYPE` | NT-format app path blob |
//! | `user_sid` | `FWPM_CONDITION_ALE_USER_ID` | `FWP_SECURITY_DESCRIPTOR_TYPE` | SD whose DACL grants Custom Control to the SID |
//! | `local_interface_luid` | `FWPM_CONDITION_IP_LOCAL_INTERFACE` (`..._IP_FORWARD_INTERFACE` at the forwarding layers) | `FWP_UINT64` (LUID, by pointer) | exact egress interface — kill-switch |
//!
//! ⚠ The remote-address key MUST be the layer-agnostic
//! `FWPM_CONDITION_IP_REMOTE_ADDRESS` (the layer determines the address
//! width). The `..._V4`/`..._V6`-suffixed GUIDs belong to the IKE/IPsec
//! layers only — at ALE/IPPACKET layers `FwpmFilterAdd0` rejects them with
//! `FWP_E_CONDITION_NOT_FOUND` (0x80320002), which the best-effort apply then
//! silently records as a per-filter skip. Net effect: every filter carrying
//! a remote IP/subnet condition (rule permits, per-dest fail-closed blocks,
//! catch-all exemptions) would be silently dropped if this were regressed.
//!
//! ## Memory ownership during `FwpmFilterAdd0`
//!
//! `FWPM_FILTER0` and its sub-pointers must all stay valid for the
//! duration of the `FwpmFilterAdd0` call. Win32 copies whatever it
//! needs before returning; we free our side immediately after.
//!
//! The pieces are:
//! - **Display strings** (PWSTR pointers in `FWPM_DISPLAY_DATA0`) →
//!   backed by `Vec<u16>` that live for the call.
//! - **Weight** (`FWP_VALUE0.Anonymous.uint64 = *mut u64`) → backed by
//!   a local `u64` on the same stack frame.
//! - **Conditions array** (`*mut FWPM_FILTER_CONDITION0`) → backed by
//!   a local `Vec<FWPM_FILTER_CONDITION0>`.
//! - **app_id blob** (`FWP_BYTE_BLOB { data, size }`) → `data` points
//!   into a local `Vec<u8>` produced by [`super::app_id::app_id_from_path`].
//! - **user_sid SD blob** → produced by
//!   `ConvertStringSecurityDescriptorToSecurityDescriptorW`; Win32
//!   allocates the SD via `LocalAlloc` and we must release it with
//!   `LocalFree` *after* `FwpmFilterAdd0` returns (success or failure).
//!
//! ## Enumeration
//!
//! [`enumerate_our_filters`] walks every filter in the
//! `FWPM_LAYER_ALE_AUTH_CONNECT_V4` layer and keeps only those whose
//! `filterKey` matches the [namespace signature](NRR_FILTER_KEY_DATA1).
//! Filters added by Windows itself or by other products are skipped.
//!
//! Live WFP records carry [`WfpFilterRecord::app_pattern`] as `None` — the
//! kernel keeps only the NT-path blob. [`WfpFilterRecord::user_sid`] is read
//! back from the `ALE_USER_ID` descriptor: the SID of its one ACE, or the
//! service-accounts principal for the multi-ACE descriptor that stands for it.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetByKey0, FwpmFreeMemory0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_USER_ID,
    FWPM_CONDITION_IP_DESTINATION_ADDRESS, FWPM_CONDITION_IP_FORWARD_INTERFACE,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAGS,
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6,
    FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_FILTER_ENUM_TYPE, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE,
    FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;

use crate::error::PlatformError;
mod managed_static_readback;
mod readback_coverage;
pub use managed_static_readback::{
    inspect_managed_startup_blocks, restore_managed_startup_blocks, validate_static_policy_set,
    verify_managed_static_filter_set, verify_managed_static_filter_set_at_startup,
    verify_managed_static_filters, StartupBlockInventory, StartupBootGuardReadback,
};
#[cfg(test)]
mod transition_guard_experiment;
pub mod transition_guard_v1;
use crate::types::{
    WfpAction, WfpEngineToken, WfpFilterId, WfpFilterRecord, WfpFilterSpec, WfpLayerKey,
    WfpPrincipal, SERVICE_ACCOUNTS_PRINCIPAL, SERVICE_ACCOUNT_SIDS,
};

use super::wfp_engine::token_to_handle;
use super::wfp_sublayer::{ensure_sublayer_once, NRR_SUBLAYER_GUID};
use super::{wfp_engine, wfp_transaction};

// Shared with the classifiers in `nrr-platform-api`: they key on the NAME, so
// a rename here has to be a compile error there rather than a policy that
// silently stops applying.
const ADD_OP: &str = nrr_platform_api::error::win32_ops::FILTER_ADD;
const DELETE_OP: &str = "FwpmFilterDeleteByKey0";
const ENUM_CREATE_OP: &str = "FwpmFilterCreateEnumHandle0";
const ENUM_OP: &str = "FwpmFilterEnum0";
const SDDL_OP: &str = nrr_platform_api::error::win32_ops::SDDL_TO_SECURITY_DESCRIPTOR;

/// Namespace signature `data1` — the high 4 bytes of every filterKey
/// GUID we emit. ASCII `"NRRF"` (NetRuleRouter Filter); the enumeration
/// path matches on the full 64-bit (data1, data2, data3) triple to
/// recognise our filters.
const NRR_FILTER_KEY_DATA1: u32 = 0x4E52_5246;
const NRR_FILTER_KEY_DATA2: u16 = 0x0001;
const NRR_FILTER_KEY_DATA3: u16 = 0x4E52;

/// `FwpmFilterEnum0` page size. The Win32 documentation suggests
/// callers tune this to balance memory pressure against the cost of
/// `FwpmFreeMemory0` round-trips. 64 entries per page is a typical
/// compromise — well below the 500-filter transaction cap and small
/// enough to keep peak buffer use modest.
const ENUM_PAGE_SIZE: u32 = 64;

// Bound strict readback across all layers, including foreign visible rows.
// The time budget is checked between synchronous WFP calls. It cannot
// interrupt a call that is itself blocked.
const MAX_COMPLETE_ENUM_ROWS: usize = 65_536;
const COMPLETE_ENUM_BUDGET: Duration = Duration::from_secs(10);

struct CompleteEnumerationBudget {
    started: Instant,
    rows: usize,
}

impl CompleteEnumerationBudget {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            rows: 0,
        }
    }

    fn charge_page(&mut self, rows: usize) -> Result<(), PlatformError> {
        self.charge_page_at(rows, self.started.elapsed())
    }

    fn charge_page_at(&mut self, rows: usize, elapsed: Duration) -> Result<(), PlatformError> {
        if elapsed >= COMPLETE_ENUM_BUDGET {
            return Err(incomplete_filter_snapshot(
                "WFP enumeration exceeded its time budget",
            ));
        }
        self.rows = self
            .rows
            .checked_add(rows)
            .filter(|&count| count <= MAX_COMPLETE_ENUM_ROWS)
            .ok_or_else(|| incomplete_filter_snapshot("WFP enumeration exceeded its row budget"))?;
        Ok(())
    }
}

/// `FWP_E_FILTER_NOT_FOUND` (0x80320003). Surfaces from
/// [`FwpmFilterDeleteByKey0`] when a caller tries to delete a filter
/// that was never installed (or was deleted between the apply layer's
/// snapshot and the executing transaction). We surface it as a normal
/// [`PlatformError::Win32`] with this constant in the `code` field; the
/// apply layer recognises it (via `error::classify_win32_error` →
/// `ErrorClass::Idempotent`) and treats "already absent" as a terminal-
/// success state for the delete intent.
///
/// Re-exported from the [`win32_codes`](crate::error::win32_codes) SSOT
/// table. A wrong local value (e.g. `0x80320026`, a different FWP code)
/// would let a delete-of-absent abort slip through the idempotency check —
/// same bug class as the `FWP_E_ALREADY_EXISTS` phantom-filter root cause:
/// never re-declare Win32 codes locally.
pub use crate::error::win32_codes::FWP_E_FILTER_NOT_FOUND;

// ── ID ↔ GUID mapping ────────────────────────────────────────────────────────

/// Map a [`WfpFilterId`] to its stable [`GUID`].
///
/// This is purely deterministic: the same `id` always yields the same
/// GUID, both within a single process and across service restarts.
pub fn filter_id_to_guid(id: WfpFilterId) -> GUID {
    GUID {
        data1: NRR_FILTER_KEY_DATA1,
        data2: NRR_FILTER_KEY_DATA2,
        data3: NRR_FILTER_KEY_DATA3,
        data4: id.raw.to_be_bytes(),
    }
}

/// Inverse of [`filter_id_to_guid`]. Returns `Some(id)` when `guid`
/// carries the namespace signature, `None` otherwise (filter belongs
/// to another product or to the kernel itself).
pub fn filter_id_from_guid(guid: &GUID) -> Option<WfpFilterId> {
    if guid.data1 != NRR_FILTER_KEY_DATA1
        || guid.data2 != NRR_FILTER_KEY_DATA2
        || guid.data3 != NRR_FILTER_KEY_DATA3
    {
        return None;
    }
    Some(WfpFilterId {
        raw: u64::from_be_bytes(guid.data4),
    })
}

// ── Public surface ────────────────────────────────────────────────────────────

/// Add a WFP filter inside the current transaction.
///
/// Side-effect: ensures the NetRuleRouter sub-layer is present, once per
/// transaction. Callers don't need to register the sub-layer separately.
///
/// Returns the same [`WfpFilterId`] the caller passed in `spec.id` —
/// the FFI does not surface Win32's runtime `filterId: u64` (which is
/// engine-session-local and not stable across restarts).
pub fn add_filter(
    token: &WfpEngineToken,
    spec: &WfpFilterSpec,
) -> Result<WfpFilterId, PlatformError> {
    add_filter_inner(token, spec, false)
}

fn add_filter_inner(
    token: &WfpEngineToken,
    spec: &WfpFilterSpec,
    temporary: bool,
) -> Result<WfpFilterId, PlatformError> {
    // --- 1. Read-only input validation BEFORE any privileged Win32
    // call. `app_id_from_path` and `sddl_for_sid` need only process-
    // local privileges; running them first means callers see
    // structural errors ("file not found", "malformed SID") even on
    // hosts where the subsequent `FwpmSubLayerAdd0` / `FwpmFilterAdd0`
    // would reject for `ERROR_ACCESS_DENIED`.
    // A subnet set past the bound is refused, never cut: a truncated Block
    // would guard less than it was asked to.
    if spec.remote_subnet_set.len() > crate::types::MAX_REMOTE_SUBNETS {
        return Err(PlatformError::Win32 {
            operation: ADD_OP,
            code: 0x57, // ERROR_INVALID_PARAMETER
            message: "remote subnet set over the per-filter bound".to_string(),
        });
    }
    let app_id_bytes: Option<Vec<u8>> = match &spec.app_pattern {
        Some(path) => Some(super::app_id::app_id_from_path(std::path::Path::new(path))?),
        None => None,
    };
    // `sd_handle` is Win32-allocated; we must free it with LocalFree
    // before returning, on every path including early errors.
    let mut sd_handle: PSECURITY_DESCRIPTOR = PSECURITY_DESCRIPTOR::default();
    let mut sd_size: u32 = 0;
    let sd = match spec.principal() {
        WfpPrincipal::Anyone => None,
        WfpPrincipal::User(sid) => Some(sddl_for_sid(sid)?),
        WfpPrincipal::ServiceAccounts => Some(sddl_for_service_accounts()?),
    };
    if let Some((h, size)) = sd {
        sd_handle = h;
        sd_size = size;
    }

    // --- 2. Privileged step: ensure the sub-layer. -----------------
    if !temporary {
        if let Err(e) = ensure_sublayer_once(token) {
            free_sd_if_owned(sd_handle);
            return Err(e);
        }
    }
    let handle = token_to_handle(token);

    // --- 3. Display strings (PWSTR-backed UTF-16). -------------------
    let display_name = if temporary {
        format!("NetRuleRouter:startup:{:016x}", spec.id.raw)
    } else {
        format!("NetRuleRouter:filter:{:016x}", spec.id.raw)
    };
    let display_desc = format!("NetRuleRouter WFP filter (action={:?})", spec.action);
    let mut name_w: Vec<u16> = display_name.encode_utf16().chain([0]).collect();
    let mut desc_w: Vec<u16> = display_desc.encode_utf16().chain([0]).collect();

    // --- 4. Weight pointer (FWP_UINT64 carries `*mut u64`). ----------
    let mut weight_value: u64 = spec.weight;

    // Egress-interface LUID backing (kill-switch).
    // Like `weight`, the `FWP_UINT64` condition value is a *pointer* to
    // a `u64`, so the backing variable must outlive the FwpmFilterAdd0
    // call. Kept on this stack frame; the condition (if any) borrows it.
    let mut local_iface_value: u64 = spec.local_interface_luid.unwrap_or(0);

    // Remote-subnet backing (catch-all kill-switch). The
    // `FWP_V4_ADDR_MASK` condition value is a *pointer* to an
    // `FWP_V4_ADDR_AND_MASK { addr, mask }` (both host byte order), so the
    // struct must outlive the FwpmFilterAdd0 call.
    let mut subnet_value: FWP_V4_ADDR_AND_MASK = match spec.remote_subnet {
        Some((net, prefix_len)) => FWP_V4_ADDR_AND_MASK {
            addr: u32::from(net),
            mask: prefix_to_mask(prefix_len),
        },
        None => FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 },
    };

    // IPv6 remote-subnet backing (catch-all kill-switch — Free's only IPv6
    // handling). The `FWP_V6_ADDR_MASK` condition value is a *pointer* to an
    // `FWP_V6_ADDR_AND_MASK { addr: [u8; 16], prefixLength }` (address in
    // network byte order — the raw 16 octets), so the struct must outlive the
    // FwpmFilterAdd0 call. Declared alongside the V4 one, before conditions.
    let mut subnet_value_v6: FWP_V6_ADDR_AND_MASK = match spec.remote_subnet_v6 {
        Some((net, prefix_len)) => FWP_V6_ADDR_AND_MASK {
            addr: net.octets(),
            prefixLength: prefix_len,
        },
        None => FWP_V6_ADDR_AND_MASK {
            addr: [0u8; 16],
            prefixLength: 0,
        },
    };

    // Packed IPv6 host set backing. Each `/128` is its own
    // `FWP_V6_ADDR_AND_MASK`, and WFP OR's same-field conditions, so the whole
    // chunk rides one filter. Built in full BEFORE any pointer is taken: a
    // later push would reallocate and dangle the ones already handed out.
    let mut v6_host_masks: Vec<FWP_V6_ADDR_AND_MASK> = spec
        .remote_ip_set_v6
        .iter()
        .map(|ip| FWP_V6_ADDR_AND_MASK {
            addr: ip.octets(),
            prefixLength: 128,
        })
        .collect();

    // Subnet set backing: one address-and-mask per member, the OR'd conditions
    // of a tunnel's networks. Built in full before any pointer is taken.
    let mut set_v4_masks: Vec<FWP_V4_ADDR_AND_MASK> = Vec::new();
    let mut set_v6_masks: Vec<FWP_V6_ADDR_AND_MASK> = Vec::new();
    for (net, prefix_len) in &spec.remote_subnet_set {
        match net {
            IpAddr::V4(net) => set_v4_masks.push(FWP_V4_ADDR_AND_MASK {
                addr: u32::from(*net),
                mask: prefix_to_mask(*prefix_len),
            }),
            IpAddr::V6(net) => set_v6_masks.push(FWP_V6_ADDR_AND_MASK {
                addr: net.octets(),
                prefixLength: *prefix_len,
            }),
        }
    }

    // --- 5. Condition sub-buffers. -----------------------------------
    let mut app_id_blob: Option<FWP_BYTE_BLOB> = None;
    if let Some(bytes) = app_id_bytes.as_ref() {
        app_id_blob = Some(FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_ptr() as *mut u8,
        });
    }
    let mut sd_blob: Option<FWP_BYTE_BLOB> = None;
    if !sd_handle.0.is_null() {
        sd_blob = Some(FWP_BYTE_BLOB {
            size: sd_size,
            data: sd_handle.0 as *mut u8,
        });
    }

    // --- 4. Conditions array. ----------------------------------------
    // The Vec is the backing storage for `FWPM_FILTER0.filterCondition`.
    // Sub-pointers inside each condition reference variables on this
    // same stack frame; they all outlive the FwpmFilterAdd0 call.
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(
        8 + spec.remote_ip_set.len() + spec.remote_ip_set_v6.len() + spec.remote_subnet_set.len(),
    );

    if let Some(addr) = spec.remote_ip {
        conditions.push(condition_remote_ip_v4(addr));
    }
    // Same-field conditions are OR'd by WFP — one filter guards the whole set.
    for addr in &spec.remote_ip_set {
        conditions.push(condition_remote_ip_v4(*addr));
    }
    if spec.remote_subnet.is_some() {
        conditions.push(condition_remote_subnet_v4(&mut subnet_value));
    }
    if spec.remote_subnet_v6.is_some() {
        conditions.push(condition_remote_subnet_v6(&mut subnet_value_v6));
    }
    for mask in v6_host_masks.iter_mut() {
        conditions.push(condition_remote_subnet_v6(mask));
    }
    for mask in set_v4_masks.iter_mut() {
        conditions.push(condition_remote_subnet_v4(mask));
    }
    for mask in set_v6_masks.iter_mut() {
        conditions.push(condition_remote_subnet_v6(mask));
    }
    if let Some(port) = spec.remote_port {
        conditions.push(condition_remote_port(port));
    }
    if let Some(blob) = app_id_blob.as_mut() {
        conditions.push(condition_app_id(blob));
    }
    if let Some(blob) = sd_blob.as_mut() {
        conditions.push(condition_user_id(blob));
    }
    if spec.local_interface_luid.is_some() {
        conditions.push(condition_local_interface(&mut local_iface_value));
    }
    if let Some(proto) = spec.ip_protocol {
        conditions.push(condition_ip_protocol(proto));
    }
    // A forwarded packet has no remote end of ours: the same address is its
    // destination, and its egress is the interface it is forwarded out of
    // (the local interface there is the one it arrived on).
    if spec.layer.is_forwarding() {
        for cond in &mut conditions {
            if cond.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS {
                cond.fieldKey = FWPM_CONDITION_IP_DESTINATION_ADDRESS;
            } else if cond.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE {
                cond.fieldKey = FWPM_CONDITION_IP_FORWARD_INTERFACE;
            }
        }
    }

    // --- 5. Assemble FWPM_FILTER0. -----------------------------------
    let layer_key = match spec.layer {
        WfpLayerKey::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpLayerKey::OutboundIpPacketV4 => FWPM_LAYER_OUTBOUND_IPPACKET_V4,
        WfpLayerKey::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        WfpLayerKey::OutboundIpPacketV6 => FWPM_LAYER_OUTBOUND_IPPACKET_V6,
        WfpLayerKey::OutboundTransportV4 => FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        WfpLayerKey::OutboundTransportV6 => FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
        WfpLayerKey::IpForwardV4 => FWPM_LAYER_IPFORWARD_V4,
        WfpLayerKey::IpForwardV6 => FWPM_LAYER_IPFORWARD_V6,
    };
    let action_type = match spec.action {
        WfpAction::Block => FWP_ACTION_BLOCK,
        WfpAction::Permit => FWP_ACTION_PERMIT,
    };

    // SAFETY: `FWPM_FILTER0` is `repr(C)`; zero-init matches the
    // documented Microsoft pattern (`ZeroMemory(&filter, sizeof(...))`
    // before setting required fields). The `Anonymous` union accepts
    // the all-zero pattern as "no rawContext / no providerContextKey".
    let mut filter: FWPM_FILTER0 = unsafe { MaybeUninit::zeroed().assume_init() };
    if !temporary {
        filter.filterKey = filter_id_to_guid(spec.id);
    }
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: PWSTR(name_w.as_mut_ptr()),
        description: PWSTR(desc_w.as_mut_ptr()),
    };
    // BLOCK filters are tagged hard (CLEAR_ACTION_RIGHT) so a system
    // soft-permit in a higher/tied sub-layer cannot override our
    // Fail-Closed / kill-switch drops — the standard WFP kill-switch
    // pattern. Our sub-layer sits at the u16 weight ceiling (see
    // `WFP_SUBLAYER_WEIGHT`); the hard-veto flag supplies the authority
    // that weight alone cannot (u16 can never exceed the firewall's
    // 0xFFFF). PERMIT filters stay soft. All filters are non-persistent
    // (bound to the engine session lifetime).
    filter.flags = match spec.action {
        WfpAction::Block => FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
        WfpAction::Permit => FWPM_FILTER_FLAGS(0),
    };
    filter.providerKey = std::ptr::null_mut();
    filter.layerKey = layer_key;
    // BFE assigns a fresh key to the dynamic copy. It cannot collide with,
    // be adopted as, or get swept in place of its ordinary counterpart.
    filter.subLayerKey = if temporary {
        windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_SUBLAYER_UNIVERSAL
    } else {
        NRR_SUBLAYER_GUID
    };
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut weight_value as *mut u64,
        },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        std::ptr::null_mut()
    } else {
        conditions.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: action_type,
        // `Anonymous` union (filterType / calloutKey) left zeroed —
        // BLOCK / PERMIT don't use either.
        ..FWPM_ACTION0::default()
    };
    // `reserved`, `filterId`, `effectiveWeight` left zeroed — output
    // fields the kernel fills in.

    // --- 6. Call FwpmFilterAdd0. -------------------------------------
    // SAFETY: `handle` is a valid open engine handle from
    // `FwpmEngineOpen0`. `filter` is fully populated; every embedded
    // pointer references a buffer owned by this stack frame.
    // `PSECURITY_DESCRIPTOR::default()` is the documented "default SD"
    // sentinel for the API. `None` for the optional runtime-id output
    // means we don't care about the kernel-assigned `u64`.
    let code = unsafe { FwpmFilterAdd0(handle, &filter, PSECURITY_DESCRIPTOR::default(), None) };

    // --- 7. Free SD allocation (if any) regardless of outcome. -------
    if !sd_handle.0.is_null() {
        // SAFETY: `sd_handle.0` was returned by
        // `ConvertStringSecurityDescriptorToSecurityDescriptorW`, which
        // documents LocalAlloc as the allocator and LocalFree as the
        // matching deallocator. The pointer is no longer referenced by
        // anything after FwpmFilterAdd0 returns (Win32 copies what it
        // keeps internally before returning).
        let _ = unsafe { LocalFree(HLOCAL(sd_handle.0)) };
    }

    if code != 0 {
        return Err(PlatformError::Win32 {
            operation: ADD_OP,
            code,
            message: format!("Win32 error 0x{code:08X}"),
        });
    }
    Ok(spec.id)
}

/// Blocks scoped to one startup. Only the handle owns them. The dispatcher
/// hands off to the normal NRR filters before releasing this session.
pub struct StartupBlocks(Option<WfpEngineToken>);

impl StartupBlocks {
    /// The signed-in user's pinned applications only. Never accept permits,
    /// machine-wide rules or an unconstrained fallback on this path.
    pub fn install(actions: &[crate::types::WfpFilterAction]) -> Result<Self, PlatformError> {
        use crate::types::WfpFilterAction;
        if actions.is_empty() {
            return Ok(Self(None));
        }
        let session = Self(Some(wfp_engine::open_startup_session()?));
        let Some(token) = session.0.as_ref() else {
            unreachable!("session just opened")
        };
        wfp_transaction::transaction_begin(token)?;
        for action in actions {
            match action {
                WfpFilterAction::AddFilter(spec)
                    if spec.action == WfpAction::Block
                        && matches!(
                            spec.layer,
                            WfpLayerKey::AleAuthConnectV4 | WfpLayerKey::AleAuthConnectV6
                        )
                        && matches!(spec.principal(), WfpPrincipal::User(_))
                        && spec.app_pattern.as_ref().is_some_and(|p| !p.is_empty()) =>
                {
                    add_filter_inner(token, spec, true)?;
                }
                _ => {
                    return Err(PlatformError::Win32 {
                        operation: ADD_OP,
                        code: 87,
                        message: "expected a user-scoped application startup block".into(),
                    })
                }
            }
        }
        wfp_transaction::transaction_commit(token)?;
        Ok(session)
    }

    pub fn release(mut self) -> Result<(), PlatformError> {
        if let Some(token) = self.0.take() {
            wfp_engine::engine_close(token)?;
        }
        Ok(())
    }
}

impl Drop for StartupBlocks {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            // Closing a dynamic session also aborts an unfinished transaction.
            let _ = wfp_engine::engine_close(token);
        }
    }
}

/// Ids of the boot guard, in our namespace: the first pass over somebody
/// present removes it as a filter nobody claims, and so does every teardown.
pub const BOOT_GUARD_IDS: [WfpFilterId; 2] = [
    WfpFilterId {
        raw: 0x4E52_5242_4F4F_5434,
    },
    WfpFilterId {
        raw: 0x4E52_5242_4F4F_5436,
    },
];

const BOOT_GUARD_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];
const BOOT_GUARD_SDDL: &str = "D:(A;;CC;;;IU)";
const BOOT_GUARD_FLAGS: FWPM_FILTER_FLAGS = FWPM_FILTER_FLAGS(
    windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_FLAG_PERSISTENT.0
        | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
);

fn boot_guard_non_loopback_condition() -> FWPM_FILTER_CONDITION0 {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_CONDITION_FLAGS, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_FLAGS_NONE_SET,
    };
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_NONE_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    }
}

/// Add the boot guard inside the current transaction: one persistent block per
/// family at the connect layer for processes of a signed-in person (the
/// INTERACTIVE group), loopback spared. Services are not in that group, so
/// DHCP, DNS and a VPN service reach the network before the first pass.
/// Persistent filters need a persistent sub-layer; ours is not, so the
/// built-in universal one holds them.
pub fn add_boot_guard(token: &WfpEngineToken) -> Result<(), PlatformError> {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_SUBLAYER_UNIVERSAL;
    let (sd, sd_size) = descriptor_from_sddl(BOOT_GUARD_SDDL, "INTERACTIVE")?;
    let handle = token_to_handle(token);
    let mut outcome = Ok(());
    for (id, layer) in BOOT_GUARD_IDS.into_iter().zip(BOOT_GUARD_LAYERS) {
        let mut blob = FWP_BYTE_BLOB {
            size: sd_size,
            data: sd.0 as *mut u8,
        };
        let mut conditions = [
            condition_user_id(&mut blob),
            boot_guard_non_loopback_condition(),
        ];
        let mut name_w: Vec<u16> = "NetRuleRouter:boot-guard"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut desc_w: Vec<u16> = "NetRuleRouter: holds signed-in users until the first pass"
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: zero-init is the documented pattern for `FWPM_FILTER0`; a
        // zeroed weight is `FWP_EMPTY`, which lets the engine pick one.
        let mut filter: FWPM_FILTER0 = unsafe { MaybeUninit::zeroed().assume_init() };
        filter.filterKey = filter_id_to_guid(id);
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR(desc_w.as_mut_ptr()),
        };
        filter.flags = BOOT_GUARD_FLAGS;
        filter.layerKey = layer;
        filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action = FWPM_ACTION0 {
            r#type: FWP_ACTION_BLOCK,
            ..FWPM_ACTION0::default()
        };
        // SAFETY: `handle` is an open engine handle; every pointer in
        // `filter` references this frame's buffers, alive for the call.
        let code =
            unsafe { FwpmFilterAdd0(handle, &filter, PSECURITY_DESCRIPTOR::default(), None) };
        if code != 0 && code != nrr_platform_api::error::win32_codes::FWP_E_ALREADY_EXISTS {
            outcome = Err(PlatformError::Win32 {
                operation: ADD_OP,
                code,
                message: format!("boot guard: Win32 error 0x{code:08X}"),
            });
            break;
        }
    }
    free_sd_if_owned(sd);
    outcome
}

/// Delete a filter previously added under our namespace signature.
///
/// Returns `Ok(())` on success and on `FWP_E_FILTER_NOT_FOUND` is
/// **not** swallowed — the caller (apply layer) decides whether
/// "already absent" is an acceptable terminal state.
pub fn delete_filter(token: &WfpEngineToken, id: WfpFilterId) -> Result<(), PlatformError> {
    let handle = token_to_handle(token);
    let key = filter_id_to_guid(id);
    // SAFETY: `handle` is a valid open engine handle; `&key` is a
    // stack reference whose lifetime exceeds this synchronous call.
    let code = unsafe { FwpmFilterDeleteByKey0(handle, &key) };
    if code == 0 {
        return Ok(());
    }
    Err(PlatformError::Win32 {
        operation: DELETE_OP,
        code,
        message: format!("Win32 error 0x{code:08X}"),
    })
}

/// Enumerate every filter on the `FWPM_LAYER_ALE_AUTH_CONNECT_V4`
/// layer whose `filterKey` matches our namespace signature.
///
/// Filters added by other products or by the system are silently
/// skipped. The returned [`WfpFilterRecord::app_pattern`] is always `None`:
/// the kernel does not retain the original Win32 path.
pub fn enumerate_our_filters(
    token: &WfpEngineToken,
) -> Result<Vec<WfpFilterRecord>, PlatformError> {
    enumerate_our_filters_with_coverage(token, false)
}

/// Enumerate each configured layer in one read-only transaction or return an
/// error. It covers only the configured layers and filters readable by the
/// caller, and does not establish ownership or packet classification.
pub fn enumerate_our_filters_complete() -> Result<Vec<WfpFilterRecord>, PlatformError> {
    // Keep this snapshot separate from the shared enforcement session, which
    // may concurrently be replacing filters.
    let token = wfp_engine::engine_open()?;
    let result = (|| {
        wfp_transaction::transaction_begin_read_only(&token)?;
        match enumerate_our_filters_with_coverage(&token, true) {
            Ok(rows) => {
                wfp_transaction::transaction_commit(&token)?;
                Ok(rows)
            }
            Err(error) => {
                wfp_transaction::transaction_abort(&token);
                Err(error)
            }
        }
    })();
    let close = wfp_engine::engine_close(token);
    let rows = result?;
    close?;
    Ok(rows)
}

fn enumerate_our_filters_with_coverage(
    token: &WfpEngineToken,
    require_complete: bool,
) -> Result<Vec<WfpFilterRecord>, PlatformError> {
    enumerate_our_filters_in_scope(token, require_complete, false)
}

/// Enumerate within the caller's existing transaction. Managed verification
/// additionally rejects foreign keys in our sublayer and our keys in another
/// sublayer. Unrelated filters outside both namespaces remain out of scope.
fn enumerate_our_filters_in_scope(
    token: &WfpEngineToken,
    require_complete: bool,
    managed_namespace: bool,
) -> Result<Vec<WfpFilterRecord>, PlatformError> {
    let handle = token_to_handle(token);
    // Enumerate every layer we ever add filters at. Rule/route filters live
    // at ALE_AUTH_CONNECT_V4; the agnostic per-IP kill-switch pairs live at
    // OUTBOUND_IPPACKET_V4; the protocol-narrowed kill-switch blocks (ICMP/
    // IGMP/GRE/ESP) live at OUTBOUND_TRANSPORT_V4 (the packet layer
    // has no IP_PROTOCOL condition); the IPv6 catch-all kill-switch lives at
    // the two V6 twins. Cleanup, rollback and verify all enumerate through
    // this fn — missing any layer would LEAK that layer's filters across
    // apply cycles.
    //
    // A layer that will not enumerate does not discard the layers that did.
    // Joining them with `?` meant one transient failure on the third layer
    // returned nothing at all — and the caller that matters most here is the
    // anti-lockout cleanup, which then removed nothing and left the user
    // offline. The first error is kept and returned only when NO layer
    // answered; otherwise it is logged and the partial set is used, which is
    // strictly more than the alternative.
    let mut out = Vec::new();
    let mut answered = 0usize;
    let mut first_error: Option<PlatformError> = None;
    let mut budget = require_complete.then(CompleteEnumerationBudget::new);
    let layers = [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_OUTBOUND_IPPACKET_V6,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
        FWPM_LAYER_IPFORWARD_V4,
        FWPM_LAYER_IPFORWARD_V6,
    ];
    let total = layers.len();
    for layer in layers {
        match enumerate_layer(
            handle,
            layer,
            require_complete,
            managed_namespace,
            budget.as_mut(),
        ) {
            Ok(records) => {
                answered += 1;
                out.extend(records);
            }
            Err(e) => {
                if require_complete {
                    return Err(e);
                }
                tracing::warn!(
                    target: "nrr::wfp",
                    msg_key = "win-ffi-layer-enumerate-failed",
                    layer = ?layer,
                    error = %e,
                    "a WFP layer would not enumerate; continuing with the layers that did"
                );
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
    }
    if readback_coverage::coverage(answered, total) == "unknown" {
        tracing::warn!(
            target: "nrr::wfp",
            msg_key = "win-ffi-readback-incomplete",
            status = "unknown",
            answered,
            total,
            "WFP filter read-back is incomplete; returned rows cannot establish full coverage",
        );
    }
    if !readback_coverage::may_return_rows(answered, total, require_complete) {
        return Err(first_error.unwrap_or_else(|| PlatformError::Transient {
            operation: "enumerate WFP filters",
            detail: "no WFP layers answered".to_string(),
        }));
    }
    Ok(out)
}

/// Enumerate our filters on a single WFP layer. Inner helper for
/// [`enumerate_our_filters`], which calls it once per layer we use.
fn enumerate_layer(
    handle: HANDLE,
    layer_key: windows::core::GUID,
    require_complete: bool,
    managed_namespace: bool,
    budget: Option<&mut CompleteEnumerationBudget>,
) -> Result<Vec<WfpFilterRecord>, PlatformError> {
    // Build the enum template: scope to one layer, every action mask,
    // every weight.
    // SAFETY: zero-init is documented sentinel for FWPM_FILTER_ENUM_TEMPLATE0.
    let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = unsafe { MaybeUninit::zeroed().assume_init() };
    template.providerKey = std::ptr::null_mut();
    template.layerKey = layer_key;
    // `FWP_FILTER_ENUM_TYPE(0)` == `FWP_FILTER_ENUM_FULLY_CONTAINED` —
    // covers every filter whose conditions fall under the template.
    template.enumType = FWP_FILTER_ENUM_TYPE(0);
    template.flags = 0;
    template.actionMask = 0xFFFF_FFFF; // any action

    let mut enum_handle = HANDLE::default();
    // SAFETY: `handle` is valid; `template` lives on this stack frame
    // for the duration of the call. `enum_handle` is the output slot.
    let code = unsafe { FwpmFilterCreateEnumHandle0(handle, Some(&template), &mut enum_handle) };
    if code != 0 {
        return Err(PlatformError::Win32 {
            operation: ENUM_CREATE_OP,
            code,
            message: format!("Win32 error 0x{code:08X}"),
        });
    }

    let result = collect_enum_pages(
        handle,
        enum_handle,
        require_complete,
        managed_namespace,
        budget,
    );

    // SAFETY: `enum_handle` was returned by
    // `FwpmFilterCreateEnumHandle0`; destroy is the matching teardown.
    // We swallow the result code — destroy failures are advisory only.
    let _ = unsafe { FwpmFilterDestroyEnumHandle0(handle, enum_handle) };

    result
}

/// Inner helper for [`enumerate_our_filters`] — pages through the
/// enum handle until exhausted and projects each row to a
/// `WfpFilterRecord`.
fn collect_enum_pages(
    engine: HANDLE,
    enum_handle: HANDLE,
    require_complete: bool,
    managed_namespace: bool,
    mut budget: Option<&mut CompleteEnumerationBudget>,
) -> Result<Vec<WfpFilterRecord>, PlatformError> {
    let mut out: Vec<WfpFilterRecord> = Vec::new();

    loop {
        if let Some(budget) = budget.as_deref_mut() {
            budget.charge_page(0)?;
        }
        let mut entries_ptr: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut returned: u32 = 0;

        // SAFETY: `enum_handle` is live; Win32 writes a freshly-
        // allocated `*mut *mut FWPM_FILTER0` into `entries_ptr` and
        // the count of returned rows into `returned`.
        let code = unsafe {
            FwpmFilterEnum0(
                engine,
                enum_handle,
                ENUM_PAGE_SIZE,
                &mut entries_ptr,
                &mut returned,
            )
        };
        if code != 0 {
            return Err(PlatformError::Win32 {
                operation: ENUM_OP,
                code,
                message: format!("Win32 error 0x{code:08X}"),
            });
        }
        if let Some(budget) = budget.as_deref_mut() {
            if let Err(error) = budget.charge_page(returned as usize) {
                if !entries_ptr.is_null() {
                    let mut allocation: *mut c_void = entries_ptr.cast();
                    // SAFETY: the successful enumeration allocated this page.
                    unsafe { FwpmFreeMemory0(&mut allocation) };
                }
                return Err(error);
            }
        }
        if returned == 0 || entries_ptr.is_null() || returned > ENUM_PAGE_SIZE {
            // Even an empty page must be freed if non-null.
            if !entries_ptr.is_null() {
                let mut as_void: *mut c_void = entries_ptr.cast();
                // SAFETY: page buffer was Win32-allocated.
                unsafe { FwpmFreeMemory0(&mut as_void) };
            }
            if returned > ENUM_PAGE_SIZE || (require_complete && returned != 0) {
                return Err(incomplete_filter_snapshot("invalid WFP filter page"));
            }
            break;
        }

        // SAFETY: `entries_ptr` is non-null and points at an array of
        // `returned` pointers; each pointer references a valid
        // `FWPM_FILTER0` owned by Win32 until `FwpmFreeMemory0`.
        let entries_slice = unsafe { std::slice::from_raw_parts(entries_ptr, returned as usize) };
        let projected = entries_slice.iter().try_for_each(|&row_ptr| {
            // SAFETY: a non-null row belongs to this live WFP page.
            let row = unsafe { row_ptr.as_ref() };
            if managed_namespace && row.is_some_and(|row| !managed_namespace_allowed(row)) {
                return Err(incomplete_filter_snapshot(
                    "foreign or misplaced NRR WFP filter",
                ));
            }
            if let Some(record) = decode_enumerated_filter(row, require_complete)? {
                out.push(record);
            }
            Ok::<(), PlatformError>(())
        });

        // SAFETY: `entries_ptr` is the Win32 page allocation; free
        // before requesting the next page (or before exiting the loop).
        let mut as_void: *mut c_void = entries_ptr.cast();
        unsafe { FwpmFreeMemory0(&mut as_void) };
        projected?;

        if returned < ENUM_PAGE_SIZE {
            // Partial page → end of enumeration.
            break;
        }
    }

    Ok(out)
}

fn managed_namespace_allowed(row: &FWPM_FILTER0) -> bool {
    filter_id_from_guid(&row.filterKey).is_some() == (row.subLayerKey == NRR_SUBLAYER_GUID)
}

/// Build an `FWPM_CONDITION_IP_PROTOCOL == proto` condition. The protocol
/// number is an `FWP_UINT8` stored **by value** in the union (unlike the
/// subnet/LUID conditions, which point at stack-frame storage). Used by the
/// multi-protocol kill-switch at the `OUTBOUND_IPPACKET_V4` layer (ICMP=1,
/// IGMP=2, GRE=47, ESP=50) and, where it narrows TCP-vs-UDP, at the ALE layer.
fn condition_ip_protocol(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
        },
    }
}

/// BFE can index ordinary ALE filters after insertion. Only that addition is
/// allowed. In particular a disabled filter or a soft block is never evidence.
/// Persistent guards and app-specific checks have separate readback contracts.
fn ordinary_flags_match(row: &FWPM_FILTER0, expected: FWPM_FILTER_FLAGS) -> bool {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_FLAG_INDEXED;

    row.flags == expected
        || ((row.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V4
            || row.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V6)
            && row.flags.0 == (expected.0 | FWPM_FILTER_FLAG_INDEXED.0))
}

/// Project one live `FWPM_FILTER0` into a [`WfpFilterRecord`] when its
/// `filterKey` matches our namespace signature.
fn decode_filter_row(row: &FWPM_FILTER0) -> Option<WfpFilterRecord> {
    let id = filter_id_from_guid(&row.filterKey)?;

    let layer = if row.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V4 {
        WfpLayerKey::AleAuthConnectV4
    } else if row.layerKey == FWPM_LAYER_OUTBOUND_IPPACKET_V4 {
        WfpLayerKey::OutboundIpPacketV4
    } else if row.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V6 {
        WfpLayerKey::AleAuthConnectV6
    } else if row.layerKey == FWPM_LAYER_OUTBOUND_IPPACKET_V6 {
        WfpLayerKey::OutboundIpPacketV6
    } else if row.layerKey == FWPM_LAYER_OUTBOUND_TRANSPORT_V4 {
        WfpLayerKey::OutboundTransportV4
    } else if row.layerKey == FWPM_LAYER_OUTBOUND_TRANSPORT_V6 {
        WfpLayerKey::OutboundTransportV6
    } else if row.layerKey == FWPM_LAYER_IPFORWARD_V4 {
        WfpLayerKey::IpForwardV4
    } else if row.layerKey == FWPM_LAYER_IPFORWARD_V6 {
        WfpLayerKey::IpForwardV6
    } else {
        // Filter on a layer we don't model. Skip rather than fabricate
        // a synthetic layer enum value.
        return None;
    };

    let action = if row.action.r#type == FWP_ACTION_BLOCK {
        WfpAction::Block
    } else if row.action.r#type == FWP_ACTION_PERMIT {
        WfpAction::Permit
    } else {
        return None;
    };

    let weight = read_weight(&row.weight);

    // No app_pattern: the NT-path blob does not reverse to the user's path.
    let decoded = decode_conditions(row);

    let (remote_ip, remote_ip_set) = match decoded.v4_hosts.len() {
        0 => (None, Vec::new()),
        1 => (decoded.v4_hosts.first().copied(), Vec::new()),
        _ => (None, decoded.v4_hosts),
    };
    // The v6 twin: one `/128` reads back as the host form the exemptions emit,
    // several as the packed set. `remote_subnet_v6` already holds any real
    // prefix, and the two cannot both be present on a filter we emit.
    let (remote_subnet_v6, remote_ip_set_v6) = match decoded.v6_hosts.len() {
        0 => (decoded.remote_subnet_v6, Vec::new()),
        1 => (decoded.v6_hosts.first().map(|ip| (*ip, 128)), Vec::new()),
        _ => (decoded.remote_subnet_v6, decoded.v6_hosts),
    };
    // Subnet conditions read back: one is the single form, several the set.
    // Both families are in `decoded.subnets` in condition order.
    let (remote_subnet, remote_subnet_v6, remote_subnet_set) = match decoded.subnets.len() {
        0 | 1 => (decoded.remote_subnet, remote_subnet_v6, Vec::new()),
        _ => (None, None, decoded.subnets),
    };
    // Count the conditions that survived the projection, not those visited by
    // the decoder. An app predicate or another unsupported condition, repeated
    // scalar condition, or truncated subnet set cannot silently disappear.
    let represented = usize::from(remote_ip.is_some())
        + remote_ip_set.len()
        + remote_ip_set_v6.len()
        + usize::from(remote_subnet.is_some())
        + usize::from(remote_subnet_v6.is_some())
        + remote_subnet_set.len()
        + usize::from(decoded.remote_port.is_some())
        + usize::from(decoded.user_sid.is_some())
        + usize::from(decoded.local_interface_luid.is_some())
        + usize::from(decoded.ip_protocol.is_some());
    let expected_flags = match action {
        WfpAction::Block => FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
        WfpAction::Permit => FWPM_FILTER_FLAGS(0),
    };
    // The requested weight can match the spec while the runtime weight does
    // not. In this case retain the row for cleanup without publishing it as
    // evidence of the expected arbitration order.
    let address_projection_complete = represented == row.numFilterConditions as usize
        && row.subLayerKey == NRR_SUBLAYER_GUID
        && ordinary_flags_match(row, expected_flags)
        && row.providerKey.is_null()
        && weight.is_some()
        && read_weight(&row.effectiveWeight) == weight;
    Some(WfpFilterRecord {
        id,
        layer,
        action,
        address_projection_complete,
        remote_ip,
        remote_ip_set,
        remote_ip_set_v6,
        remote_port: decoded.remote_port,
        weight: weight.unwrap_or(0),
        user_sid: decoded.user_sid,
        app_pattern: None,
        local_interface_luid: decoded.local_interface_luid,
        remote_subnet,
        remote_subnet_v6,
        ip_protocol: decoded.ip_protocol,
        remote_subnet_set,
    })
}

/// The weight in an owned WFP row is a pointer-backed UINT64.
fn read_weight(value: &FWP_VALUE0) -> Option<u64> {
    if value.r#type != FWP_UINT64 {
        return None;
    }
    // SAFETY: the checked tag selects the pointer. WFP owns a non-null
    // weight for the lifetime of the enclosing row.
    unsafe { value.Anonymous.uint64.as_ref().copied() }
}

fn decode_enumerated_filter(
    row: Option<&FWPM_FILTER0>,
    require_complete: bool,
) -> Result<Option<WfpFilterRecord>, PlatformError> {
    let Some(row) = row else {
        return if require_complete {
            Err(incomplete_filter_snapshot("missing WFP filter row"))
        } else {
            Ok(None)
        };
    };
    let projected = decode_filter_row(row);
    if require_complete && projected.is_none() && filter_id_from_guid(&row.filterKey).is_some() {
        return Err(incomplete_filter_snapshot("unprojectable owned WFP filter"));
    }
    Ok(projected)
}

fn incomplete_filter_snapshot(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "enumerate WFP filters",
        detail: detail.into(),
    }
}

/// Conditions recovered from a live `FWPM_FILTER0` during enumeration.
#[derive(Default)]
struct DecodedConditions {
    /// Every exact-host `IP_REMOTE_ADDRESS` condition, in condition order —
    /// one is the single-address form, several are a packed set.
    v4_hosts: Vec<Ipv4Addr>,
    remote_port: Option<u16>,
    local_interface_luid: Option<u64>,
    remote_subnet: Option<(Ipv4Addr, u8)>,
    /// Every `/128` `IP_REMOTE_ADDRESS` condition — one is a host, several are
    /// a packed set. A shorter prefix is a real subnet and goes below.
    v6_hosts: Vec<Ipv6Addr>,
    remote_subnet_v6: Option<(Ipv6Addr, u8)>,
    /// Every real-prefix subnet condition of either family, in condition order;
    /// two or more are a `remote_subnet_set`.
    subnets: Vec<(IpAddr, u8)>,
    ip_protocol: Option<u8>,
    /// Per-user reconcile deletes by this; `None` leaves a filter alone.
    user_sid: Option<String>,
}

/// Compare the complete condition list of a narrow app kill-switch filter.
/// Unknown, duplicate, non-equality, and missing conditions all fail closed.
fn app_pair_conditions_match(
    row: &FWPM_FILTER0,
    app_id: &[u8],
    user_descriptor: &[u8],
    interface: Option<u64>,
) -> bool {
    let expected_count = if interface.is_some() { 3 } else { 2 };
    if row.numFilterConditions != expected_count || row.filterCondition.is_null() {
        return false;
    }
    // SAFETY: WFP owns the condition array for the lifetime of the returned
    // row. The count was bounded to the two supported filter shapes above.
    let conditions = unsafe {
        std::slice::from_raw_parts(row.filterCondition, row.numFilterConditions as usize)
    };
    let mut app_seen = false;
    let mut user_seen = false;
    let mut interface_seen = false;
    for condition in conditions {
        if condition.matchType != FWP_MATCH_EQUAL {
            return false;
        }
        if condition.fieldKey == FWPM_CONDITION_ALE_APP_ID
            && condition.conditionValue.r#type == FWP_BYTE_BLOB_TYPE
            && !app_seen
        {
            // SAFETY: the type selects byteBlob, owned by the live WFP row.
            let blob = unsafe { condition.conditionValue.Anonymous.byteBlob };
            if !condition_blob_matches(blob, app_id) {
                return false;
            }
            app_seen = true;
        } else if condition.fieldKey == FWPM_CONDITION_ALE_USER_ID
            && condition.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
            && !user_seen
        {
            // SAFETY: the type selects sd, owned by the live WFP row.
            let blob = unsafe { condition.conditionValue.Anonymous.sd };
            if !condition_blob_matches(blob, user_descriptor) {
                return false;
            }
            user_seen = true;
        } else if condition.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE
            && condition.conditionValue.r#type == FWP_UINT64
            && !interface_seen
        {
            // SAFETY: the type selects the pointer to a WFP-owned u64.
            let luid = unsafe { condition.conditionValue.Anonymous.uint64 };
            if luid.is_null() || interface != Some(unsafe { *luid }) {
                return false;
            }
            interface_seen = true;
        } else {
            return false;
        }
    }
    app_seen && user_seen && interface_seen == interface.is_some()
}

fn condition_blob_matches(blob: *mut FWP_BYTE_BLOB, expected: &[u8]) -> bool {
    if blob.is_null() || expected.is_empty() {
        return false;
    }
    // SAFETY: callers select the blob union arm by its WFP type; the row
    // remains live throughout this comparison.
    let blob = unsafe { &*blob };
    if blob.size as usize != expected.len() || blob.data.is_null() {
        return false;
    }
    // SAFETY: WFP owns size bytes at data. Size is equal to the expected
    // locally constructed descriptor or app ID length.
    unsafe { std::slice::from_raw_parts(blob.data, expected.len()) == expected }
}

/// Observe the exact app permit/block pairs installed under their stable keys.
/// Each lookup is a separate observation; this does not prove WFP arbitration
/// or the route of a packet, and must never publish address evidence.
pub fn verify_app_guard_pairs(
    token: &WfpEngineToken,
    specs: &[WfpFilterSpec],
) -> Result<bool, PlatformError> {
    // Keep diagnostic work bounded even for a very large application rule set.
    if specs.len() > crate::types::MAX_APP_GUARD_READBACK_FILTERS
        || !crate::types::app_guard_pairs_complete(specs)
    {
        return Ok(false);
    }
    let mut apps = std::collections::HashMap::<&str, Vec<u8>>::new();
    let mut users = std::collections::HashMap::<&str, Vec<u8>>::new();
    for spec in specs {
        let (Some(path), Some(sid)) = (spec.app_pattern.as_deref(), spec.user_sid.as_deref())
        else {
            return Ok(false);
        };
        if path.len() > 32767 || sid.len() > 256 {
            return Ok(false);
        }
        if !apps.contains_key(path) {
            // Strict readback requires the OS-resolved identity. Do not use
            // the installation fallback that derives a path without opening it.
            apps.insert(
                path,
                super::app_id::app_id_via_helper(std::path::Path::new(path))?,
            );
        }
        if !users.contains_key(sid) {
            let (descriptor, size) = sddl_for_sid(sid)?;
            let bytes = if descriptor.0.is_null() || size == 0 || size > 65536 {
                None
            } else {
                // SAFETY: sddl_for_sid returns a LocalAlloc-owned descriptor
                // with exactly size bytes, copied before LocalFree below.
                Some(
                    unsafe { std::slice::from_raw_parts(descriptor.0.cast::<u8>(), size as usize) }
                        .to_vec(),
                )
            };
            free_sd_if_owned(descriptor);
            let Some(bytes) = bytes else {
                return Ok(false);
            };
            users.insert(sid, bytes);
        }
        let (Some(app), Some(user)) = (apps.get(path), users.get(sid)) else {
            return Ok(false);
        };
        let key = filter_id_to_guid(spec.id);
        let mut row: *mut FWPM_FILTER0 = std::ptr::null_mut();
        // SAFETY: the session and key are valid; row is an output pointer
        // released with FwpmFreeMemory0 after inspecting it.
        let code = unsafe { FwpmFilterGetByKey0(token_to_handle(token), &key, &mut row) };
        if code != 0 {
            if code == FWP_E_FILTER_NOT_FOUND {
                return Ok(false);
            }
            return Err(PlatformError::Win32 {
                operation: "FwpmFilterGetByKey0",
                code,
                message: format!("Win32 error 0x{code:08X}"),
            });
        }
        if row.is_null() {
            return Ok(false);
        }
        // SAFETY: the successful call returned a live FWPM_FILTER0. All
        // pointers within it remain valid until the matching free below.
        let matches = unsafe { app_guard_row_matches(&*row, spec, app, user) };
        let mut allocation: *mut c_void = row.cast();
        // SAFETY: this allocation came from FwpmFilterGetByKey0.
        unsafe { FwpmFreeMemory0(&mut allocation) };
        if !matches {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The caller keeps the WFP allocation live while this examines its pointers.
unsafe fn app_guard_row_matches(
    row: &FWPM_FILTER0,
    spec: &WfpFilterSpec,
    app: &[u8],
    user: &[u8],
) -> bool {
    let layer = match spec.layer {
        WfpLayerKey::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpLayerKey::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        _ => return false,
    };
    let (action, flags) = match spec.action {
        WfpAction::Permit => (FWP_ACTION_PERMIT, FWPM_FILTER_FLAGS(0)),
        WfpAction::Block => (FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT),
    };
    if row.filterKey != filter_id_to_guid(spec.id)
        || row.layerKey != layer
        || row.subLayerKey != NRR_SUBLAYER_GUID
        || row.action.r#type != action
        || row.flags != flags
        || row.weight.r#type != FWP_UINT64
    {
        return false;
    }
    // SAFETY: FWP_UINT64 selects the WFP-owned uint64 pointer.
    let weight = unsafe { row.weight.Anonymous.uint64 };
    !weight.is_null()
        // SAFETY: the pointer belongs to the live WFP row.
        && unsafe { *weight } == spec.weight
        && app_pair_conditions_match(row, app, user, spec.local_interface_luid)
}

fn decode_conditions(row: &FWPM_FILTER0) -> DecodedConditions {
    let mut out = DecodedConditions::default();
    if row.numFilterConditions == 0 || row.filterCondition.is_null() {
        return out;
    }
    // SAFETY: `numFilterConditions` and `filterCondition` are paired;
    // Win32 guarantees `numFilterConditions` valid rows after the base.
    let slice = unsafe {
        std::slice::from_raw_parts(
            row.filterCondition as *const FWPM_FILTER_CONDITION0,
            row.numFilterConditions as usize,
        )
    };
    // The local and forwarding layers use different address/interface keys.
    // Only the key we would have emitted for this layer is representable.
    let forwarding =
        row.layerKey == FWPM_LAYER_IPFORWARD_V4 || row.layerKey == FWPM_LAYER_IPFORWARD_V6;
    let address_key = if forwarding {
        FWPM_CONDITION_IP_DESTINATION_ADDRESS
    } else {
        FWPM_CONDITION_IP_REMOTE_ADDRESS
    };
    let interface_key = if forwarding {
        FWPM_CONDITION_IP_FORWARD_INTERFACE
    } else {
        FWPM_CONDITION_IP_LOCAL_INTERFACE
    };
    for cond in slice {
        if cond.matchType != FWP_MATCH_EQUAL {
            continue;
        }
        if cond.fieldKey == address_key && cond.conditionValue.r#type == FWP_UINT32 {
            // SAFETY: `r#type == FWP_UINT32` selects the `uint32: u32`
            // arm.
            let host_order = unsafe { cond.conditionValue.Anonymous.uint32 };
            out.v4_hosts.push(Ipv4Addr::from(host_order));
        } else if cond.fieldKey == address_key && cond.conditionValue.r#type == FWP_V4_ADDR_MASK {
            // Same field key as the exact-host arm above, distinguished by
            // value type. SAFETY: `r#type == FWP_V4_ADDR_MASK` selects the
            // `v4AddrMask: *mut FWP_V4_ADDR_AND_MASK` arm; Win32-owned,
            // valid while `row` is.
            let p = unsafe { cond.conditionValue.Anonymous.v4AddrMask };
            if !p.is_null() {
                // SAFETY: pointer valid per above.
                let am = unsafe { *p };
                let prefix = mask_to_prefix(am.mask);
                if prefix_to_mask(prefix) != am.mask {
                    continue;
                }
                let sub = (Ipv4Addr::from(am.addr), prefix);
                out.remote_subnet = Some(sub);
                if out.subnets.len() < crate::types::MAX_REMOTE_SUBNETS {
                    out.subnets.push((IpAddr::V4(sub.0), sub.1));
                }
            }
        } else if cond.fieldKey == address_key && cond.conditionValue.r#type == FWP_V6_ADDR_MASK {
            // IPv6 twin of the subnet arm above (catch-all kill-switch). SAFETY:
            // `r#type == FWP_V6_ADDR_MASK` selects the
            // `v6AddrMask: *mut FWP_V6_ADDR_AND_MASK` arm; Win32-owned, valid
            // while `row` is.
            let p = unsafe { cond.conditionValue.Anonymous.v6AddrMask };
            if !p.is_null() {
                // SAFETY: pointer valid per above.
                let am = unsafe { *p };
                if am.prefixLength > 128 {
                    continue;
                }
                if am.prefixLength == 128 {
                    out.v6_hosts.push(Ipv6Addr::from(am.addr));
                } else {
                    out.remote_subnet_v6 = Some((Ipv6Addr::from(am.addr), am.prefixLength));
                    if out.subnets.len() < crate::types::MAX_REMOTE_SUBNETS {
                        out.subnets
                            .push((IpAddr::V6(Ipv6Addr::from(am.addr)), am.prefixLength));
                    }
                }
            }
        } else if cond.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT
            && cond.conditionValue.r#type == FWP_UINT16
        {
            // SAFETY: `r#type == FWP_UINT16` selects the `uint16: u16`
            // arm.
            out.remote_port = Some(unsafe { cond.conditionValue.Anonymous.uint16 });
        } else if cond.fieldKey == interface_key && cond.conditionValue.r#type == FWP_UINT64 {
            // SAFETY: `r#type == FWP_UINT64` selects the `uint64: *mut u64`
            // arm; the pointer is Win32-owned and valid while `row` is.
            let p = unsafe { cond.conditionValue.Anonymous.uint64 };
            if !p.is_null() {
                // SAFETY: pointer valid per above.
                out.local_interface_luid = Some(unsafe { *p });
            }
        } else if cond.fieldKey == FWPM_CONDITION_IP_PROTOCOL
            && cond.conditionValue.r#type == FWP_UINT8
        {
            // SAFETY: `r#type == FWP_UINT8` selects the `uint8: u8` arm.
            out.ip_protocol = Some(unsafe { cond.conditionValue.Anonymous.uint8 });
        } else if cond.fieldKey == FWPM_CONDITION_ALE_USER_ID
            && cond.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
        {
            // SAFETY: `r#type == FWP_SECURITY_DESCRIPTOR_TYPE` selects the
            // `sd: *mut FWP_BYTE_BLOB` arm; Win32-owned, valid while `row` is.
            let blob = unsafe { cond.conditionValue.Anonymous.sd };
            if !blob.is_null() {
                // SAFETY: pointer valid per above.
                let blob = unsafe { *blob };
                if !blob.data.is_null() && blob.size <= 65536 {
                    // SAFETY: `data` holds `size` bytes for as long as `row`.
                    let sd = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
                    out.user_sid = principal_of_user_condition(sd);
                }
            }
        }
    }
    out
}

/// What a filter's user condition names, as [`WfpFilterSpec::user_sid`] spells
/// it: the SID of a one-ACE descriptor, or [`SERVICE_ACCOUNTS_PRINCIPAL`] for
/// exactly the descriptor [`sddl_for_service_accounts`] writes. Reconcile
/// deletes by this, so a multi-ACE filter must read back as its owner or it
/// would outlive every cleanup.
fn principal_of_user_condition(sd: &[u8]) -> Option<String> {
    let sids = sids_of_user_condition(sd)?;
    match sids.as_slice() {
        [one] => Some(one.clone()),
        _ => {
            let mut have: Vec<&str> = sids.iter().map(String::as_str).collect();
            let mut want: Vec<&str> = SERVICE_ACCOUNT_SIDS.to_vec();
            have.sort_unstable();
            want.sort_unstable();
            (have == want).then(|| SERVICE_ACCOUNTS_PRINCIPAL.to_string())
        }
    }
}

/// The SID of the single allow-ACE in a self-relative security descriptor —
/// the shape [`sddl_for_sid`] writes. Any other shape names nobody.
#[cfg(test)]
fn sid_of_user_condition(sd: &[u8]) -> Option<String> {
    match sids_of_user_condition(sd)?.as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    }
}

/// The SIDs of every allow-ACE in a self-relative security descriptor. Parsed
/// from the bytes rather than through SDDL, which prints some account SIDs as
/// aliases. A descriptor holding anything but allow-ACEs is not one we wrote,
/// so it names nobody.
fn sids_of_user_condition(sd: &[u8]) -> Option<Vec<String>> {
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_SELF_RELATIVE: u16 = 0x8000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    let u16_at = |at: usize| Some(u16::from_le_bytes(sd.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(sd.get(at..at + 4)?.try_into().ok()?));

    let control = u16_at(2)?;
    if control & SE_SELF_RELATIVE == 0 || control & SE_DACL_PRESENT == 0 {
        return None;
    }
    // Header: revision, sbz1, control, then owner/group/sacl/dacl offsets.
    let acl = usize::try_from(u32_at(16)?).ok()?;
    // ACL header: revision, sbz1, size, ace count, sbz2.
    let count = if acl == 0 { 0 } else { u16_at(acl + 4)? };
    if count == 0 {
        return None;
    }
    let mut sids = Vec::with_capacity(usize::from(count));
    let mut ace = acl + 8;
    for _ in 0..count {
        if *sd.get(ace)? != ACCESS_ALLOWED_ACE_TYPE {
            return None;
        }
        // ACE: type, flags, size, access mask, then the SID.
        let ace_size = usize::from(u16_at(ace + 2)?);
        if ace_size < 8 {
            return None;
        }
        let ace_end = ace + ace_size;
        sids.push(format_sid(sd.get(ace + 8..ace_end)?)?);
        ace = ace_end;
    }
    Some(sids)
}

/// `S-R-I-S…` from a binary SID: the authority is big-endian, and printed in
/// hex when it does not fit 32 bits, as `ConvertSidToStringSidW` does.
fn format_sid(sid: &[u8]) -> Option<String> {
    use std::fmt::Write;
    let (&revision, rest) = sid.split_first()?;
    let (&count, rest) = rest.split_first()?;
    if revision != 1 {
        return None;
    }
    let authority = rest
        .get(..6)?
        .iter()
        .fold(0u64, |acc, b| acc << 8 | u64::from(*b));
    let subs = rest.get(6..6 + 4 * usize::from(count))?;
    let mut out = if authority >> 32 == 0 {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012X}")
    };
    for sub in subs.chunks_exact(4) {
        let _ = write!(out, "-{}", u32::from_le_bytes(sub.try_into().ok()?));
    }
    Some(out)
}

/// Inverse of [`prefix_to_mask`]: count the leading one-bits of a
/// host-byte-order IPv4 mask. Non-contiguous masks (never emitted by us)
/// fall back to the popcount, which is still a sane prefix length.
fn mask_to_prefix(mask: u32) -> u8 {
    mask.count_ones() as u8
}

// ── Conditions builders ─────────────────────────────────────────────────────

fn condition_remote_ip_v4(addr: Ipv4Addr) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            // Win32 contract for V4 conditions: host byte order, not network.
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: u32::from(addr),
            },
        },
    }
}

fn condition_remote_port(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

fn condition_app_id(blob: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                byteBlob: blob as *mut FWP_BYTE_BLOB,
            },
        },
    }
}

fn condition_user_id(blob: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_USER_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                sd: blob as *mut FWP_BYTE_BLOB,
            },
        },
    }
}

/// Match the connection's egress local interface by LUID (kill-switch).
///
/// `FWPM_CONDITION_IP_LOCAL_INTERFACE` is available at the
/// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` layer: at connect time the OS has
/// already done the route lookup, so the local interface the flow would
/// leave on is known. The value type is `FWP_UINT64` — and, exactly
/// like a filter's weight, the union carries a *pointer* to the `u64`,
/// not the value inline. `luid` therefore points at a caller-owned
/// `u64` that must outlive the `FwpmFilterAdd0` call.
fn condition_local_interface(luid: &mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint64: luid as *mut u64,
            },
        },
    }
}

/// Convert a CIDR prefix length (0–32) to a host-byte-order IPv4 mask.
/// `0 → 0.0.0.0`, `8 → 255.0.0.0`, `32 → 255.255.255.255`. Values above
/// 32 are clamped to a full mask (defensive — the codegen never emits them).
fn prefix_to_mask(prefix_len: u8) -> u32 {
    match prefix_len {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - p),
    }
}

/// Match a remote IPv4 **subnet** (catch-all kill-switch). Same field key as the exact-host condition
/// (`FWPM_CONDITION_IP_REMOTE_ADDRESS`) but an `FWP_V4_ADDR_MASK`
/// value: WFP matches when `(remote & mask) == addr`. The value is a
/// *pointer* to a caller-owned `FWP_V4_ADDR_AND_MASK` that must outlive
/// the `FwpmFilterAdd0` call.
fn condition_remote_subnet_v4(addr_mask: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v4AddrMask: addr_mask as *mut FWP_V4_ADDR_AND_MASK,
            },
        },
    }
}

/// IPv6 catch-all kill-switch (Free's only IPv6 handling) — match a remote
/// IPv6 **subnet**. The IPv6 twin of [`condition_remote_subnet_v4`], keyed on
/// `FWPM_CONDITION_IP_REMOTE_ADDRESS` with an `FWP_V6_ADDR_MASK` value: WFP
/// matches when the remote address falls in `addr/prefixLength`. The value is a
/// *pointer* to a caller-owned `FWP_V6_ADDR_AND_MASK` that must outlive the
/// `FwpmFilterAdd0` call.
fn condition_remote_subnet_v6(addr_mask: &mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V6_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v6AddrMask: addr_mask as *mut FWP_V6_ADDR_AND_MASK,
            },
        },
    }
}

// ── SDDL helpers ────────────────────────────────────────────────────────────

/// Release a security-descriptor handle produced by [`sddl_for_sid`].
/// No-op when the handle is null (e.g. when the caller's filter spec
/// had `user_sid = None`).
fn free_sd_if_owned(psd: PSECURITY_DESCRIPTOR) {
    if psd.0.is_null() {
        return;
    }
    // SAFETY: `psd.0` was produced by
    // `ConvertStringSecurityDescriptorToSecurityDescriptorW`, which
    // documents `LocalAlloc` as the allocator and `LocalFree` as the
    // matching deallocator. After this call the pointer is dangling;
    // callers must not reuse it.
    let _ = unsafe { LocalFree(HLOCAL(psd.0)) };
}

/// Convert a string SID like `"S-1-5-21-..."` into a Win32-allocated
/// `PSECURITY_DESCRIPTOR` whose DACL grants `Custom Control` (`CC`) to
/// the SID. Returns the descriptor handle and its byte size; the
/// caller MUST eventually call [`LocalFree`] on the handle.
///
/// The SDDL pattern `"D:(A;;CC;;;<sid>)"` is the canonical form for
/// `FWPM_CONDITION_ALE_USER_ID`: WFP evaluates the DACL against the
/// connection's user token; a matching ACE means "this filter applies".
fn sddl_for_sid(sid: &str) -> Result<(PSECURITY_DESCRIPTOR, u32), PlatformError> {
    // Reject obviously malformed SIDs early so we don't pay the FFI
    // cost on input we can spot is wrong. `ConvertStringSecurityDescriptor…`
    // will catch the rest with `ERROR_INVALID_SID`.
    if !sid.starts_with("S-") {
        return Err(PlatformError::Win32 {
            operation: SDDL_OP,
            code: 0x57, // ERROR_INVALID_PARAMETER
            message: format!("SID does not start with `S-`: {sid:?}"),
        });
    }

    descriptor_from_sddl(&format!("D:(A;;CC;;;{sid})"), sid)
}

/// The descriptor for [`SERVICE_ACCOUNTS_PRINCIPAL`]: one allow-ACE per
/// [`SERVICE_ACCOUNT_SIDS`] entry. WFP access-checks it against the whole
/// process token, groups included, so the SERVICE group ACE reaches every
/// SCM-started process whatever account it runs as.
fn sddl_for_service_accounts() -> Result<(PSECURITY_DESCRIPTOR, u32), PlatformError> {
    let aces: String = SERVICE_ACCOUNT_SIDS
        .iter()
        .map(|sid| format!("(A;;CC;;;{sid})"))
        .collect();
    descriptor_from_sddl(&format!("D:{aces}"), SERVICE_ACCOUNTS_PRINCIPAL)
}

/// `sddl` as a Win32-allocated self-relative descriptor; `subject` names it in
/// errors. The caller MUST release the handle with [`LocalFree`].
fn descriptor_from_sddl(
    sddl: &str,
    subject: &str,
) -> Result<(PSECURITY_DESCRIPTOR, u32), PlatformError> {
    let mut sddl_w: Vec<u16> = sddl.encode_utf16().chain([0]).collect();

    let mut psd: PSECURITY_DESCRIPTOR = PSECURITY_DESCRIPTOR::default();
    let mut size: u32 = 0;

    // SAFETY: `sddl_w` is a valid null-terminated UTF-16 string;
    // `PCWSTR` borrows the pointer for the call. `psd`/`size` are
    // output slots Win32 writes on success. On failure both stay
    // unmodified and we don't free anything.
    let r = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_mut_ptr()),
            SDDL_REVISION_1,
            &mut psd,
            Some(&mut size),
        )
    };
    if let Err(e) = r {
        return Err(PlatformError::Win32 {
            operation: SDDL_OP,
            code: e.code().0 as u32,
            message: format!("SDDL conversion failed for {subject:?}: {e}"),
        });
    }
    if psd.0.is_null() {
        return Err(PlatformError::Win32 {
            operation: SDDL_OP,
            code: 0,
            message: format!("null SD returned for {subject:?}"),
        });
    }
    Ok((psd, size))
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_enumeration_rejects_excess_rows_across_layers() {
        let mut budget = CompleteEnumerationBudget::new();
        assert!(budget.charge_page_at(64, Duration::ZERO).is_ok());
        assert!(budget
            .charge_page_at(MAX_COMPLETE_ENUM_ROWS, Duration::ZERO)
            .is_err());
    }

    #[test]
    fn complete_enumeration_rejects_a_page_after_its_time_budget() {
        let mut budget = CompleteEnumerationBudget::new();
        assert!(budget.charge_page_at(0, COMPLETE_ENUM_BUDGET).is_err());
    }

    #[test]
    fn a_non_equality_address_condition_never_reports_positive_host_coverage() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_NOT_EQUAL;

        let host = Ipv4Addr::new(192, 0, 2, 1);
        let mut condition = condition_remote_ip_v4(host);
        let mut weight = 1u64;
        let mut row = FWPM_FILTER0 {
            filterKey: filter_id_to_guid(WfpFilterId::from_raw(1)),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: NRR_SUBLAYER_GUID,
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..FWPM_ACTION0::default()
            },
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: 1,
            filterCondition: &mut condition,
            ..FWPM_FILTER0::default()
        };
        let complete = decode_filter_row(&row).expect("owned filter");
        assert!(complete.address_projection_complete);
        assert!(complete.covers_v4(host));

        let effective = row.effectiveWeight;
        let mut wrong_weight = weight + 1;
        row.effectiveWeight.Anonymous.uint64 = &mut wrong_weight;
        let unverified = decode_filter_row(&row).expect("row remains visible for cleanup");
        assert!(!unverified.address_projection_complete);
        row.effectiveWeight = FWP_VALUE0::default();
        let missing = decode_filter_row(&row).expect("missing weight still permits cleanup");
        assert!(!missing.address_projection_complete);
        row.effectiveWeight = effective;

        condition.matchType = FWP_MATCH_NOT_EQUAL;
        row.filterCondition = &mut condition;
        let record = decode_filter_row(&row).expect("owned filter remains visible for cleanup");
        assert!(!record.address_projection_complete);
        assert!(
            !record.covers_v4(host),
            "a NOT_EQUAL condition cannot be observed as an exact-host block"
        );
    }

    #[test]
    fn an_unrepresented_app_condition_never_confirms_address_projection() {
        let host = Ipv4Addr::new(192, 0, 2, 1);
        let mut app_bytes = [1u8, 2, 3];
        let mut app = FWP_BYTE_BLOB {
            size: app_bytes.len() as u32,
            data: app_bytes.as_mut_ptr(),
        };
        let mut conditions = [condition_remote_ip_v4(host), condition_app_id(&mut app)];
        let mut weight = 1u64;
        let row = FWPM_FILTER0 {
            filterKey: filter_id_to_guid(WfpFilterId::from_raw(2)),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: NRR_SUBLAYER_GUID,
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                ..FWPM_ACTION0::default()
            },
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..FWPM_FILTER0::default()
        };
        let record = decode_filter_row(&row).expect("owned filter remains visible for cleanup");
        assert!(record.covers_v4(host));
        assert!(!record.address_projection_complete);
    }

    #[test]
    fn app_pair_readback_requires_exact_app_user_and_interface_conditions() {
        let app_bytes = [1u8, 2, 3];
        let user_bytes = [4u8, 5, 6];
        let mut app = FWP_BYTE_BLOB {
            size: 3,
            data: app_bytes.as_ptr() as *mut u8,
        };
        let mut user = FWP_BYTE_BLOB {
            size: 3,
            data: user_bytes.as_ptr() as *mut u8,
        };
        let mut interface = 17u64;
        let mut conditions = [
            condition_app_id(&mut app),
            condition_user_id(&mut user),
            condition_local_interface(&mut interface),
        ];
        // SAFETY: zero is the documented empty FWPM_FILTER0 sentinel, as in add_filter.
        let mut row: FWPM_FILTER0 = unsafe { MaybeUninit::zeroed().assume_init() };
        row.numFilterConditions = conditions.len() as u32;
        row.filterCondition = conditions.as_mut_ptr();
        assert!(app_pair_conditions_match(
            &row,
            &app_bytes,
            &user_bytes,
            Some(17)
        ));
        assert!(!app_pair_conditions_match(
            &row,
            &[1, 2, 9],
            &user_bytes,
            Some(17)
        ));
        assert!(!app_pair_conditions_match(
            &row,
            &app_bytes,
            &[4, 5, 9],
            Some(17)
        ));
        assert!(!app_pair_conditions_match(
            &row,
            &app_bytes,
            &user_bytes,
            Some(18)
        ));
        row.numFilterConditions -= 1;
        assert!(!app_pair_conditions_match(
            &row,
            &app_bytes,
            &user_bytes,
            Some(17)
        ));
    }

    use super::super::wfp_engine::{engine_close, engine_open};
    use super::super::wfp_transaction::{transaction_abort, transaction_begin, transaction_commit};
    use crate::types::{WfpAction, WfpLayerKey};

    #[test]
    #[ignore = "requires WFP engine read access on Windows"]
    fn complete_enumeration_reads_all_live_layers_without_changes() {
        enumerate_our_filters_complete().expect("read every configured WFP layer");
    }
    /// The emergency reset deletes filters by this prefix and sub-layer with no
    /// binary to ask; a drift would leave every filter of ours in place.
    #[test]
    fn the_emergency_script_recognises_our_filters_by_the_same_keys() {
        let lib = include_str!("../../../../../scripts/lib/service-paths.ps1");
        let prefix = format!(
            "'{NRR_FILTER_KEY_DATA1:08x}-{NRR_FILTER_KEY_DATA2:04x}-{NRR_FILTER_KEY_DATA3:04x}-'"
        );
        let g = NRR_SUBLAYER_GUID;
        let d = g.data4;
        let sublayer = format!(
            "'{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}'",
            g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        );
        assert!(
            lib.contains(&prefix),
            "service-paths.ps1 must carry {prefix}"
        );
        assert!(
            lib.contains(&sublayer),
            "service-paths.ps1 must carry {sublayer}"
        );
        // The boot guard is outside our sub-layer and survives a BFE restart:
        // without its keys the reset leaves signed-in people blocked.
        for id in BOOT_GUARD_IDS {
            let g = filter_id_to_guid(id);
            let d = g.data4;
            let key = format!(
                "'{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}'",
                g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
            );
            assert!(lib.contains(&key), "service-paths.ps1 must carry {key}");
        }
    }

    #[test]
    fn id_to_guid_is_deterministic() {
        let a = filter_id_to_guid(WfpFilterId {
            raw: 0x1234_5678_9ABC_DEF0,
        });
        let b = filter_id_to_guid(WfpFilterId {
            raw: 0x1234_5678_9ABC_DEF0,
        });
        assert_eq!(a, b);
    }

    #[test]
    fn id_guid_roundtrip_preserves_raw() {
        let original = WfpFilterId {
            raw: 0xCAFE_BABE_DEAD_BEEF,
        };
        let g = filter_id_to_guid(original);
        let decoded = filter_id_from_guid(&g).expect("our signature must match");
        assert_eq!(decoded, original);
    }

    #[test]
    fn id_from_guid_rejects_foreign_namespace() {
        // A random GUID that does not carry our (data1, data2, data3)
        // signature must return `None`.
        let foreign = GUID {
            data1: 0xAAAA_BBBB,
            data2: 0xCCCC,
            data3: 0xDDDD,
            data4: [0; 8],
        };
        assert!(filter_id_from_guid(&foreign).is_none());
    }

    #[test]
    fn signature_distinct_from_sublayer_and_provider() {
        // The filter-key signature must not collide with the sub-layer
        // or provider GUID — they're keyed independently in the WFP
        // engine but a collision would still be a smell.
        let g = filter_id_to_guid(WfpFilterId { raw: 0 });
        assert_ne!(g.data1, super::super::wfp_sublayer::NRR_SUBLAYER_GUID.data1);
        assert_ne!(g.data1, super::super::wfp_sublayer::NRR_PROVIDER_GUID.data1);
    }

    /// SDDL produces a non-null, non-empty SD blob for a syntactically
    /// valid SID. We use the well-known "Everyone" SID (`S-1-1-0`) to
    /// avoid taking a dependency on the build agent's local accounts.
    #[test]
    fn sddl_for_well_known_sid_returns_non_empty_blob() {
        let (psd, size) = sddl_for_sid("S-1-1-0").expect("Everyone SID must convert");
        assert!(!psd.0.is_null(), "SD pointer must be non-null on success");
        assert!(size > 0, "SD size must be non-zero on success");
        // SAFETY: psd is Win32-allocated; LocalFree matches LocalAlloc.
        let _ = unsafe { LocalFree(HLOCAL(psd.0)) };
    }

    #[test]
    fn sddl_rejects_obviously_malformed_sid() {
        let err = sddl_for_sid("not-a-sid").expect_err("non-`S-` input must fail");
        match err {
            PlatformError::Win32 { code, .. } => {
                assert_eq!(code, 0x57, "expected ERROR_INVALID_PARAMETER prefilter");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn prefix_mask_round_trip_for_common_lengths() {
        for (len, mask) in [
            (0u8, 0u32),
            (8, 0xFF00_0000),
            (16, 0xFFFF_0000),
            (24, 0xFFFF_FF00),
            (32, 0xFFFF_FFFF),
        ] {
            assert_eq!(prefix_to_mask(len), mask, "prefix {len} → mask");
            assert_eq!(mask_to_prefix(mask), len, "mask {mask:#010x} → prefix");
        }
        // Clamp: >32 is treated as a full mask.
        assert_eq!(prefix_to_mask(40), u32::MAX);
    }

    /// The remote-subnet condition (catch-all kill-switch)
    /// must carry an `FWP_V4_ADDR_AND_MASK` by pointer, on the same field
    /// key as the exact-host condition but with the mask value type. No
    /// admin needed — only builds the condition struct.
    #[test]
    fn remote_subnet_condition_encodes_addr_and_mask_by_pointer() {
        // 169.254.0.0/16
        let mut am = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(Ipv4Addr::new(169, 254, 0, 0)),
            mask: prefix_to_mask(16),
        };
        let cond = condition_remote_subnet_v4(&mut am);
        assert_eq!(cond.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS);
        assert_eq!(cond.matchType, FWP_MATCH_EQUAL);
        assert_eq!(cond.conditionValue.r#type, FWP_V4_ADDR_MASK);
        // SAFETY: we built this with the FWP_V4_ADDR_MASK arm; pointer
        // references our stack `am`.
        let p = unsafe { cond.conditionValue.Anonymous.v4AddrMask };
        assert!(!p.is_null());
        let read = unsafe { *p };
        assert_eq!(read.addr, u32::from(Ipv4Addr::new(169, 254, 0, 0)));
        assert_eq!(read.mask, 0xFFFF_0000);
    }

    /// The egress-interface condition (kill-switch)
    /// must carry the LUID as a pointer-backed `FWP_UINT64`, mirroring
    /// how a filter's weight is encoded. No admin needed — this only
    /// builds the condition struct, it does not touch the engine.
    #[test]
    fn local_interface_condition_encodes_luid_as_pointer_backed_uint64() {
        let mut luid: u64 = 0x0011_2233_4455_6677;
        let cond = condition_local_interface(&mut luid);
        assert_eq!(cond.fieldKey, FWPM_CONDITION_IP_LOCAL_INTERFACE);
        assert_eq!(cond.matchType, FWP_MATCH_EQUAL);
        assert_eq!(cond.conditionValue.r#type, FWP_UINT64);
        // SAFETY: we just constructed this with the FWP_UINT64 arm; the
        // pointer references our stack `luid`, valid for this scope.
        let p = unsafe { cond.conditionValue.Anonymous.uint64 };
        assert!(!p.is_null(), "uint64 arm must carry a non-null pointer");
        assert_eq!(unsafe { *p }, 0x0011_2233_4455_6677);
    }

    fn sample_spec() -> WfpFilterSpec {
        WfpFilterSpec {
            layer: WfpLayerKey::AleAuthConnectV4,
            action: WfpAction::Block,
            remote_ip: Some(Ipv4Addr::new(203, 0, 113, 17)),
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: Some(8443),
            weight: 0x0010_0000,
            id: WfpFilterId {
                raw: 0xA5A5_5A5A_F00D_BABE,
            },
            user_sid: None,
            app_pattern: None,
            local_interface_luid: None,
            remote_subnet: None,
            remote_subnet_v6: None,
            ip_protocol: None,
            remote_subnet_set: Vec::new(),
        }
    }

    /// The IPv6 remote-subnet condition (catch-all kill-switch) must carry an
    /// `FWP_V6_ADDR_AND_MASK` by pointer on the `FWPM_CONDITION_IP_REMOTE_ADDRESS`
    /// field with the `FWP_V6_ADDR_MASK` value type. No admin needed — only
    /// builds the condition struct.
    #[test]
    fn remote_subnet_v6_condition_encodes_addr_and_prefix_by_pointer() {
        // fe80::/10
        let net = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);
        let mut am = FWP_V6_ADDR_AND_MASK {
            addr: net.octets(),
            prefixLength: 10,
        };
        let cond = condition_remote_subnet_v6(&mut am);
        assert_eq!(cond.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS);
        assert_eq!(cond.matchType, FWP_MATCH_EQUAL);
        assert_eq!(cond.conditionValue.r#type, FWP_V6_ADDR_MASK);
        // SAFETY: we built this with the FWP_V6_ADDR_MASK arm; the pointer
        // references our stack `am`.
        let p = unsafe { cond.conditionValue.Anonymous.v6AddrMask };
        assert!(!p.is_null());
        let read = unsafe { *p };
        assert_eq!(Ipv6Addr::from(read.addr), net);
        assert_eq!(read.prefixLength, 10);
    }

    /// A boot guard nobody can find is a block nobody removes: the first pass
    /// and every teardown find our filters by this namespace.
    #[test]
    fn the_boot_guard_is_a_filter_of_ours() {
        for id in BOOT_GUARD_IDS {
            assert_eq!(filter_id_from_guid(&filter_id_to_guid(id)), Some(id));
        }
        assert_ne!(BOOT_GUARD_IDS[0], BOOT_GUARD_IDS[1]);
    }

    /// The block a reboot leaves is found by the same enumerate the first pass
    /// and the teardown use, as a block on signed-in people, and goes with a
    /// delete by id. Requires admin. Committed persistent filters would outlive
    /// a failed run, so the transaction is aborted.
    #[test]
    #[ignore = "requires admin: FwpmFilterAdd0 needs elevation"]
    fn the_boot_guard_is_found_and_removed_like_any_filter_of_ours() {
        let token = engine_open().expect("FwpmEngineOpen0");
        transaction_begin(&token).expect("FwpmTransactionBegin0");
        add_boot_guard(&token).expect("add_boot_guard");
        let listed = enumerate_our_filters(&token).expect("enumerate_our_filters");
        for (id, layer) in [
            (BOOT_GUARD_IDS[0], WfpLayerKey::AleAuthConnectV4),
            (BOOT_GUARD_IDS[1], WfpLayerKey::AleAuthConnectV6),
        ] {
            let found = listed.iter().find(|r| r.id == id).expect("listed");
            assert_eq!(found.layer, layer);
            assert_eq!(found.action, WfpAction::Block);
            assert_eq!(found.user_sid.as_deref(), Some("S-1-5-4"));
            delete_filter(&token, id).expect("delete_filter");
        }
        transaction_abort(&token);
        engine_close(token).expect("FwpmEngineClose0");
    }

    /// Smoke test: add → enumerate → delete round-trip. **Requires
    /// administrator privileges** — `FwpmTransactionBegin0` and
    /// `FwpmFilterAdd0` both demand an elevated token.
    #[test]
    #[ignore = "requires admin: FwpmTransactionBegin0/FwpmFilterAdd0 return ERROR_ACCESS_DENIED for non-elevated processes"]
    fn add_enumerate_delete_round_trip_on_windows() {
        let token = engine_open().expect("FwpmEngineOpen0");
        transaction_begin(&token).expect("FwpmTransactionBegin0");

        let spec = sample_spec();
        let id = add_filter(&token, &spec).expect("add_filter");
        assert_eq!(id, spec.id);

        let listed = enumerate_our_filters(&token).expect("enumerate_our_filters");
        let found = listed.iter().find(|r| r.id == spec.id).cloned();
        assert!(found.is_some(), "filter must appear in enumeration");
        let found = found.unwrap();
        assert_eq!(found.layer, WfpLayerKey::AleAuthConnectV4);
        assert_eq!(found.action, WfpAction::Block);
        assert_eq!(found.remote_ip, spec.remote_ip);
        assert_eq!(found.remote_port, spec.remote_port);
        assert_eq!(found.weight, spec.weight);

        delete_filter(&token, spec.id).expect("delete_filter");
        let listed_after = enumerate_our_filters(&token).expect("enumerate after delete");
        assert!(
            listed_after.iter().all(|r| r.id != spec.id),
            "filter must be gone after delete"
        );

        transaction_commit(&token).expect("FwpmTransactionCommit0");
        engine_close(token).expect("FwpmEngineClose0");
    }

    /// Smoke test: add a filter carrying a `local_interface_luid`
    /// (kill-switch) and assert the LUID round-trips
    /// through enumeration. Requires admin. LUID `1` is the loopback
    /// pseudo-interface on every Windows host, so the value is valid
    /// without depending on the agent's live adapters.
    #[test]
    #[ignore = "requires admin: FwpmFilterAdd0 needs elevation"]
    fn add_filter_with_local_interface_luid_round_trips_on_windows() {
        let token = engine_open().expect("FwpmEngineOpen0");
        transaction_begin(&token).expect("FwpmTransactionBegin0");

        let mut spec = sample_spec();
        spec.id = WfpFilterId {
            raw: 0xA5A5_5A5A_F00D_BAC1,
        };
        spec.local_interface_luid = Some(1);

        let id = add_filter(&token, &spec).expect("add_filter with local_interface_luid");
        assert_eq!(id, spec.id);

        let listed = enumerate_our_filters(&token).expect("enumerate_our_filters");
        let found = listed
            .into_iter()
            .find(|r| r.id == spec.id)
            .expect("filter must appear in enumeration");
        assert_eq!(
            found.local_interface_luid,
            Some(1),
            "egress-interface LUID must round-trip through enumeration"
        );

        delete_filter(&token, spec.id).expect("delete_filter");
        transaction_commit(&token).expect("FwpmTransactionCommit0");
        engine_close(token).expect("FwpmEngineClose0");
    }

    /// The forwarding layers name the egress by their own key; a pin there
    /// must install and read back as the same LUID.
    #[test]
    #[ignore = "requires admin: FwpmFilterAdd0 needs elevation"]
    fn a_forwarding_layer_pin_round_trips_its_egress_on_windows() {
        let token = engine_open().expect("FwpmEngineOpen0");
        transaction_begin(&token).expect("FwpmTransactionBegin0");

        let mut spec = sample_spec();
        spec.id = WfpFilterId {
            raw: 0xA5A5_5A5A_F00D_BAC2,
        };
        spec.layer = WfpLayerKey::IpForwardV4;
        spec.action = WfpAction::Permit;
        spec.remote_port = None;
        spec.local_interface_luid = Some(1);
        spec.validate_layer_conditions()
            .expect("a forwarding pin is a valid spec");

        add_filter(&token, &spec).expect("add_filter at IPFORWARD with an egress");
        let found = enumerate_our_filters(&token)
            .expect("enumerate_our_filters")
            .into_iter()
            .find(|r| r.id == spec.id)
            .expect("filter must appear in enumeration");
        assert_eq!(found.local_interface_luid, Some(1));
        assert_eq!(found.remote_ip, Some(Ipv4Addr::new(203, 0, 113, 17)));

        delete_filter(&token, spec.id).expect("delete_filter");
        transaction_commit(&token).expect("FwpmTransactionCommit0");
        engine_close(token).expect("FwpmEngineClose0");
    }

    /// Smoke test: add a filter with `app_pattern = kernel32.dll`. The
    /// path must resolve via `FwpmGetAppIdFromFileName0` and the filter
    /// must install cleanly. Requires admin.
    #[test]
    #[ignore = "requires admin: FwpmFilterAdd0 needs elevation"]
    fn add_filter_with_app_pattern_uses_real_blob_on_windows() {
        let token = engine_open().expect("FwpmEngineOpen0");
        transaction_begin(&token).expect("FwpmTransactionBegin0");

        let mut spec = sample_spec();
        spec.id = WfpFilterId {
            raw: 0xA5A5_5A5A_F00D_BABF,
        };
        spec.app_pattern = Some(r"C:\Windows\System32\kernel32.dll".into());

        let res = add_filter(&token, &spec);
        // Roll back either way so we don't leave state behind on test failure paths.
        transaction_abort(&token);
        engine_close(token).expect("FwpmEngineClose0");

        res.expect("add_filter with app_pattern");
    }

    /// The descriptor `add_filter` builds names its SID back unchanged, well-known
    /// SIDs included. No admin needed.
    #[test]
    fn a_user_condition_descriptor_names_its_sid() {
        for sid in [
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-500",
            "S-1-1-0",
            "S-1-5-18",
        ] {
            let (psd, size) = sddl_for_sid(sid).expect("sddl");
            // SAFETY: `psd` points at `size` bytes Win32 allocated, freed below.
            let bytes =
                unsafe { std::slice::from_raw_parts(psd.0 as *const u8, size as usize) }.to_vec();
            free_sd_if_owned(psd);
            assert_eq!(sid_of_user_condition(&bytes).as_deref(), Some(sid));
        }
    }

    /// The service-accounts descriptor reads back as the principal it was built
    /// from, so per-principal cleanup finds it; a two-ACE descriptor that is
    /// not that set names nobody. No admin needed.
    #[test]
    fn the_service_accounts_descriptor_names_its_principal() {
        let (psd, size) = sddl_for_service_accounts().expect("sddl");
        // SAFETY: `psd` points at `size` bytes Win32 allocated, freed below.
        let bytes =
            unsafe { std::slice::from_raw_parts(psd.0 as *const u8, size as usize) }.to_vec();
        free_sd_if_owned(psd);
        assert_eq!(
            sids_of_user_condition(&bytes).map(|s| s.len()),
            Some(SERVICE_ACCOUNT_SIDS.len())
        );
        assert_eq!(
            principal_of_user_condition(&bytes).as_deref(),
            Some(SERVICE_ACCOUNTS_PRINCIPAL)
        );
        assert_eq!(sid_of_user_condition(&bytes), None);

        let (psd, size) =
            descriptor_from_sddl("D:(A;;CC;;;S-1-5-18)(A;;CC;;;S-1-5-19)", "pair").expect("sddl");
        // SAFETY: as above.
        let pair =
            unsafe { std::slice::from_raw_parts(psd.0 as *const u8, size as usize) }.to_vec();
        free_sd_if_owned(psd);
        assert_eq!(principal_of_user_condition(&pair), None);
    }

    #[test]
    fn a_descriptor_not_shaped_like_ours_names_nobody() {
        let (psd, size) = sddl_for_sid("S-1-5-21-1-2-3-1001").expect("sddl");
        // SAFETY: as above.
        let ours =
            unsafe { std::slice::from_raw_parts(psd.0 as *const u8, size as usize) }.to_vec();
        free_sd_if_owned(psd);

        assert_eq!(sid_of_user_condition(&[]), None);
        assert_eq!(
            sid_of_user_condition(&ours[..ours.len() - 1]),
            None,
            "truncated"
        );
        let mut no_dacl = ours.clone();
        no_dacl[2] &= !0x04;
        assert_eq!(sid_of_user_condition(&no_dacl), None);
        let mut deny = ours.clone();
        let acl = u32::from_le_bytes(ours[16..20].try_into().expect("4 bytes")) as usize;
        deny[acl + 8] = 1; // ACCESS_DENIED_ACE_TYPE
        assert_eq!(sid_of_user_condition(&deny), None);
    }

    /// Smoke test: add a filter with `user_sid = Everyone` so SDDL
    /// conversion runs end-to-end without depending on a real
    /// per-user SID, and read the SID back through enumeration. Requires admin.
    #[test]
    #[ignore = "requires admin: FwpmFilterAdd0 needs elevation"]
    fn add_filter_with_user_sid_uses_sddl_round_trip_on_windows() {
        let token = engine_open().expect("FwpmEngineOpen0");
        transaction_begin(&token).expect("FwpmTransactionBegin0");

        let mut spec = sample_spec();
        spec.id = WfpFilterId {
            raw: 0xA5A5_5A5A_F00D_BAC0,
        };
        spec.user_sid = Some("S-1-1-0".into()); // Everyone

        let res = add_filter(&token, &spec);
        let listed = enumerate_our_filters(&token);
        transaction_abort(&token);
        engine_close(token).expect("FwpmEngineClose0");

        res.expect("add_filter with user_sid");
        let found = listed
            .expect("enumerate_our_filters")
            .into_iter()
            .find(|r| r.id == spec.id)
            .expect("filter must appear in enumeration");
        assert_eq!(found.user_sid.as_deref(), Some("S-1-1-0"));
    }

    /// Path that doesn't exist on disk → `app_id_from_path` returns an
    /// error, which `add_filter` must surface unchanged. No admin needed
    /// because `FwpmGetAppIdFromFileName0` is read-only.
    #[test]
    fn add_filter_with_missing_app_pattern_fails_early_on_windows() {
        let token = engine_open().expect("FwpmEngineOpen0");
        // No transaction — we expect to fail before reaching the
        // privileged code path.
        let mut spec = sample_spec();
        spec.app_pattern = Some(r"C:\NetRuleRouter\does\not\exist\nrr.exe".into());

        let err = add_filter(&token, &spec).expect_err("missing path must fail");
        match err {
            PlatformError::Win32 { code, .. } => {
                assert!(
                    code == 2 || code == 3,
                    "expected ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3), got {code}"
                );
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        engine_close(token).expect("FwpmEngineClose0");
    }

    #[test]
    fn complete_enumeration_cannot_hide_an_unprojectable_owned_filter() {
        let mut row = FWPM_FILTER0 {
            filterKey: filter_id_to_guid(WfpFilterId { raw: 177 }),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ..FWPM_FILTER0::default()
        };
        assert!(decode_enumerated_filter(Some(&row), false)
            .expect("best effort")
            .is_none());
        assert!(decode_enumerated_filter(Some(&row), true).is_err());
        assert!(decode_enumerated_filter(None, true).is_err());
        row.filterKey = GUID::from_u128(0);
        assert!(decode_enumerated_filter(Some(&row), true)
            .expect("foreign row")
            .is_none());
    }
}
