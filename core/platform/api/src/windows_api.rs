//! `WfpEnginePort` — the WFP filter engine — plus the neutral `MockWindowsApi`.
//!
//! The route table and adapter half of `WindowsApiPort` lives in
//! [`crate::route_table::RouteTablePort`] instead: every OS can answer it, and
//! a Linux backend should never have to stub a filter engine just to reach it.
//! What remains below is genuinely Windows-shaped — a WFP engine handle, its
//! transactions, and filters keyed by GUID — and no other platform implements
//! it.
//!
//! Per the policy/mechanism seam, the port DEFINITION and its always-compiled
//! test double (`MockWindowsApi`, plus the deterministic `mock_luid_for_index`
//! helper) are neutral — they reference only `std` and the neutral
//! `error`/`types`/`adapters` value types — so they live in the neutral
//! `nrr-platform-api`. The Windows MECHANISM (`ProductionWindowsApi` + the
//! `production_*` Win32 FFI helpers) stays in `nrr-platform-windows` and
//! re-exports these definitions for source compatibility.
//!
//! All Win32 networking calls are accessed only through these ports. Business
//! logic in the apply layer never calls Win32 directly. This single seam makes
//! the entire apply layer unit-testable without admin rights or a live Windows
//! installation.

use std::sync::{Arc, Mutex};

use crate::route_table::RouteTablePort;
use crate::{
    error::PlatformError,
    types::{RouteEntry, WfpEngineToken, WfpFilterId, WfpFilterRecord, WfpFilterSpec},
};

// ── Traits ────────────────────────────────────────────────────────────────────

/// The WFP filter engine: a session handle, its transactions, and the filters
/// installed under our provider GUID.
///
/// Every method maps to one (or a small group of) Win32 API calls. The
/// signature uses Rust-idiomatic types; the production impl translates
/// them to Win32 structures internally with localized `unsafe { }` blocks.
pub trait WfpEnginePort: Send + Sync {
    // ── WFP engine ───────────────────────────────────────────────────────────

    /// Open the service's non-dynamic WFP engine session.
    fn wfp_engine_open(&self) -> Result<WfpEngineToken, PlatformError>;

    /// Close a WFP engine session and release the handle.
    /// Wraps `FwpmEngineClose0(handle)`.
    fn wfp_engine_close(&self, token: WfpEngineToken) -> Result<(), PlatformError>;

    /// Begin an explicit WFP transaction (read-write).
    /// Wraps `FwpmTransactionBegin0(handle, 0)`.
    fn wfp_transaction_begin(&self, token: &WfpEngineToken) -> Result<(), PlatformError>;

    /// Commit the current WFP transaction.
    /// Wraps `FwpmTransactionCommit0(handle)`.
    fn wfp_transaction_commit(&self, token: &WfpEngineToken) -> Result<(), PlatformError>;

    /// Abort the current WFP transaction. Called on `Drop` of
    /// `WfpTransactionGuard` if not already committed.
    /// Wraps `FwpmTransactionAbort0(handle)`.
    /// Best-effort during unwinding; an RPC error cannot confirm rollback.
    fn wfp_transaction_abort(&self, token: &WfpEngineToken);

    /// Add a WFP filter within the current transaction.
    /// Wraps `FwpmFilterAdd0(handle, &filter, NULL, &id)`.
    fn wfp_filter_add(
        &self,
        token: &WfpEngineToken,
        spec: &WfpFilterSpec,
    ) -> Result<WfpFilterId, PlatformError>;

    /// Delete a WFP filter by stable key.
    /// Wraps `FwpmFilterDeleteByKey0(handle, &key)`.
    fn wfp_filter_delete(
        &self,
        token: &WfpEngineToken,
        id: WfpFilterId,
    ) -> Result<(), PlatformError>;

    /// Enumerate all WFP filters registered under our provider GUID.
    /// Wraps `FwpmFilterCreateEnumHandle0` + `FwpmFilterEnum0` +
    /// `FwpmFilterDestroyEnumHandle0`.
    fn wfp_enumerate_our_filters(
        &self,
        token: &WfpEngineToken,
    ) -> Result<Vec<WfpFilterRecord>, PlatformError>;

    /// Enumerate all supported layers, failing if any layer could not be read.
    /// This does not establish how WFP will classify a particular connection.
    fn wfp_enumerate_our_filters_complete(
        &self,
        _token: &WfpEngineToken,
    ) -> Result<Vec<WfpFilterRecord>, PlatformError> {
        Err(PlatformError::NotSupported {
            reason: "complete WFP filter enumeration is unavailable",
        })
    }

    /// Read back complete app guard pairs against their expected conditions.
    /// A match is diagnostic evidence of installed filters, not a packet verdict.
    fn wfp_verify_app_guard_pairs(
        &self,
        _token: &WfpEngineToken,
        _specs: &[WfpFilterSpec],
    ) -> Result<bool, PlatformError> {
        Err(PlatformError::NotSupported {
            reason: "strict WFP app guard readback is unavailable",
        })
    }
}

/// Everything the Windows apply layer needs from the OS: the neutral route
/// table plus the WFP engine.
///
/// A convenience composition, not a third set of methods — Windows code takes
/// one handle instead of two, while neutral routing code names only
/// [`RouteTablePort`] and works off-Windows. The blanket impl means any type
/// implementing both halves is automatically a `WindowsApiPort`.
pub trait WindowsApiPort: RouteTablePort + WfpEnginePort {}

impl<T: RouteTablePort + WfpEnginePort> WindowsApiPort for T {}

// ── Mock implementation ───────────────────────────────────────────────────────

/// Deterministic mock LUID for an `IfIndex` — distinct per index and
/// always non-zero (so the kill-switch's `luid == 0` fail-open guard is
/// not tripped in mock-driven tests). Exposed so cross-crate tests can
/// assert the exact value [`MockWindowsApi::interface_luid_for_index`]
/// returns.
pub fn mock_luid_for_index(ifindex: u32) -> u64 {
    0x4C00_0000_0000_0000 | u64::from(ifindex)
}

/// Test-only mock. Call `set_*` methods to pre-configure responses.
///
/// Always compiled (not `#[cfg(test)]`) so integration tests in other
/// crates can use it.
pub struct MockWindowsApi {
    pub route_table: Mutex<Vec<RouteEntry>>,
    pub wfp_filters: Mutex<Vec<WfpFilterRecord>>,
    pub adapter_infos: Mutex<Vec<crate::adapters::AdapterInfo>>,
    /// If `Some`, all mutable calls return this error.
    pub force_error: Mutex<Option<PlatformError>>,
    /// If `Some`, only `create_ip_forward_entry` returns this error.
    ///
    /// Separate from `force_error` because the interesting route failures are
    /// asymmetric: an update deletes and then adds, and the case worth testing
    /// is the one where the delete succeeded and the add did not — the moment
    /// the destination has no route at all.
    fail_route_create: Mutex<Option<PlatformError>>,
    /// Makes the route-table READ fail with a transient error carrying this
    /// detail. Separate from `force_error`, which covers mutations: a caller
    /// that treats an unreadable table as an empty one is a distinct failure,
    /// and it needs its own switch to exercise.
    pub fail_route_table_read: Mutex<Option<String>>,
    /// Filter ids (raw) whose `wfp_filter_add` returns
    /// `FWP_E_CONDITION_NOT_FOUND` (an un-materializable filter) — for
    /// exercising the best-effort / strict apply policies selectively.
    fail_add_ids: Mutex<std::collections::HashSet<u64>>,
    /// Specific removals that fail, so replacement tests can distinguish
    /// a stale permit from a safely retained block.
    fail_delete_ids: Mutex<std::collections::HashSet<u64>>,
    /// Filter ids (raw) whose `wfp_filter_add` returns an arbitrary
    /// `PlatformError::Win32 { operation, code }` — for exercising
    /// error-classification seams (e.g. the sub-layer-stage vs
    /// duplicate-filter distinction) without a real WFP engine.
    fail_add_win32: Mutex<Option<(std::collections::HashSet<u64>, &'static str, u32)>>,
    /// The live filter ids after every add and delete, once
    /// [`Self::record_wfp_history`] is called. Per operation rather than per
    /// commit: stricter than what traffic can observe.
    wfp_history: Mutex<Option<Vec<Vec<u64>>>>,
    wfp_transactions: Mutex<std::collections::HashMap<u64, Vec<WfpFilterRecord>>>,
    fail_commit_response: Mutex<Option<bool>>,
    drop_next_abort: Mutex<bool>,
    hide_wfp_enumeration: Mutex<bool>,
    incomplete_wfp_enumeration: Mutex<bool>,
    next_wfp_enumeration_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    next_engine_token: Mutex<u64>,
    #[allow(dead_code)]
    next_filter_id: Mutex<u64>,
    /// Configurable active console-session SID, for
    /// tests of the service-driven routing gate. `None` (default) mirrors the
    /// trait default ("no console user").
    console_user_sid: Mutex<Option<String>>,
    /// Every signed-in user, when a test sets more than the console one.
    /// `None` answers with the console user alone.
    interactive_user_sids: Mutex<Option<Vec<String>>>,
}

// Test-only mock: `Mutex::lock().unwrap()` and similar are acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl MockWindowsApi {
    pub fn new() -> Self {
        Self {
            route_table: Mutex::new(Vec::new()),
            wfp_filters: Mutex::new(Vec::new()),
            adapter_infos: Mutex::new(Vec::new()),
            force_error: Mutex::new(None),
            fail_route_create: Mutex::new(None),
            fail_route_table_read: Mutex::new(None),
            fail_add_ids: Mutex::new(std::collections::HashSet::new()),
            fail_delete_ids: Mutex::new(std::collections::HashSet::new()),
            fail_add_win32: Mutex::new(None),
            wfp_history: Mutex::new(None),
            wfp_transactions: Mutex::new(std::collections::HashMap::new()),
            fail_commit_response: Mutex::new(None),
            drop_next_abort: Mutex::new(false),
            hide_wfp_enumeration: Mutex::new(false),
            incomplete_wfp_enumeration: Mutex::new(false),
            next_wfp_enumeration_hook: Mutex::new(None),
            next_engine_token: Mutex::new(1),
            next_filter_id: Mutex::new(1),
            console_user_sid: Mutex::new(None),
            interactive_user_sids: Mutex::new(None),
        }
    }

    /// Set every signed-in user `interactive_user_sids` reports, console first.
    pub fn set_interactive_user_sids(&self, sids: &[&str]) {
        *self.interactive_user_sids.lock().unwrap() =
            Some(sids.iter().map(|s| s.to_string()).collect());
    }

    /// Set the one signed-in user `interactive_user_sids` reports while no
    /// list is set.
    pub fn set_console_user_sid(&self, sid: Option<&str>) {
        *self.console_user_sid.lock().unwrap() = sid.map(|s| s.to_string());
    }

    /// Mark specific filter ids (raw) so their `wfp_filter_add` fails with
    /// `FWP_E_CONDITION_NOT_FOUND` — an un-materializable filter the apply
    /// policy decides to skip (best-effort) or abort on (strict).
    pub fn set_fail_add_unmaterializable(&self, ids: &[u64]) {
        *self.fail_add_ids.lock().unwrap() = ids.iter().copied().collect();
    }

    /// Refuse removal of these IDs while leaving additions and other
    /// principals' filters usable. An empty list restores normal removal.
    pub fn set_fail_delete(&self, ids: &[u64]) {
        *self.fail_delete_ids.lock().unwrap() = ids.iter().copied().collect();
    }

    /// Lose the next commit response after either publishing or rolling back.
    pub fn lose_next_commit_response(&self, committed: bool) {
        *self.fail_commit_response.lock().unwrap() = Some(committed);
    }

    /// Leave the transaction open as if the next abort request never arrived.
    pub fn drop_next_wfp_abort_request(&self) {
        *self.drop_next_abort.lock().unwrap() = true;
    }

    /// Model enumeration that omits filters even though key deletion works.
    pub fn hide_wfp_enumeration(&self, hide: bool) {
        *self.hide_wfp_enumeration.lock().unwrap() = hide;
    }

    /// Simulate a layer that could not be enumerated while other rows remain
    /// available to best-effort cleanup.
    pub fn set_incomplete_wfp_enumeration(&self, incomplete: bool) {
        *self.incomplete_wfp_enumeration.lock().unwrap() = incomplete;
    }

    /// Coordinate a bounded race at the next enumeration's engine boundary.
    pub fn on_next_wfp_enumeration(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.next_wfp_enumeration_hook.lock().unwrap() = Some(hook);
    }

    /// Mark specific filter ids (raw) so their `wfp_filter_add` fails with an
    /// arbitrary `PlatformError::Win32 { operation, code }`. Lets tests drive
    /// the apply layer's error-classification seams — for example
    /// `FwpmSubLayerAdd0` with `FWP_E_ALREADY_EXISTS` (sub-layer stage
    /// failed, batch must abort) versus `FwpmFilterAdd0` with the same code
    /// (duplicate filter, idempotent success). Takes precedence over
    /// `set_fail_add_unmaterializable`.
    pub fn set_fail_add_win32(&self, ids: &[u64], operation: &'static str, code: u32) {
        *self.fail_add_win32.lock().unwrap() =
            Some((ids.iter().copied().collect(), operation, code));
    }

    /// Start recording the live filter ids after every mutation.
    pub fn record_wfp_history(&self) {
        *self.wfp_history.lock().unwrap() = Some(Vec::new());
    }

    /// Every state recorded since [`Self::record_wfp_history`], oldest first.
    pub fn wfp_history(&self) -> Vec<Vec<u64>> {
        self.wfp_history.lock().unwrap().clone().unwrap_or_default()
    }

    fn note_wfp_state(&self) {
        if let Some(history) = self.wfp_history.lock().unwrap().as_mut() {
            let ids = self
                .wfp_filters
                .lock()
                .unwrap()
                .iter()
                .map(|f| f.id.raw)
                .collect();
            history.push(ids);
        }
    }

    pub fn set_route_table(&self, routes: Vec<RouteEntry>) {
        *self.route_table.lock().unwrap() = routes;
    }

    pub fn set_adapter_infos(&self, infos: Vec<crate::adapters::AdapterInfo>) {
        *self.adapter_infos.lock().unwrap() = infos;
    }

    pub fn set_route_table_read_error(&self, detail: Option<&str>) {
        *self.fail_route_table_read.lock().unwrap() = detail.map(str::to_owned);
    }

    pub fn set_force_error(&self, err: Option<PlatformError>) {
        *self.force_error.lock().unwrap() = err;
    }

    /// Fail only route CREATION, leaving deletes working.
    pub fn set_route_create_error(&self, err: Option<PlatformError>) {
        *self.fail_route_create.lock().unwrap() = err;
    }

    fn check_error(&self) -> Result<(), PlatformError> {
        if let Some(e) = &*self.force_error.lock().unwrap() {
            return Err(copy_error(e));
        }
        Ok(())
    }
}

/// `PlatformError` is not `Clone` (it carries `&'static str` operation names
/// alongside owned messages), and the mock has to hand the same error out more
/// than once. Written by hand so a new variant is a compile error here rather
/// than a silently dropped test knob.
fn copy_error(e: &PlatformError) -> PlatformError {
    match e {
        PlatformError::AccessDenied { operation } => PlatformError::AccessDenied { operation },
        PlatformError::NotYetImplemented { block } => PlatformError::NotYetImplemented { block },
        PlatformError::Transient { operation, detail } => PlatformError::Transient {
            operation,
            detail: detail.clone(),
        },
        PlatformError::Win32 {
            operation,
            code,
            message,
        } => PlatformError::Win32 {
            operation,
            code: *code,
            message: message.clone(),
        },
        PlatformError::StateCorrupted { detail } => PlatformError::StateCorrupted {
            detail: detail.clone(),
        },
        PlatformError::NotSupported { reason } => PlatformError::NotSupported { reason },
        PlatformError::Errno {
            operation,
            code,
            message,
        } => PlatformError::Errno {
            operation,
            code: *code,
            message: message.clone(),
        },
        PlatformError::IncompleteRollback {
            original,
            rollback_errors,
        } => PlatformError::IncompleteRollback {
            original: Box::new(copy_error(original)),
            rollback_errors: rollback_errors.iter().map(copy_error).collect(),
        },
    }
}

impl Default for MockWindowsApi {
    fn default() -> Self {
        Self::new()
    }
}

// Test-only mock: lock-poisoning `unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl RouteTablePort for MockWindowsApi {
    fn ipv6_index_for_ipv4_link(
        &self,
        ipv4_index: std::num::NonZeroU32,
    ) -> Result<std::num::NonZeroU32, PlatformError> {
        self.check_error()?;
        Ok(ipv4_index)
    }

    fn get_ip_forward_table(&self) -> Result<Vec<RouteEntry>, PlatformError> {
        if let Some(detail) = &*self.fail_route_table_read.lock().unwrap() {
            return Err(PlatformError::Transient {
                operation: "GetIpForwardTable2",
                detail: detail.clone(),
            });
        }
        Ok(self.route_table.lock().unwrap().clone())
    }

    fn interactive_user_sids(&self) -> Vec<String> {
        match self.interactive_user_sids.lock().unwrap().clone() {
            Some(sids) => sids,
            None => self
                .console_user_sid
                .lock()
                .unwrap()
                .clone()
                .into_iter()
                .collect(),
        }
    }

    fn create_ip_forward_entry(&self, entry: &RouteEntry) -> Result<(), PlatformError> {
        self.check_error()?;
        if let Some(e) = &*self.fail_route_create.lock().unwrap() {
            return Err(copy_error(e));
        }
        self.route_table.lock().unwrap().push(entry.clone());
        Ok(())
    }

    fn get_adapter_infos(&self) -> Result<Vec<crate::adapters::AdapterInfo>, PlatformError> {
        Ok(self.adapter_infos.lock().unwrap().clone())
    }

    fn interface_luid_for_index(&self, ifindex: u32) -> Result<u64, PlatformError> {
        self.check_error()?;
        // Deterministic, non-zero, distinct per ifindex so kill-switch
        // tests get a stable, derivable LUID without a live adapter.
        Ok(mock_luid_for_index(ifindex))
    }

    fn delete_ip_forward_entry(&self, entry: &RouteEntry) -> Result<(), PlatformError> {
        self.check_error()?;
        let mut table = self.route_table.lock().unwrap();
        table.retain(|r| {
            !(r.destination == entry.destination
                && r.prefix_length == entry.prefix_length
                && r.interface_index == entry.interface_index)
        });
        Ok(())
    }
}

// Test double: lock-poisoning `unwrap()` is acceptable scaffolding, same as
// the route-table half above.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl WfpEnginePort for MockWindowsApi {
    fn wfp_engine_open(&self) -> Result<WfpEngineToken, PlatformError> {
        self.check_error()?;
        let mut n = self.next_engine_token.lock().unwrap();
        let token = WfpEngineToken { raw: *n };
        *n += 1;
        Ok(token)
    }

    fn wfp_engine_close(&self, token: WfpEngineToken) -> Result<(), PlatformError> {
        self.wfp_transaction_abort(&token);
        Ok(())
    }

    fn wfp_transaction_begin(&self, token: &WfpEngineToken) -> Result<(), PlatformError> {
        self.check_error()?;
        let mut transactions = self.wfp_transactions.lock().unwrap();
        if transactions.contains_key(&token.raw) {
            return Err(PlatformError::Win32 {
                operation: "FwpmTransactionBegin0",
                code: crate::error::win32_codes::FWP_E_TXN_IN_PROGRESS,
                message: "transaction already active".into(),
            });
        }
        transactions.insert(token.raw, self.wfp_filters.lock().unwrap().clone());
        Ok(())
    }

    fn wfp_transaction_commit(&self, token: &WfpEngineToken) -> Result<(), PlatformError> {
        self.check_error()?;
        if let Some(committed) = self.fail_commit_response.lock().unwrap().take() {
            if committed {
                self.wfp_transactions.lock().unwrap().remove(&token.raw);
            }
            return Err(PlatformError::Transient {
                operation: "FwpmTransactionCommit0",
                detail: "lost RPC commit response".into(),
            });
        }
        self.wfp_transactions.lock().unwrap().remove(&token.raw);
        Ok(())
    }

    fn wfp_transaction_abort(&self, token: &WfpEngineToken) {
        if std::mem::take(&mut *self.drop_next_abort.lock().unwrap()) {
            return;
        }
        if let Some(before) = self.wfp_transactions.lock().unwrap().remove(&token.raw) {
            *self.wfp_filters.lock().unwrap() = before;
            self.note_wfp_state();
        }
    }

    fn wfp_filter_add(
        &self,
        _token: &WfpEngineToken,
        spec: &WfpFilterSpec,
    ) -> Result<WfpFilterId, PlatformError> {
        self.check_error()?;
        // Mirror the real engine's layer↔condition validation, so a
        // protocol-narrowed packet-layer filter (invalid: no
        // FWPM_CONDITION_IP_PROTOCOL at the IPPACKET layers) fails the same
        // unit test that would otherwise pass while FwpmFilterAdd0 rejects it
        // in production with FWP_E_CONDITION_NOT_FOUND.
        if let Err(reason) = spec.validate_layer_conditions() {
            return Err(PlatformError::Win32 {
                operation: "FwpmFilterAdd0",
                code: crate::error::win32_codes::FWP_E_CONDITION_NOT_FOUND,
                message: format!("Win32 error 0x80320002 — {reason}"),
            });
        }
        let id = spec.id;
        if let Some((ids, operation, code)) = &*self.fail_add_win32.lock().unwrap() {
            if ids.contains(&id.raw) {
                return Err(PlatformError::Win32 {
                    operation,
                    code: *code,
                    message: format!("Win32 error 0x{code:08X}"),
                });
            }
        }
        if self.fail_add_ids.lock().unwrap().contains(&id.raw) {
            return Err(PlatformError::Win32 {
                operation: "FwpmFilterAdd0",
                code: crate::error::win32_codes::FWP_E_CONDITION_NOT_FOUND,
                message: "Win32 error 0x80320002".to_string(),
            });
        }
        // The engine keys filters by id, so a second add of the same one is a
        // conflict, not a second filter. Without this the mock happily held two
        // records under one id and every "as many live filters as we accounted
        // for" assertion became untrustworthy: a mismatch could be the mock's
        // own doing. `execute_batch` treats this code as an idempotent success,
        // which is exactly the behaviour worth exercising.
        {
            let filters = self.wfp_filters.lock().unwrap();
            if filters.iter().any(|f| f.id == id) {
                return Err(PlatformError::Win32 {
                    operation: "FwpmFilterAdd0",
                    code: crate::error::win32_codes::FWP_E_ALREADY_EXISTS,
                    message: "Win32 error 0x80320009".to_string(),
                });
            }
        }
        self.wfp_filters.lock().unwrap().push(WfpFilterRecord {
            id,
            layer: spec.layer,
            action: spec.action,
            address_projection_complete: spec.app_pattern.is_none(),
            remote_ip: spec.remote_ip,
            remote_ip_set: spec.remote_ip_set.clone(),
            remote_ip_set_v6: spec.remote_ip_set_v6.clone(),
            remote_port: spec.remote_port,
            weight: spec.weight,
            user_sid: spec.user_sid.clone(),
            app_pattern: spec.app_pattern.clone(),
            local_interface_luid: spec.local_interface_luid,
            remote_subnet: spec.remote_subnet,
            remote_subnet_v6: spec.remote_subnet_v6,
            ip_protocol: spec.ip_protocol,
            remote_subnet_set: spec.remote_subnet_set.clone(),
        });
        self.note_wfp_state();
        Ok(id)
    }

    fn wfp_filter_delete(
        &self,
        _token: &WfpEngineToken,
        id: WfpFilterId,
    ) -> Result<(), PlatformError> {
        self.check_error()?;
        if self.fail_delete_ids.lock().unwrap().contains(&id.raw) {
            return Err(PlatformError::Win32 {
                operation: "FwpmFilterDeleteByKey0",
                code: 5,
                message: "filter removal refused".to_owned(),
            });
        }
        self.wfp_filters.lock().unwrap().retain(|f| f.id != id);
        self.note_wfp_state();
        Ok(())
    }

    fn wfp_enumerate_our_filters(
        &self,
        _token: &WfpEngineToken,
    ) -> Result<Vec<WfpFilterRecord>, PlatformError> {
        let hook = self.next_wfp_enumeration_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        if *self.hide_wfp_enumeration.lock().unwrap() {
            return Ok(Vec::new());
        }
        Ok(self.wfp_filters.lock().unwrap().clone())
    }

    fn wfp_enumerate_our_filters_complete(
        &self,
        token: &WfpEngineToken,
    ) -> Result<Vec<WfpFilterRecord>, PlatformError> {
        if *self.incomplete_wfp_enumeration.lock().unwrap() {
            return Err(PlatformError::Transient {
                operation: "enumerate WFP filters",
                detail: "a layer could not be read".to_string(),
            });
        }
        self.wfp_enumerate_our_filters(token)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{WfpAction, WfpLayerKey};
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_route() -> RouteEntry {
        RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_length: 24,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            interface_index: 5,
            metric: 100,
            is_ours: true,
            table: crate::RouteTableRef::Main,
        }
    }

    fn sample_spec() -> WfpFilterSpec {
        WfpFilterSpec {
            layer: WfpLayerKey::AleAuthConnectV4,
            action: WfpAction::Block,
            remote_ip: Some(Ipv4Addr::new(192, 0, 2, 4)),
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: 0x10001,
            id: WfpFilterId { raw: 42 },
            user_sid: None,
            app_pattern: None,
            local_interface_luid: None,
            remote_subnet: None,
            remote_subnet_v6: None,
            ip_protocol: None,
            remote_subnet_set: Vec::new(),
        }
    }

    #[test]
    fn mock_route_table_add_and_delete() {
        let api = MockWindowsApi::new();
        let route = sample_route();
        api.create_ip_forward_entry(&route).unwrap();
        let table = api.get_ip_forward_table().unwrap();
        assert_eq!(table.len(), 1);
        api.delete_ip_forward_entry(&route).unwrap();
        assert!(api.get_ip_forward_table().unwrap().is_empty());
    }

    #[test]
    fn mock_wfp_filter_add_and_delete() {
        let api = MockWindowsApi::new();
        let token = api.wfp_engine_open().unwrap();
        let spec = sample_spec();
        let id = api.wfp_filter_add(&token, &spec).unwrap();
        let filters = api.wfp_enumerate_our_filters(&token).unwrap();
        assert_eq!(filters.len(), 1);
        api.wfp_filter_delete(&token, id).unwrap();
        assert!(api.wfp_enumerate_our_filters(&token).unwrap().is_empty());
        api.wfp_engine_close(token).unwrap();
    }

    #[test]
    fn mock_wfp_filter_add_refuses_a_duplicate_id_like_the_engine() {
        // Without this the mock held two records under one id, and any "as many
        // live filters as we accounted for" assertion could fail (or pass) for
        // the mock's own reasons rather than the code's.
        let api = MockWindowsApi::new();
        let token = api.wfp_engine_open().expect("engine");
        let spec = sample_spec();
        api.wfp_filter_add(&token, &spec).expect("first add");
        let again = api.wfp_filter_add(&token, &spec);
        match again {
            Err(PlatformError::Win32 { code, .. }) => {
                assert_eq!(code, crate::error::win32_codes::FWP_E_ALREADY_EXISTS);
            }
            other => panic!("expected FWP_E_ALREADY_EXISTS, got {other:?}"),
        }
        assert_eq!(
            api.wfp_enumerate_our_filters(&token)
                .expect("enumerate")
                .len(),
            1,
            "one id, one filter"
        );
        api.wfp_engine_close(token).expect("close");
    }

    #[test]
    fn mock_wfp_filter_add_carries_user_sid_through_to_record() {
        let api = MockWindowsApi::new();
        let token = api.wfp_engine_open().unwrap();
        let mut spec = sample_spec();
        spec.user_sid = Some("S-1-5-21-A".into());
        spec.id = WfpFilterId { raw: 100 };
        api.wfp_filter_add(&token, &spec).unwrap();

        let mut spec_b = sample_spec();
        spec_b.user_sid = Some("S-1-5-21-B".into());
        spec_b.id = WfpFilterId { raw: 101 };
        api.wfp_filter_add(&token, &spec_b).unwrap();

        let mut spec_global = sample_spec();
        spec_global.user_sid = None;
        spec_global.id = WfpFilterId { raw: 102 };
        api.wfp_filter_add(&token, &spec_global).unwrap();

        let filters = api.wfp_enumerate_our_filters(&token).unwrap();
        assert_eq!(filters.len(), 3);
        assert_eq!(
            filters[0].user_sid.as_deref(),
            Some("S-1-5-21-A"),
            "first filter must carry user_sid A"
        );
        assert_eq!(
            filters[1].user_sid.as_deref(),
            Some("S-1-5-21-B"),
            "second filter must carry user_sid B"
        );
        assert!(
            filters[2].user_sid.is_none(),
            "third filter is system-wide (None)"
        );
    }

    #[test]
    fn mock_force_error_propagates_to_mutations() {
        let api = MockWindowsApi::new();
        api.set_force_error(Some(PlatformError::AccessDenied {
            operation: "create_route",
        }));
        let result = api.create_ip_forward_entry(&sample_route());
        assert!(matches!(result, Err(PlatformError::AccessDenied { .. })));
    }
}
