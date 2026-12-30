//! Native transactions for a bound batch. Installation alone does not establish
//! packet classification or authorize a managed transition or guard release.

use super::super::managed_static_readback::{
    require_complete_startup_boot_guard, validate_static_policy_set,
    verify_bound_static_replacement_in_transaction, verify_startup_static_policy_in_transaction,
};
use super::bound_batch::SUBLAYER;
use super::*;
use crate::error::win32_codes::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND};
use crate::win32_ffi::{wfp_engine, wfp_transaction};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0, FWPM_SUBLAYER0,
    FWPM_SUBLAYER_FLAG_PERSISTENT,
};

/// The service must hold its transition serialization and durable attempt
/// binding throughout installation. Recheck that authority before commit.
/// A successful check alone does not prove packet enforcement.
pub trait BoundBatchInstallAuthority {
    fn verify_install(&mut self, batch: &BoundBatch) -> Result<(), PlatformError>;
}

/// The service must hold the attempt's serialization and independently verify
/// the reconciled journal, ownership continuity and live replacement protection
/// through commit. An observed matching configuration is not this authority.
pub trait BoundBatchReleaseAuthority {
    /// Return the exact ordinary target derived from the durable attempt.
    /// Absence of the target is an error. An explicitly empty target is valid.
    fn pinned_replacement(
        &mut self,
        batch: &BoundBatch,
    ) -> Result<Vec<WfpFilterSpec>, PlatformError>;

    /// Recheck live authority without opening or re-entering WFP. Native
    /// replacement verification is performed by the existing transaction.
    fn verify_release(&mut self, batch: &BoundBatch) -> Result<(), PlatformError>;
}

/// Require a live, serialized journal attempt and fresh platform bindings.
/// This callback runs inside the WFP writer and must not enter another WFP
/// transaction. The caller must independently verify actual hold enforcement.
pub trait BoundBatchPolicyAuthority {
    fn verify_policy_change(&mut self, batch: &BoundBatch) -> Result<(), PlatformError>;
}

impl BoundBatch {
    /// Create only an entirely absent batch. A failed or uncertain commit or
    /// readback can leave persistent objects behind. Never delete them as
    /// compensation. The caller must retain the journal binding for recovery.
    pub fn install_native_hold(
        &self,
        authority: &mut impl BoundBatchInstallAuthority,
    ) -> Result<SnapshotReport, PlatformError> {
        authority.verify_install(self)?;
        let token = wfp_engine::engine_open()?;
        let result = install(&token, self, authority);
        let close = wfp_engine::engine_close(token);
        result?;
        close?;
        authority.verify_install(self)?;
        let report = self.read_native_configuration_report()?;
        if !report.matches_visible_configuration() {
            return Err(unconfirmed(
                "installed guard configuration differs from the batch",
            ));
        }
        Ok(report)
    }

    /// Delete only this exact verified batch in a single transaction. A
    /// missing or changed object, failed authorization, or hidden sublayer
    /// reference prevents commit. A lost commit reply requires reconciliation.
    pub fn release_native_hold(
        &self,
        authority: &mut impl BoundBatchReleaseAuthority,
    ) -> Result<(), PlatformError> {
        let replacement = authority.pinned_replacement(self)?;
        validate_static_policy_set(&replacement)?;
        authority.verify_release(self)?;
        let token = wfp_engine::engine_open()?;
        let result = release(&token, self, &replacement, authority);
        let close = wfp_engine::engine_close(token);
        result?;
        close
    }

    /// Apply or restore a complete static policy while leaving both holds
    /// installed. An exact target is an idempotent retry; any live inventory
    /// other than the exact source or target aborts. The caller supplies plans
    /// pinned to this attempt and holds the service transition lock.
    pub fn replace_native_static_policy(
        &self,
        source: &[WfpFilterSpec],
        target: &[WfpFilterSpec],
        authority: &mut impl BoundBatchPolicyAuthority,
    ) -> Result<(), PlatformError> {
        validate_static_policy_set(source)?;
        validate_static_policy_set(target)?;
        authority.verify_policy_change(self)?;
        let token = wfp_engine::engine_open()?;
        let result = replace_static_policy(&token, self, source, target, authority);
        let close = wfp_engine::engine_close(token);
        result?;
        close?;
        self.verify_native_static_policy(target)?;
        authority.verify_policy_change(self)
    }

    /// Check the ordinary policy and both holds in a fresh WFP read snapshot.
    /// Visibility, routes, DNS, packet classification and reboot continuity
    /// require separate platform evidence.
    pub fn verify_native_static_policy(
        &self,
        specs: &[WfpFilterSpec],
    ) -> Result<(), PlatformError> {
        validate_static_policy_set(specs)?;
        let token = wfp_engine::engine_open()?;
        let result: Result<(), PlatformError> = (|| {
            wfp_transaction::transaction_begin_read_only(&token)?;
            let mut transaction = NativeTransaction {
                token: &token,
                armed: true,
            };
            verify_bound_configuration(&token, self)?;
            verify_bound_static_policy(&token, specs)?;
            wfp_transaction::transaction_commit(&token)?;
            transaction.armed = false;
            Ok(())
        })();
        let close = wfp_engine::engine_close(token);
        result?;
        close
    }
}

fn verify_bound_configuration(
    token: &WfpEngineToken,
    batch: &BoundBatch,
) -> Result<(), PlatformError> {
    if !super::readback::read_in_transaction(token, batch)?.matches_visible_configuration() {
        return Err(unconfirmed("bound hold configuration does not match"));
    }
    Ok(())
}

fn replace_static_policy(
    token: &WfpEngineToken,
    batch: &BoundBatch,
    source: &[WfpFilterSpec],
    target: &[WfpFilterSpec],
    authority: &mut impl BoundBatchPolicyAuthority,
) -> Result<(), PlatformError> {
    wfp_transaction::transaction_begin(token)?;
    let mut transaction = NativeTransaction { token, armed: true };
    verify_bound_configuration(token, batch)?;
    let replace = verify_bound_static_replacement_in_transaction(token, source, target)?;
    authority.verify_policy_change(batch)?;
    if replace {
        // The entire delta commits atomically. Unchanged rows are retained,
        // and a stable key whose content changes must be deleted before add.
        for spec in source.iter().filter(|spec| !target.contains(spec)) {
            super::super::delete_filter(token, spec.id)?;
        }
        for spec in target.iter().filter(|spec| !source.contains(spec)) {
            super::super::add_filter(token, spec)?;
        }
    }
    verify_bound_static_policy(token, target)?;
    verify_bound_configuration(token, batch)?;
    authority.verify_policy_change(batch)?;
    wfp_transaction::transaction_commit(token)?;
    transaction.armed = false;
    Ok(())
}

fn release(
    token: &WfpEngineToken,
    batch: &BoundBatch,
    replacement: &[WfpFilterSpec],
    authority: &mut impl BoundBatchReleaseAuthority,
) -> Result<(), PlatformError> {
    wfp_transaction::transaction_begin(token)?;
    let mut transaction = NativeTransaction { token, armed: true };
    verify_bound_configuration(token, batch)?;
    verify_bound_static_policy(token, replacement)?;
    authority.verify_release(batch)?;
    for key in batch.keys() {
        // SAFETY: the exact key is bound to the verified batch and lives
        // through the synchronous native call in this write transaction.
        let code = unsafe { FwpmFilterDeleteByKey0(token_to_handle(token), &key) };
        check_status("FwpmFilterDeleteByKey0", code)?;
    }
    // BFE refuses deletion if any reference remains, including one hidden
    // from enumeration. Never cascade or delete an unbound filter.
    // SAFETY: the dedicated sublayer key lives through the native call.
    let code = unsafe { FwpmSubLayerDeleteByKey0(token_to_handle(token), &SUBLAYER) };
    check_status("FwpmSubLayerDeleteByKey0", code)?;
    authority.verify_release(batch)?;
    verify_bound_static_policy(token, replacement)?;
    wfp_transaction::transaction_commit(token)?;
    transaction.armed = false;
    Ok(())
}

fn verify_bound_static_policy(
    token: &WfpEngineToken,
    target: &[WfpFilterSpec],
) -> Result<(), PlatformError> {
    require_complete_startup_boot_guard(verify_startup_static_policy_in_transaction(token, target)?)
}

fn install(
    token: &WfpEngineToken,
    batch: &BoundBatch,
    authority: &mut impl BoundBatchInstallAuthority,
) -> Result<(), PlatformError> {
    wfp_transaction::transaction_begin(token)?;
    let mut transaction = NativeTransaction { token, armed: true };
    ensure_absent("FwpmSubLayerGetByKey0", FWP_E_SUBLAYER_NOT_FOUND, |out| {
        // SAFETY: token, key and output slot remain live for the call.
        unsafe { FwpmSubLayerGetByKey0(token_to_handle(token), &SUBLAYER, out) }
    })?;
    for key in batch.reserved_keys() {
        ensure_absent("FwpmFilterGetByKey0", FWP_E_FILTER_NOT_FOUND, |out| {
            // SAFETY: token, key and output slot remain live for the call.
            unsafe { FwpmFilterGetByKey0(token_to_handle(token), &key, out) }
        })?;
    }
    let first = batch
        .pairs
        .first()
        .ok_or_else(|| unconfirmed("empty guard batch"))?;
    let code = with_sublayer(&first.expected, Layout(&batch.marker), |row| {
        // SAFETY: the session, row and restricted descriptor live through Add.
        unsafe { FwpmSubLayerAdd0(token_to_handle(token), row, batch.object_acl.handle()) }
    });
    check_status("FwpmSubLayerAdd0", code)?;
    for pair in &batch.pairs {
        for slot in [Slot::Permit, Slot::Block] {
            let code = with_filter(&pair.expected, Layout(&pair.marker), slot, |row| {
                // SAFETY: all condition buffers and the descriptor live through Add.
                unsafe {
                    FwpmFilterAdd0(token_to_handle(token), row, batch.object_acl.handle(), None)
                }
            });
            check_status("FwpmFilterAdd0", code)?;
        }
    }
    authority.verify_install(batch)?;
    wfp_transaction::transaction_commit(token)?;
    transaction.armed = false;
    Ok(())
}

struct NativeTransaction<'a> {
    token: &'a WfpEngineToken,
    armed: bool,
}

impl Drop for NativeTransaction<'_> {
    fn drop(&mut self) {
        if self.armed {
            // A lost commit reply may already have committed. Aborting a
            // pending transaction never deletes committed objects.
            wfp_transaction::transaction_abort(self.token);
        }
    }
}

fn ensure_absent<T>(
    operation: &'static str,
    not_found: u32,
    read: impl FnOnce(&mut *mut T) -> u32,
) -> Result<(), PlatformError> {
    let mut raw = std::ptr::null_mut();
    let code = read(&mut raw);
    if code == not_found && raw.is_null() {
        return Ok(());
    }
    if !raw.is_null() {
        let mut allocation = raw.cast();
        // SAFETY: WFP allocated this output for the caller.
        unsafe { FwpmFreeMemory0(&mut allocation) };
    }
    check_status(operation, code)?;
    Err(unconfirmed(
        "reserved guard object already exists or lookup is inconsistent",
    ))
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

struct Layout<'a>(&'a [u8]);

impl Layout<'_> {
    fn sublayer(&self) -> GUID {
        SUBLAYER
    }

    fn marker(&self, _: &[u8]) -> &[u8] {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::managed_static_readback::StartupBootGuardReadback;
    use super::*;

    struct Denied {
        calls: usize,
    }

    impl BoundBatchInstallAuthority for Denied {
        fn verify_install(&mut self, _: &BoundBatch) -> Result<(), PlatformError> {
            self.calls += 1;
            Err(unconfirmed("test authorization denied"))
        }
    }

    impl BoundBatchReleaseAuthority for Denied {
        fn pinned_replacement(
            &mut self,
            _: &BoundBatch,
        ) -> Result<Vec<WfpFilterSpec>, PlatformError> {
            Ok(Vec::new())
        }

        fn verify_release(&mut self, _: &BoundBatch) -> Result<(), PlatformError> {
            self.calls += 1;
            Err(unconfirmed("test authorization denied"))
        }
    }

    struct Unpinned;

    impl BoundBatchReleaseAuthority for Unpinned {
        fn pinned_replacement(
            &mut self,
            _: &BoundBatch,
        ) -> Result<Vec<WfpFilterSpec>, PlatformError> {
            Err(unconfirmed(
                "managed release has no pinned replacement policy",
            ))
        }

        fn verify_release(&mut self, _: &BoundBatch) -> Result<(), PlatformError> {
            panic!("release must obtain the pinned replacement before callbacks")
        }
    }

    fn batch() -> BoundBatch {
        BoundBatch::new(
            7,
            1,
            [1; 32],
            vec![BoundScope {
                sid: "S-1-5-21-1-2-3-1000",
                destination: "192.0.2.55".parse().expect("address"),
                old_luid: Some(19),
                new_luid: Some(19),
            }],
        )
        .expect("batch")
    }

    #[test]
    fn denied_authority_prevents_opening_the_native_engine() {
        let batch = batch();
        let mut denied = Denied { calls: 0 };
        assert!(batch.install_native_hold(&mut denied).is_err());
        assert!(batch.release_native_hold(&mut denied).is_err());
        assert_eq!(denied.calls, 2);
    }

    #[test]
    fn managed_release_refuses_an_unpinned_replacement_before_any_native_work() {
        let batch = batch();
        let error = batch
            .release_native_hold(&mut Unpinned)
            .expect_err("unpinned release");
        assert!(
            error.to_string().contains("no pinned replacement policy"),
            "{error}"
        );
    }

    #[test]
    fn managed_release_requires_the_legacy_pair_even_with_matching_static_filters() {
        assert!(require_complete_startup_boot_guard(StartupBootGuardReadback::Absent).is_err());
        assert!(require_complete_startup_boot_guard(StartupBootGuardReadback::Complete).is_ok());
    }

    fn read_synthetic_bound_inventory(
        legacy_slots: usize,
    ) -> Result<StartupBootGuardReadback, PlatformError> {
        use super::super::super::managed_static_readback::{
            bound_static_inventory_key, startup_key_inventory,
        };
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_SUBLAYER_UNIVERSAL;

        let ordinary = WfpFilterSpec {
            id: WfpFilterId::from_raw(1),
            layer: WfpLayerKey::AleAuthConnectV4,
            action: WfpAction::Block,
            remote_ip: Some([192, 0, 2, 1].into()),
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: 42,
            user_sid: Some("S-1-5-21-1-2-3-1000".into()),
            app_pattern: None,
            local_interface_luid: None,
            remote_subnet: None,
            remote_subnet_v6: None,
            remote_subnet_set: Vec::new(),
            ip_protocol: None,
        };
        let mut inventory = Vec::new();
        let mut observe = |row: &FWPM_FILTER0| -> Result<(), PlatformError> {
            inventory.extend(bound_static_inventory_key(row)?);
            Ok(())
        };
        observe(&FWPM_FILTER0 {
            filterKey: filter_id_to_guid(ordinary.id),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: NRR_SUBLAYER_GUID,
            ..Default::default()
        })?;
        let batch = batch();
        let pair = &batch.pairs[0];
        for slot in [Slot::Permit, Slot::Block] {
            with_filter(&pair.expected, Layout(&pair.marker), slot, |row| {
                observe(row)
            })?;
        }
        for (id, layer) in BOOT_GUARD_IDS
            .into_iter()
            .zip(BOOT_GUARD_LAYERS)
            .take(legacy_slots)
        {
            observe(&FWPM_FILTER0 {
                filterKey: filter_id_to_guid(id),
                layerKey: layer,
                subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
                ..Default::default()
            })?;
        }
        startup_key_inventory(&[filter_id_to_guid(ordinary.id)], &inventory)
    }

    #[test]
    fn managed_bound_static_inventory_separates_legacy_and_dedicated_holds() {
        assert_eq!(
            read_synthetic_bound_inventory(2).expect("ordinary plus both guards"),
            StartupBootGuardReadback::Complete
        );
    }

    #[test]
    fn managed_bound_static_inventory_refuses_partial_legacy_pair() {
        let error = read_synthetic_bound_inventory(1).expect_err("incomplete boot pair");
        assert!(
            error.to_string().contains("incomplete boot guard"),
            "{error}"
        );
    }

    #[test]
    fn native_rows_match_the_bound_readback_contract() {
        let batch = batch();
        let pair = &batch.pairs[0];
        with_sublayer(&pair.expected, Layout(&batch.marker), |row| {
            assert!(batch.matches_sublayer(row));
        });
        for slot in [Slot::Permit, Slot::Block] {
            with_filter(&pair.expected, Layout(&pair.marker), slot, |row| {
                let mut observed = *row;
                observed.effectiveWeight = observed.weight;
                // SAFETY: the builder keeps the row and its buffers live.
                assert!(unsafe { pair.matches_row(slot, &observed) });
            });
        }
    }

    #[test]
    fn matching_nonce_and_keys_cannot_hide_a_changed_principal_or_interface() {
        let expected = batch();
        let make = |sid, address, luid| {
            BoundBatch::new(
                7,
                1,
                [1; 32],
                vec![BoundScope {
                    sid,
                    destination: address,
                    old_luid: Some(luid),
                    new_luid: Some(luid),
                }],
            )
            .expect("batch")
        };
        let address = "192.0.2.55".parse().expect("address");
        assert!(expected.same_binding(&make("S-1-5-21-1-2-3-1000", address, 19)));
        assert!(!expected.same_binding(&make("S-1-5-21-1-2-3-1001", address, 19)));
        assert!(!expected.same_binding(&make("S-1-5-21-1-2-3-1000", address, 20)));
        assert!(!expected.same_binding(&make(
            "S-1-5-21-1-2-3-1000",
            "192.0.2.56".parse().expect("other address"),
            19,
        )));
    }

    #[test]
    fn failed_lookup_cannot_be_treated_as_an_absent_guard() {
        let missing = FWP_E_FILTER_NOT_FOUND;
        assert!(ensure_absent::<FWPM_FILTER0>("lookup", missing, |_| missing).is_ok());
        assert!(ensure_absent::<FWPM_FILTER0>("lookup", missing, |_| 5).is_err());
        assert!(ensure_absent::<FWPM_FILTER0>("lookup", missing, |_| 0).is_err());
    }
}
