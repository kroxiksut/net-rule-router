use super::*;

const SID: &str = "S-1-5-21-1-2-3-1000";
const DESTINATION: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 55);

fn expected() -> ExpectedPairV1 {
    ExpectedPairV1::new(7, SID, DESTINATION.into(), Some(91), Some(91)).expect("fixed pair")
}

#[test]
fn changed_or_unconfirmed_luid_cannot_prepare_a_pair() {
    for (old, new) in [(Some(91), Some(92)), (None, Some(91)), (Some(0), Some(0))] {
        assert!(ExpectedPairV1::new(7, SID, DESTINATION.into(), old, new).is_err());
    }
}

#[test]
fn two_exact_rows_cannot_hide_a_third_filter_in_the_reserved_key_space() {
    let pair = expected();
    with_rows(&pair, |rows| {
        assert!(check(&pair, [Some(&rows[0]), Some(&rows[1]), None, None]));
        assert!(!check(
            &pair,
            [Some(&rows[0]), Some(&rows[1]), Some(&rows[0]), None]
        ));
        assert!(!check(&pair, [Some(&rows[0]), None, None, None]));
    });
}

#[test]
fn wrong_descriptor_luid_effective_weight_and_action_right_are_refused() {
    let pair = expected();
    with_rows(&pair, |rows| {
        let verify = |permit: &FWPM_FILTER0, block: &FWPM_FILTER0| {
            check(&pair, [Some(permit), Some(block), None, None])
        };
        let mut wrong_weight = 99999;
        let mut wrong_permit = rows[0];
        wrong_permit.effectiveWeight = uint64(&mut wrong_weight);
        assert!(!verify(&wrong_permit, &rows[1]));
        wrong_permit = rows[0];
        wrong_permit.flags = rows[1].flags;
        assert!(!verify(&wrong_permit, &rows[1]));

        let mut wrong_luid = 92;
        let mut other_descriptor = FWP_BYTE_BLOB::default();
        let mut wrong = [
            condition_remote_ip_v4(DESTINATION),
            condition_user_id(&mut other_descriptor),
            condition_local_interface(&mut wrong_luid),
        ];
        wrong_permit = rows[0];
        wrong_permit.filterCondition = wrong.as_mut_ptr();
        assert!(!verify(&wrong_permit, &rows[1]));

        let mut descriptor = pair.descriptor.clone();
        let mut exact_descriptor = FWP_BYTE_BLOB {
            size: descriptor.len() as u32,
            data: descriptor.as_mut_ptr(),
        };
        wrong[1] = condition_user_id(&mut exact_descriptor);
        wrong_permit.filterCondition = wrong.as_mut_ptr();
        assert!(!verify(&wrong_permit, &rows[1]));
        let mut correct_luid = 91;
        wrong[2] = condition_local_interface(&mut correct_luid);
        wrong_permit.filterCondition = wrong.as_mut_ptr();
        assert!(verify(&wrong_permit, &rows[1]));
    });
}

fn uint64(value: &mut u64) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 { uint64: value },
    }
}

fn with_rows(pair: &ExpectedPairV1, test: impl FnOnce([FWPM_FILTER0; 2])) {
    let mut descriptor = pair.descriptor.clone();
    let mut blob = FWP_BYTE_BLOB {
        size: descriptor.len() as u32,
        data: descriptor.as_mut_ptr(),
    };
    let mut luid = 91;
    let mut conditions = [
        condition_remote_ip_v4(DESTINATION),
        condition_user_id(&mut blob),
        condition_local_interface(&mut luid),
    ];
    let mut permit_weight = PERMIT_WEIGHT;
    let mut block_weight = BLOCK_WEIGHT;
    let permit_value = uint64(&mut permit_weight);
    let block_value = uint64(&mut block_weight);
    let make = |slot, count, value: FWP_VALUE0, action, flags| FWPM_FILTER0 {
        filterKey: pair.keys()[slot],
        layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        subLayerKey: SUBLAYER_KEY,
        flags,
        action: FWPM_ACTION0 {
            r#type: action,
            ..FWPM_ACTION0::default()
        },
        weight: value,
        effectiveWeight: value,
        numFilterConditions: count,
        filterCondition: conditions.as_mut_ptr(),
        ..FWPM_FILTER0::default()
    };
    let mut make = make;
    test([
        make(0, 3, permit_value, FWP_ACTION_PERMIT, PERSISTENT),
        make(1, 2, block_value, FWP_ACTION_BLOCK, HARD_PERSISTENT),
    ]);
}

fn check(pair: &ExpectedPairV1, rows: [Option<&FWPM_FILTER0>; 4]) -> bool {
    let mut rows = rows.into_iter();
    // SAFETY: every test holds the row and its borrowed condition storage
    // for the duration of this synchronous comparison.
    unsafe { pair.matches_readback(|_| Ok(rows.next().flatten())) }.expect("complete test lookup")
}

#[test]
fn native_snapshot_never_confirms_missing_sublayer_or_unreadable_key() {
    let pair = expected();
    let mut keys = Vec::new();
    let missing = readback::read_snapshot(false, pair.keys(), [], [], |key| {
        keys.push(key);
        Ok(false)
    })
    .expect("missing objects are observable");
    assert!(!missing);
    assert_eq!(keys, pair.keys());
    let unreadable = readback::read_snapshot(true, pair.keys(), [], [], |key| {
        if key == pair.keys()[3] {
            Err(unconfirmed("test unreadable key"))
        } else {
            Ok(true)
        }
    });
    assert!(unreadable.is_err());
}

#[test]
fn native_snapshot_rejects_an_extra_visible_sublayer_filter() {
    let pair = expected();
    let [permit, block, _, _] = pair.keys();
    let unexpected = GUID::from_u128(0x1234);
    let exact = readback::read_snapshot(
        true,
        pair.keys(),
        [permit, block],
        [permit, block, unexpected],
        |_| Ok(true),
    )
    .expect("readable snapshot");
    assert!(
        !exact,
        "an extra filter in the dedicated sublayer is unsafe"
    );
    for visible in [vec![permit], vec![permit, permit], vec![block, permit]] {
        let exact =
            readback::read_snapshot(true, pair.keys(), [permit, block], visible.clone(), |_| {
                Ok(true)
            })
            .expect("readable snapshot");
        assert_eq!(exact, visible == [block, permit]);
    }
}

#[test]
fn readback_report_distinguishes_layer_inventory_and_reserved_keys() {
    let pair = expected();
    let [permit, block, _, _] = pair.keys();
    let report = readback::read_snapshot_report(
        false,
        pair.keys(),
        [permit, block],
        [permit, block],
        |key| Ok(key != block),
    )
    .expect("readable snapshot");
    assert!(!report.sublayer_matches);
    assert!(report.visible_inventory_matches);
    assert!(!report.reserved_keys_match);
    assert!(!report.matches_visible_configuration());

    let report =
        readback::read_snapshot_report(true, pair.keys(), [permit, block], [permit], |_| Ok(true))
            .expect("readable snapshot");
    assert!(report.sublayer_matches);
    assert!(!report.visible_inventory_matches);
    assert!(report.reserved_keys_match);
    assert!(!report.matches_visible_configuration());
}

#[test]
fn readback_report_propagates_unreadable_reserved_keys() {
    let pair = expected();
    let report = readback::read_snapshot_report(false, pair.keys(), [], [], |_| {
        Err(unconfirmed("test unreadable key"))
    });
    assert!(report.is_err());
}

#[test]
#[ignore = "read-only WFP/BFE smoke test; requires access to the filter engine"]
fn native_readback_does_not_confirm_an_uninstalled_batch() {
    let batch = BoundBatch::new(
        7,
        1,
        [1; 32],
        vec![BoundScope {
            sid: SID,
            destination: DESTINATION.into(),
            old_luid: Some(91),
            new_luid: Some(91),
        }],
    )
    .expect("fixture batch");
    assert!(
        !batch
            .read_native_configuration()
            .expect("read-only WFP snapshot"),
        "an uninstalled synthetic batch cannot be confirmed"
    );
}
