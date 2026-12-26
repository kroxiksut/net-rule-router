use super::*;

const SID1: &str = "S-1-5-21-1-2-3-1000";
const SID2: &str = "S-1-5-21-1-2-3-1001";

fn scope(sid: &str, luid: u64) -> Scope<'_> {
    Scope {
        sid,
        destination: "192.0.2.55".parse().expect("address"),
        old_luid: Some(luid),
        new_luid: Some(luid),
    }
}

fn batch() -> BoundBatch {
    BoundBatch::new(77, 1, [1; 32], vec![scope(SID1, 17), scope(SID2, 18)])
        .expect("two distinct principals")
}

#[test]
fn native_batch_rows_match_their_attempt_objects_and_reject_another_binding() {
    let _: fn(&BoundBatch) -> Result<(), PlatformError> = create_native;
    let expected = batch();
    let wrong = BoundBatch::new(77, 1, [2; 32], vec![scope(SID1, 17), scope(SID2, 18)])
        .expect("different binding with the same keys");
    let layout = expected.layout();
    check_add_acl(&expected.object_acl);
    with_sublayer(&expected.pairs[0].expected, layout, |row| {
        assert!(expected.matches_sublayer(row));
        assert!(!wrong.matches_sublayer(row));
    });
    for (pair, wrong) in expected.pairs.iter().zip(&wrong.pairs) {
        for slot in [Slot::Permit, Slot::Block] {
            with_filter(
                &pair.expected,
                pair.layout(&expected.object_acl),
                slot,
                |row| {
                    let mut row = *row;
                    row.effectiveWeight = row.weight;
                    // SAFETY: the builder keeps the native row's buffers live in this callback.
                    unsafe {
                        assert!(pair.matches_row(slot, &row));
                        assert!(!wrong.matches_row(slot, &row));
                    }
                },
            );
        }
    }
}

#[test]
fn two_principals_get_unique_deterministic_keys_and_duplicate_scope_is_refused() {
    let batch = batch();
    let keys: Vec<_> = batch.keys().collect();
    for (index, key) in keys.iter().enumerate() {
        assert!(!keys[..index].contains(key));
    }
    let reversed = BoundBatch::new(77, 1, [1; 32], vec![scope(SID2, 18), scope(SID1, 17)])
        .expect("same batch");
    assert_eq!(keys, reversed.keys().collect::<Vec<_>>());
    assert!(BoundBatch::new(77, 1, [1; 32], vec![scope(SID1, 17), scope(SID1, 18)]).is_err());
}

#[derive(Default)]
struct Fixture {
    active: Option<Access>,
    begins: Vec<Access>,
    commits: usize,
    aborts: usize,
    added_sublayers: usize,
    written_keys: Vec<GUID>,
    inventory: Option<Vec<GUID>>,
    occupied: Option<GUID>,
    bad_acl: Option<AclObject>,
    fail_write_number: Option<usize>,
    observed_release: Vec<ReleaseEvent>,
    staged_filters: Vec<GUID>,
    staged_sublayer: bool,
    removed_filters: Vec<GUID>,
    removed_sublayer: bool,
    hidden_reference: bool,
    replacement_unverified: bool,
    replacement_verified: bool,
    fail_delete_filter: Option<GUID>,
    lose_commit_reply: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReleaseEvent {
    FilterRead(GUID),
    FilterDelete(GUID),
    SublayerDelete,
}

impl TransactionEngine for Fixture {
    fn begin(&mut self, access: Access) -> Result<(), PlatformError> {
        assert!(self.active.replace(access).is_none());
        self.begins.push(access);
        Ok(())
    }

    fn commit(&mut self) -> Result<(), PlatformError> {
        self.active.take().expect("transaction");
        self.commits += 1;
        self.removed_filters.append(&mut self.staged_filters);
        self.removed_sublayer |= std::mem::take(&mut self.staged_sublayer);
        if self.lose_commit_reply {
            return Err(unconfirmed("commit reply lost after commit"));
        }
        Ok(())
    }

    fn abort(&mut self) {
        self.active.take();
        self.aborts += 1;
        self.staged_filters.clear();
        self.staged_sublayer = false;
    }
}

impl BatchWriter for Fixture {
    fn sublayer_exists(&mut self) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        Ok(false)
    }

    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        Ok(self.occupied == Some(key))
    }

    fn add_sublayer(&mut self, batch: &BoundBatch) -> Result<(), PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        check_add_acl(&batch.object_acl);
        self.added_sublayers += 1;
        Ok(())
    }

    fn add_filter(
        &mut self,
        pair: &BoundPair,
        slot: Slot,
        acl: &Descriptor,
    ) -> Result<(), PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        check_add_acl(acl);
        self.written_keys.push(pair.key(slot));
        if self.fail_write_number == Some(self.written_keys.len()) {
            return Err(unconfirmed("add failure"));
        }
        Ok(())
    }
}

impl BatchEngine for Fixture {
    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError> {
        assert!(self.active.is_some());
        Ok(self.occupied == Some(key))
    }

    fn verify_sublayer(&mut self, _: &BoundBatch) -> Result<bool, PlatformError> {
        assert!(self.active.is_some());
        Ok(true)
    }

    fn complete_sublayer_keys(&mut self) -> Result<Vec<GUID>, PlatformError> {
        assert_eq!(self.active, Some(Access::Read));
        self.inventory
            .take()
            .ok_or_else(|| unconfirmed("unknown inventory"))
    }

    fn verify_filter(&mut self, pair: &BoundPair, slot: Slot) -> Result<bool, PlatformError> {
        assert!(self.active.is_some());
        self.observed_release
            .push(ReleaseEvent::FilterRead(pair.key(slot)));
        Ok(true)
    }

    fn verify_acl(&mut self, object: AclObject) -> Result<bool, PlatformError> {
        assert!(self.active.is_some());
        Ok(self.bad_acl != Some(object))
    }
}

impl ReleaseEngine for Fixture {
    fn verify_release_authority(&mut self, _: &BoundBatch) -> Result<(), PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        if self.replacement_unverified {
            return Err(unconfirmed("replacement protection could not be verified"));
        }
        self.replacement_verified = true;
        Ok(())
    }

    fn delete_filter(&mut self, key: GUID) -> Result<(), PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        assert!(self.replacement_verified);
        self.observed_release.push(ReleaseEvent::FilterDelete(key));
        if self.fail_delete_filter == Some(key) {
            return Err(unconfirmed("failed to delete expected filter"));
        }
        self.staged_filters.push(key);
        Ok(())
    }

    fn delete_sublayer(&mut self, key: GUID) -> Result<(), PlatformError> {
        assert_eq!(key, SUBLAYER);
        assert_eq!(self.active, Some(Access::Write));
        self.observed_release.push(ReleaseEvent::SublayerDelete);
        if self.hidden_reference {
            return Err(PlatformError::Win32 {
                operation: "FwpmSubLayerDeleteByKey0",
                code: 0x8032_000A, // FWP_E_IN_USE
                message: "extra reference".into(),
            });
        }
        self.staged_sublayer = true;
        Ok(())
    }
}

#[test]
fn release_never_attempts_deletion_without_live_replacement_evidence() {
    let batch = batch();
    let mut engine = Fixture {
        replacement_unverified: true,
        ..Fixture::default()
    };
    assert!(release(&mut engine, &batch).is_err());
    assert!(engine
        .observed_release
        .iter()
        .all(|event| matches!(event, ReleaseEvent::FilterRead(_))));
    assert_eq!((engine.commits, engine.aborts), (0, 1));
}

#[test]
fn release_checks_all_objects_before_removing_only_exact_filters_and_sublayer_last() {
    let batch = batch();
    let mut engine = Fixture::default();
    release(&mut engine, &batch).expect("exact scoped release");
    let expected_keys = batch.keys().collect::<Vec<_>>();
    let expected_events = expected_keys
        .iter()
        .copied()
        .map(ReleaseEvent::FilterRead)
        .chain(
            expected_keys
                .iter()
                .copied()
                .map(ReleaseEvent::FilterDelete),
        )
        .chain([ReleaseEvent::SublayerDelete])
        .collect::<Vec<_>>();
    assert_eq!(engine.observed_release, expected_events);
    assert_eq!(engine.removed_filters, expected_keys);
    assert!(engine.removed_sublayer);
    assert_eq!(engine.begins, [Access::Write]);
    assert_eq!((engine.commits, engine.aborts), (1, 0));
}

#[test]
fn a_hidden_reference_or_filter_delete_error_aborts_every_staged_delete() {
    let batch = batch();
    let mut hidden = Fixture {
        hidden_reference: true,
        ..Fixture::default()
    };
    assert!(matches!(
        release(&mut hidden, &batch),
        Err(PlatformError::Win32 {
            code: 0x8032_000A,
            ..
        })
    ));
    assert_eq!(
        hidden.observed_release.last(),
        Some(&ReleaseEvent::SublayerDelete)
    );
    assert!(hidden.removed_filters.is_empty());
    assert!(!hidden.removed_sublayer);
    assert_eq!((hidden.commits, hidden.aborts), (0, 1));

    let mut failed = Fixture {
        fail_delete_filter: batch.keys().last(),
        ..Fixture::default()
    };
    assert!(release(&mut failed, &batch).is_err());
    assert!(!failed
        .observed_release
        .contains(&ReleaseEvent::SublayerDelete));
    assert!(failed.removed_filters.is_empty());
    assert_eq!((failed.commits, failed.aborts), (0, 1));
}

#[test]
fn release_refuses_a_bad_acl_before_the_first_delete() {
    let batch = batch();
    let mut engine = Fixture {
        bad_acl: batch.keys().last().map(AclObject::Filter),
        ..Fixture::default()
    };
    assert!(release(&mut engine, &batch).is_err());
    assert!(engine
        .observed_release
        .iter()
        .all(|event| matches!(event, ReleaseEvent::FilterRead(_))));
    assert!(engine.removed_filters.is_empty());
    assert_eq!((engine.commits, engine.aborts), (0, 1));
}

#[test]
fn an_uncertain_release_commit_is_reported_without_compensating_mutation() {
    let batch = batch();
    let mut engine = Fixture {
        lose_commit_reply: true,
        ..Fixture::default()
    };
    assert!(release(&mut engine, &batch).is_err());
    assert_eq!((engine.commits, engine.aborts), (1, 1));
    assert_eq!(engine.added_sublayers, 0);
    assert_eq!(engine.removed_filters, batch.keys().collect::<Vec<_>>());
    assert!(engine.removed_sublayer);
}

fn check_add_acl(descriptor: &Descriptor) {
    // SAFETY: this live fixture owns the complete descriptor used for Add.
    let restricted =
        unsafe { super::super::super::restricted_acl::matches_restricted_acl(descriptor.handle()) };
    assert!(restricted.expect("ACL shape"));
}

#[test]
fn one_transaction_writes_all_pairs_or_aborts_on_the_last_filter() {
    let batch = batch();
    let keys = batch.keys().collect::<Vec<_>>();
    let mut success = Fixture::default();
    create(&mut success, &batch).expect("one write transaction");
    assert_eq!(success.written_keys, keys);
    assert_eq!(success.added_sublayers, 1);
    assert_eq!(success.begins, [Access::Write]);
    assert_eq!(success.commits, 1);

    let mut failed = Fixture {
        fail_write_number: Some(keys.len()),
        ..Fixture::default()
    };
    assert!(create(&mut failed, &batch).is_err());
    assert_eq!((failed.commits, failed.aborts), (0, 1));
}

#[test]
fn a_collision_in_an_unused_reserved_slot_prevents_all_writes() {
    let batch = batch();
    let mut engine = Fixture {
        occupied: batch.reserved_keys().last(),
        ..Fixture::default()
    };
    assert!(create(&mut engine, &batch).is_err());
    assert_eq!(engine.added_sublayers, 0);
    assert!(engine.written_keys.is_empty());
}

#[test]
fn incomplete_unknown_extra_or_acl_mismatch_blocks_readback() {
    let batch = batch();
    let keys = batch.keys().collect::<Vec<_>>();
    let mut extra = keys.clone();
    extra.push(GUID::from_u128(77));
    let mut duplicate = keys.clone();
    duplicate[3] = duplicate[0];
    for inventory in [None, Some(keys[..3].to_vec()), Some(extra), Some(duplicate)] {
        let mut engine = Fixture {
            inventory,
            ..Fixture::default()
        };
        assert!(verify(&mut engine, &batch).is_err());
        assert_eq!((engine.commits, engine.aborts), (0, 1));
    }
    let mut bad = Fixture {
        inventory: Some(keys.clone()),
        bad_acl: Some(AclObject::Filter(keys[3])),
        ..Fixture::default()
    };
    assert!(verify(&mut bad, &batch).is_err());
    assert_eq!((bad.commits, bad.aborts), (0, 1));

    let mut exact = Fixture {
        inventory: Some(keys),
        ..Fixture::default()
    };
    verify(&mut exact, &batch).expect("complete readback");
    assert_eq!(exact.begins, [Access::Read]);
    assert_eq!(exact.commits, 1);
}

#[test]
fn each_pair_keeps_its_native_scope_and_binding() {
    let batch = batch();
    let layer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        weight: SUBLAYER_WEIGHT,
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerData: marker_blob(&batch.marker),
        ..Default::default()
    };
    assert!(batch.matches_sublayer(&layer));
    for (index, pair) in batch.pairs.iter().enumerate() {
        let other = &batch.pairs[1 - index];
        for slot in [Slot::Permit, Slot::Block] {
            with_filter(&pair.expected, Layout::Legacy, slot, |row| {
                let mut row = *row;
                row.subLayerKey = SUBLAYER;
                row.providerData = marker_blob(&pair.marker);
                row.effectiveWeight = row.weight;
                // SAFETY: the native builder callback keeps the row's buffers live.
                assert!(unsafe { pair.matches_row(slot, &row) });
                row.providerData = marker_blob(&other.marker);
                // SAFETY: both owned marker buffers remain alive.
                assert!(!unsafe { pair.matches_row(slot, &row) });
            });
        }
    }
}
