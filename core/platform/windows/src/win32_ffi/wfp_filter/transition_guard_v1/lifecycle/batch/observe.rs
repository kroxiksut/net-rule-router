//! Readback of reserved batch keys, without an inventory or ownership claim.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectState {
    Missing,
    Exact,
    DifferentRow,
    DifferentAcl,
}

/// Diagnostic evidence about fixed keys. Even all Exact entries and no
/// occupied reserved slots say nothing about other keys in the sublayer,
/// and cannot authorize hold, verification or release.
#[derive(Debug, PartialEq, Eq)]
struct ExactKeyObservation {
    sublayer: ObjectState,
    filters: Vec<(GUID, ObjectState)>,
    occupied_reserved: Vec<GUID>,
}

trait KeyReader: TransactionEngine {
    fn observe_sublayer(&mut self, batch: &BoundBatch) -> Result<ObjectState, PlatformError>;
    fn observe_filter(
        &mut self,
        pair: &BoundPair,
        slot: Slot,
    ) -> Result<ObjectState, PlatformError>;
    fn reserved_key_in_use(&mut self, key: GUID) -> Result<bool, PlatformError>;
}

fn observe(
    reader: &mut impl KeyReader,
    batch: &BoundBatch,
) -> Result<ExactKeyObservation, PlatformError> {
    in_transaction(reader, Access::Read, |reader| {
        let sublayer = reader.observe_sublayer(batch)?;
        let mut filters = Vec::with_capacity(batch.pairs.len() * 2);
        for pair in &batch.pairs {
            for slot in [Slot::Permit, Slot::Block] {
                filters.push((pair.key(slot), reader.observe_filter(pair, slot)?));
            }
        }
        let mut occupied_reserved = Vec::new();
        for key in batch
            .reserved_keys()
            .filter(|key| !batch.keys().any(|expected| key == &expected))
        {
            if reader.reserved_key_in_use(key)? {
                occupied_reserved.push(key);
            }
        }
        Ok(ExactKeyObservation {
            sublayer,
            filters,
            occupied_reserved,
        })
    })
}

fn object_state<T>(
    row: Option<&T>,
    matches: impl FnOnce(&T) -> bool,
    check_acl: impl FnOnce() -> Result<bool, PlatformError>,
) -> Result<ObjectState, PlatformError> {
    Ok(match row {
        None => ObjectState::Missing,
        Some(row) if matches(row) => {
            if check_acl()? {
                ObjectState::Exact
            } else {
                ObjectState::DifferentAcl
            }
        }
        Some(_) => ObjectState::DifferentRow,
    })
}

// Compiled only for Windows tests. This is a read-only observation and is
// intentionally unconnected to BatchEngine and ReleaseEngine.
fn observe_native(batch: &BoundBatch) -> Result<ExactKeyObservation, PlatformError> {
    with_session(Layout::Legacy, |engine| observe(engine, batch))
}

impl KeyReader for NativeEngine<'_> {
    fn observe_sublayer(&mut self, batch: &BoundBatch) -> Result<ObjectState, PlatformError> {
        let row = self.sublayer_at(SUBLAYER)?;
        object_state(
            row.as_ref().map(OwnedRow::as_ref),
            |row| batch.matches_sublayer(row),
            || self.verify_acl(AclObject::Sublayer(SUBLAYER)),
        )
    }

    fn observe_filter(
        &mut self,
        pair: &BoundPair,
        slot: Slot,
    ) -> Result<ObjectState, PlatformError> {
        let key = pair.key(slot);
        let row = self.filter(key)?;
        object_state(
            row.as_ref().map(OwnedRow::as_ref),
            // SAFETY: the BFE row allocation stays live throughout inspection.
            |row| unsafe { pair.matches_row(slot, row) },
            || self.verify_acl(AclObject::Filter(key)),
        )
    }

    fn reserved_key_in_use(&mut self, key: GUID) -> Result<bool, PlatformError> {
        self.filter(key).map(|row| row.is_some())
    }
}

fn fixture_batch() -> BoundBatch {
    BoundBatch::new(
        7,
        1,
        [1; 32],
        vec![Scope {
            sid: "S-1-5-21-1-2-3-1000",
            destination: "192.0.2.55".parse().expect("address"),
            old_luid: Some(19),
            new_luid: Some(19),
        }],
    )
    .expect("fixture batch")
}

#[derive(Default)]
struct Fixture {
    active: bool,
    commits: usize,
    aborts: usize,
    occupied: Option<GUID>,
    unreadable: Option<GUID>,
    spare_reads: Vec<GUID>,
}

impl TransactionEngine for Fixture {
    fn begin(&mut self, access: Access) -> Result<(), PlatformError> {
        assert_eq!(access, Access::Read);
        assert!(!self.active);
        self.active = true;
        Ok(())
    }

    fn commit(&mut self) -> Result<(), PlatformError> {
        assert!(self.active);
        self.active = false;
        self.commits += 1;
        Ok(())
    }

    fn abort(&mut self) {
        assert!(self.active);
        self.active = false;
        self.aborts += 1;
    }
}

impl KeyReader for Fixture {
    fn observe_sublayer(&mut self, _: &BoundBatch) -> Result<ObjectState, PlatformError> {
        assert!(self.active);
        Ok(ObjectState::Exact)
    }

    fn observe_filter(&mut self, _: &BoundPair, slot: Slot) -> Result<ObjectState, PlatformError> {
        assert!(self.active);
        Ok(if slot == Slot::Permit {
            ObjectState::Exact
        } else {
            ObjectState::DifferentAcl
        })
    }

    fn reserved_key_in_use(&mut self, key: GUID) -> Result<bool, PlatformError> {
        assert!(self.active);
        self.spare_reads.push(key);
        if self.unreadable == Some(key) {
            return Err(unconfirmed("test access denied"));
        }
        Ok(self.occupied == Some(key))
    }
}

#[test]
fn all_reserved_keys_are_observed_before_read_transaction_commits() {
    let batch = fixture_batch();
    let occupied = batch.reserved_keys().last().expect("spare");
    let mut fixture = Fixture {
        occupied: Some(occupied),
        ..Fixture::default()
    };
    let result = observe(&mut fixture, &batch).expect("key observations");
    let keys = batch.keys().collect::<Vec<_>>();
    assert_eq!(result.sublayer, ObjectState::Exact);
    assert_eq!(
        result.filters,
        [
            (keys[0], ObjectState::Exact),
            (keys[1], ObjectState::DifferentAcl)
        ]
    );
    assert_eq!(result.occupied_reserved, [occupied]);
    assert_eq!(fixture.spare_reads.len(), SLOT_COUNT - keys.len());
    assert_eq!((fixture.commits, fixture.aborts), (1, 0));
}

#[test]
fn unreadable_reserved_key_aborts_and_cannot_look_absent() {
    let batch = fixture_batch();
    let mut fixture = Fixture {
        unreadable: batch.reserved_keys().last(),
        ..Fixture::default()
    };
    assert!(observe(&mut fixture, &batch).is_err());
    assert_eq!((fixture.commits, fixture.aborts), (0, 1));
}

#[test]
fn a_matching_row_only_counts_as_exact_with_its_acl() {
    // Compile the actual read-only Windows entry without opening BFE.
    let _: fn(&BoundBatch) -> Result<ExactKeyObservation, PlatformError> = observe_native;
    assert_eq!(
        object_state::<u8>(None, |_| true, || panic!("missing row")).expect("missing"),
        ObjectState::Missing
    );
    assert_eq!(
        object_state(Some(&1), |_| false, || panic!("wrong row")).expect("mismatch"),
        ObjectState::DifferentRow
    );
    assert_eq!(
        object_state(Some(&1), |_| true, || Ok(false)).expect("different ACL"),
        ObjectState::DifferentAcl
    );
    assert!(object_state(Some(&1), |_| true, || Err(unconfirmed("unreadable ACL"))).is_err());
    assert_eq!(
        object_state(Some(&1), |_| true, || Ok(true)).expect("exact"),
        ObjectState::Exact
    );
}
