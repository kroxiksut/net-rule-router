//! Test-only bound sets. No Windows port attests complete sublayer inventory.

use super::super::restricted_acl::Descriptor;
use super::v2::AclObject;
use super::*;
mod native_delete;
mod observe;

const MAX_PAIRS: usize = 16;
const SLOT_COUNT: usize = MAX_PAIRS * 4;
const SLOT_BITS: u32 = SLOT_COUNT.trailing_zeros();
const NAMESPACE: u128 = 0x4822_7fa7_5b31_40ed << 64;
pub(super) const SUBLAYER: GUID = GUID::from_u128(0x4822_7fa7_5b2e_40ed_804d_58a3_3279_2076);
const SUBLAYER_SLOT: u8 = u8::MAX;

struct Scope<'a> {
    sid: &'a str,
    destination: IpAddr,
    old_luid: Option<u64>,
    new_luid: Option<u64>,
}

struct BoundBatch {
    base: u128,
    pairs: Vec<BoundPair>,
    marker: [u8; 52],
    object_acl: Descriptor,
}

struct BoundPair {
    expected: ExpectedPairV1,
    marker: [u8; 52],
}

impl BoundPair {
    fn layout<'a>(&'a self, acl: &'a Descriptor) -> Layout<'a> {
        Layout::Batch {
            marker: &self.marker,
            acl,
        }
    }

    fn key(&self, slot: Slot) -> GUID {
        let [permit, block, _, _] = self.expected.keys();
        if slot == Slot::Permit {
            permit
        } else {
            block
        }
    }

    // The row and its pointed-to buffers must be live native WFP data.
    unsafe fn matches_row(&self, slot: Slot, row: &FWPM_FILTER0) -> bool {
        let luid = (slot == Slot::Permit).then_some(self.expected.approved_luid);
        // SAFETY: the caller keeps the row and its condition/value buffers live.
        unsafe {
            self.expected
                .matches_row(row, self.key(slot), luid, SUBLAYER, &self.marker)
        }
    }
}

impl BoundBatch {
    fn layout(&self) -> Layout<'_> {
        Layout::Batch {
            marker: &self.marker,
            acl: &self.object_acl,
        }
    }

    fn new(
        attempt: u64,
        binding_version: u8,
        nonce: [u8; 32],
        mut scopes: Vec<Scope<'_>>,
    ) -> Result<Self, PlatformError> {
        if attempt == 0
            || attempt > u64::MAX >> SLOT_BITS
            || !(1..=MAX_PAIRS).contains(&scopes.len())
            || binding_version != 1
            || nonce == [0; 32]
        {
            return Err(unconfirmed("unsupported batch binding or scope count"));
        }
        scopes.sort_unstable_by_key(|scope| (scope.sid, scope.destination));
        if scopes
            .windows(2)
            .any(|pair| pair[0].sid == pair[1].sid && pair[0].destination == pair[1].destination)
        {
            return Err(unconfirmed(
                "duplicate principal and destination in guard batch",
            ));
        }
        let base = NAMESPACE | (u128::from(attempt) << SLOT_BITS);
        let mut marker = [0; 52];
        marker[0] = 2;
        marker[1] = binding_version;
        marker[2..18].copy_from_slice(&base.to_be_bytes());
        marker[18..50].copy_from_slice(&nonce);
        marker[50] = scopes.len() as u8;
        marker[51] = SUBLAYER_SLOT;
        let mut pairs = Vec::with_capacity(scopes.len());
        for (index, scope) in scopes.into_iter().enumerate() {
            let mut expected = ExpectedPairV1::new(
                attempt,
                scope.sid,
                scope.destination,
                scope.old_luid,
                scope.new_luid,
            )?;
            expected.base = base + (index as u128) * 4;
            let mut pair_marker = marker;
            pair_marker[51] = index as u8;
            pairs.push(BoundPair {
                expected,
                marker: pair_marker,
            });
        }
        Ok(Self {
            base,
            pairs,
            marker,
            object_acl: Descriptor::restricted()?,
        })
    }

    fn keys(&self) -> impl Iterator<Item = GUID> + '_ {
        self.pairs
            .iter()
            .flat_map(|pair| [pair.key(Slot::Permit), pair.key(Slot::Block)])
    }

    fn reserved_keys(&self) -> impl Iterator<Item = GUID> + '_ {
        (0..SLOT_COUNT).map(|slot| GUID::from_u128(self.base + slot as u128))
    }

    fn matches_inventory(&self, inventory: &[GUID]) -> bool {
        inventory.len() == self.pairs.len() * 2 && self.keys().all(|key| inventory.contains(&key))
    }

    fn matches_sublayer(&self, row: &FWPM_SUBLAYER0) -> bool {
        row.subLayerKey == SUBLAYER
            && row.weight == SUBLAYER_WEIGHT
            && row.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
            && row.providerKey.is_null()
            && provider_data_matches(&row.providerData, &self.marker)
    }
}

trait BatchWriter: TransactionEngine {
    fn sublayer_exists(&mut self) -> Result<bool, PlatformError>;
    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError>;
    fn add_sublayer(&mut self, batch: &BoundBatch) -> Result<(), PlatformError>;
    fn add_filter(
        &mut self,
        pair: &BoundPair,
        slot: Slot,
        acl: &Descriptor,
    ) -> Result<(), PlatformError>;
}

trait BatchEngine: TransactionEngine {
    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError>;
    fn verify_sublayer(&mut self, batch: &BoundBatch) -> Result<bool, PlatformError>;
    /// Full inventory of the dedicated sublayer, irrespective of key, layer,
    /// flag or provider. Unknown coverage must return Err, even when all
    /// requested keys are visible. A native reader must bound the search.
    fn complete_sublayer_keys(&mut self) -> Result<Vec<GUID>, PlatformError>;
    fn verify_filter(&mut self, pair: &BoundPair, slot: Slot) -> Result<bool, PlatformError>;
    fn verify_acl(&mut self, object: AclObject) -> Result<bool, PlatformError>;
}

trait ReleaseEngine: BatchEngine {
    /// Require independently verified ownership continuity, journal release
    /// authorization, and live replacement protection for this exact batch.
    /// The replacement must remain valid through transaction commit.
    fn verify_release_authority(&mut self, batch: &BoundBatch) -> Result<(), PlatformError>;

    /// Stage deletion of exactly this verified key in the open transaction.
    fn delete_filter(&mut self, key: GUID) -> Result<(), PlatformError>;
    /// Stage deletion of this sublayer in the open transaction. Any remaining
    /// reference must fail, including a reference invisible to enumeration.
    /// The operation must never cascade to other objects.
    fn delete_sublayer(&mut self, key: GUID) -> Result<(), PlatformError>;
}

// This synthetic boundary has no native implementation. It does not grant
// release authority: ownership continuity, the reconciled journal phase, and
// current replacement protection remain external prerequisites.
fn release(engine: &mut impl ReleaseEngine, batch: &BoundBatch) -> Result<(), PlatformError> {
    in_transaction(engine, Access::Write, |engine| {
        verify_exact_objects(engine, batch)?;
        engine.verify_release_authority(batch)?;
        for key in batch.keys() {
            engine.delete_filter(key)?;
        }
        // BFE reference integrity, rather than a possibly filtered
        // enumeration, is the last veto before committing the removals.
        engine.delete_sublayer(SUBLAYER)
    })
}

fn create(engine: &mut impl BatchWriter, batch: &BoundBatch) -> Result<(), PlatformError> {
    in_transaction(engine, Access::Write, |engine| {
        if engine.sublayer_exists()? {
            return Err(unconfirmed("reserved batch sublayer already exists"));
        }
        for key in batch.reserved_keys() {
            if engine.key_exists(key)? {
                return Err(unconfirmed("reserved batch key already exists"));
            }
        }
        engine.add_sublayer(batch)?;
        for pair in &batch.pairs {
            engine.add_filter(pair, Slot::Permit, &batch.object_acl)?;
            engine.add_filter(pair, Slot::Block, &batch.object_acl)?;
        }
        Ok(())
    })
}

// Test-only adapter. A successful commit can leave a persistent hold even
// if the reply is lost. No code here attempts compensating deletion.
impl BatchWriter for NativeEngine<'_> {
    fn sublayer_exists(&mut self) -> Result<bool, PlatformError> {
        self.sublayer_at(SUBLAYER).map(|row| row.is_some())
    }

    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError> {
        self.filter(key).map(|row| row.is_some())
    }

    fn add_sublayer(&mut self, batch: &BoundBatch) -> Result<(), PlatformError> {
        let pair = batch
            .pairs
            .first()
            .ok_or_else(|| unconfirmed("empty guard batch"))?;
        GuardEngine::add_sublayer(&mut NativeEngine(self.0, batch.layout()), &pair.expected)
    }

    fn add_filter(
        &mut self,
        pair: &BoundPair,
        slot: Slot,
        acl: &Descriptor,
    ) -> Result<(), PlatformError> {
        GuardEngine::add_filter(
            &mut NativeEngine(self.0, pair.layout(acl)),
            &pair.expected,
            slot,
        )
    }
}

fn create_native(batch: &BoundBatch) -> Result<(), PlatformError> {
    with_session(Layout::Legacy, |engine| create(engine, batch))
}

fn verify(engine: &mut impl BatchEngine, batch: &BoundBatch) -> Result<(), PlatformError> {
    in_transaction(engine, Access::Read, |engine| {
        if !batch.matches_inventory(&engine.complete_sublayer_keys()?) {
            return Err(unconfirmed("different or incomplete guard batch sublayer"));
        }
        verify_exact_objects(engine, batch)
    })
}

fn verify_exact_objects(
    engine: &mut impl BatchEngine,
    batch: &BoundBatch,
) -> Result<(), PlatformError> {
    if !engine.verify_sublayer(batch)? || !engine.verify_acl(AclObject::Sublayer(SUBLAYER))? {
        return Err(unconfirmed("guard batch sublayer or ACL mismatch"));
    }
    for pair in &batch.pairs {
        for slot in [Slot::Permit, Slot::Block] {
            if !engine.verify_filter(pair, slot)?
                || !engine.verify_acl(AclObject::Filter(pair.key(slot)))?
            {
                return Err(unconfirmed("guard batch filter or ACL mismatch"));
            }
        }
    }
    for key in batch
        .reserved_keys()
        .filter(|key| !batch.keys().any(|expected| key == &expected))
    {
        if engine.key_exists(key)? {
            return Err(unconfirmed("unexpected object at unused guard batch key"));
        }
    }
    Ok(())
}

#[path = "batch_tests.rs"]
mod tests;
