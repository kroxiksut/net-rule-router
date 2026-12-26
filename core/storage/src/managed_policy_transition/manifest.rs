//! Bounded, versioned storage for the exact plans a transition must reconcile.
//! The platform owns the plan encoding and must verify it against the live OS.

use nrr_domain::user_principal::UserPrincipal;

use crate::error::{StorageError, StorageResult};

const MAGIC: &[u8] = b"NRRM\x01";
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SUBJECTS: usize = 256;
const MAX_PLAN_BYTES: usize = 256 * 1024;

/// A platform's versioned, replayable plans for one actual OS principal.
/// An empty policy must have a nonempty encoding of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedTransitionSubject {
    pub principal: UserPrincipal,
    pub previous_plan: Vec<u8>,
    pub proposed_plan: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedTransitionManifest {
    format: String,
    subjects: Vec<ManagedTransitionSubject>,
}

impl ManagedTransitionManifest {
    pub fn new(format: String, mut subjects: Vec<ManagedTransitionSubject>) -> StorageResult<Self> {
        if format.is_empty()
            || format.len() > 64
            || !format
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || subjects.is_empty()
            || subjects.len() > MAX_SUBJECTS
        {
            return Err(invalid());
        }
        subjects.sort_by(|a, b| a.principal.as_stored().cmp(b.principal.as_stored()));
        let mut size = MAGIC.len() + 8 + format.len();
        let mut last = None;
        for subject in &subjects {
            let principal = subject.principal.as_stored();
            if !subject.principal.has_valid_os_user_key()
                || principal.len() > 184
                || last == Some(principal)
                || subject.previous_plan.is_empty()
                || subject.proposed_plan.is_empty()
                || subject.previous_plan.len() > MAX_PLAN_BYTES
                || subject.proposed_plan.len() > MAX_PLAN_BYTES
            {
                return Err(invalid());
            }
            size +=
                12 + principal.len() + subject.previous_plan.len() + subject.proposed_plan.len();
            if size > MAX_MANIFEST_BYTES {
                return Err(invalid());
            }
            last = Some(principal);
        }
        Ok(Self { format, subjects })
    }

    pub fn format(&self) -> &str {
        &self.format
    }

    pub fn subjects(&self) -> &[ManagedTransitionSubject] {
        &self.subjects
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        put(&mut bytes, self.format.as_bytes());
        bytes.extend_from_slice(&(self.subjects.len() as u32).to_be_bytes());
        for subject in &self.subjects {
            put(&mut bytes, subject.principal.as_stored().as_bytes());
            put(&mut bytes, &subject.previous_plan);
            put(&mut bytes, &subject.proposed_plan);
        }
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> StorageResult<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES || !bytes.starts_with(MAGIC) {
            return Err(invalid());
        }
        let mut remaining = &bytes[MAGIC.len()..];
        let format = std::str::from_utf8(take(&mut remaining, 64)?)
            .map_err(|_| invalid())?
            .to_owned();
        let count = read_u32(&mut remaining)? as usize;
        if count == 0 || count > MAX_SUBJECTS {
            return Err(invalid());
        }
        let mut subjects = Vec::with_capacity(count);
        for _ in 0..count {
            let principal =
                std::str::from_utf8(take(&mut remaining, 184)?).map_err(|_| invalid())?;
            let principal = UserPrincipal::from_stored(principal).map_err(|_| invalid())?;
            subjects.push(ManagedTransitionSubject {
                principal,
                previous_plan: take(&mut remaining, MAX_PLAN_BYTES)?.to_vec(),
                proposed_plan: take(&mut remaining, MAX_PLAN_BYTES)?.to_vec(),
            });
        }
        if !remaining.is_empty() {
            return Err(invalid());
        }
        let manifest = Self::new(format, subjects)?;
        if manifest.encode() != bytes {
            return Err(invalid());
        }
        Ok(manifest)
    }
}

fn put(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
    bytes.extend_from_slice(value);
}

fn read_u32(bytes: &mut &[u8]) -> StorageResult<u32> {
    let (head, tail) = bytes.split_at_checked(4).ok_or_else(invalid)?;
    let value = u32::from_be_bytes(head.try_into().map_err(|_| invalid())?);
    *bytes = tail;
    Ok(value)
}

fn take<'a>(bytes: &mut &'a [u8], limit: usize) -> StorageResult<&'a [u8]> {
    let size = read_u32(bytes)? as usize;
    if size > limit {
        return Err(invalid());
    }
    let (head, tail) = bytes.split_at_checked(size).ok_or_else(invalid)?;
    *bytes = tail;
    Ok(head)
}

fn invalid() -> StorageError {
    StorageError::Internal("invalid managed transition manifest".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(uid: u32) -> ManagedTransitionSubject {
        ManagedTransitionSubject {
            principal: UserPrincipal::from_linux_uid(uid),
            previous_plan: vec![1],
            proposed_plan: vec![2],
        }
    }

    #[test]
    fn manifest_rejects_duplicate_subjects_and_noncanonical_or_truncated_bytes() {
        assert!(
            ManagedTransitionManifest::new("test-v1".into(), vec![subject(1), subject(1)]).is_err()
        );
        let manifest =
            ManagedTransitionManifest::new("test-v1".into(), vec![subject(2), subject(1)])
                .expect("manifest");
        let bytes = manifest.encode();
        assert_eq!(
            ManagedTransitionManifest::decode(&bytes).expect("decode"),
            manifest
        );
        for end in 0..bytes.len() {
            assert!(ManagedTransitionManifest::decode(&bytes[..end]).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(ManagedTransitionManifest::decode(&trailing).is_err());
    }
}
