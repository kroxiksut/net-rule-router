//! Bind hold mutations to the boot and network namespace in which they began.
//!
//! The namespace descriptor stays open through the operation so its identity
//! cannot be recycled while the mutation is in progress. This gate serializes
//! this process only. The service must also hold its daemon and journal locks
//! across the whole attempt before using these primitives in production.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};

use super::NftApplyError;

static MUTATION: Mutex<()> = Mutex::new(());

fn rejected(detail: &str) -> NftApplyError {
    NftApplyError::Rejected {
        detail: detail.to_owned(),
    }
}

/// Observed kernel identity, not ownership or release authority. A caller must
/// retain this binding with its independently authorized attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftManagedHoldBinding {
    boot_id: String,
    namespace_device: u64,
    namespace_inode: u64,
}

impl NftManagedHoldBinding {
    /// Capture the current calling thread's network namespace and kernel boot.
    pub fn capture() -> Result<Self, NftApplyError> {
        Self::observe().map(|(binding, _namespace)| binding)
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn namespace_device(&self) -> u64 {
        self.namespace_device
    }

    pub fn namespace_inode(&self) -> u64 {
        self.namespace_inode
    }

    /// Stable, versioned correlation value for the durable transition journal.
    /// A matching fingerprint does not establish ownership of an nft table.
    pub fn journal_fingerprint(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"NRR-linux-nft-managed-hold-context-v1");
        hash.update(self.boot_id.as_bytes());
        hash.update(self.namespace_device.to_be_bytes());
        hash.update(self.namespace_inode.to_be_bytes());
        hash.finalize().into()
    }

    fn observe() -> Result<(Self, File), NftApplyError> {
        let mut boot_id = String::new();
        File::open("/proc/sys/kernel/random/boot_id")
            .and_then(|file| file.take(38).read_to_string(&mut boot_id))
            .map_err(|_| rejected("cannot read kernel boot identity"))?;
        let boot_id = boot_id.strip_suffix('\n').unwrap_or(&boot_id);
        let valid = boot_id.len() == 36
            && boot_id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
            && boot_id
                .bytes()
                .any(|byte| matches!(byte, b'1'..=b'9' | b'a'..=b'f'));
        if !valid {
            return Err(rejected("kernel boot identity is invalid"));
        }
        let namespace = File::open("/proc/thread-self/ns/net")
            .map_err(|_| rejected("cannot open the current network namespace"))?;
        let metadata = namespace
            .metadata()
            .map_err(|_| rejected("cannot identify the current network namespace"))?;
        if metadata.ino() == 0 {
            return Err(rejected("network namespace identity is invalid"));
        }
        Ok((
            Self {
                boot_id: boot_id.to_owned(),
                namespace_device: metadata.dev(),
                namespace_inode: metadata.ino(),
            },
            namespace,
        ))
    }
}

pub(super) struct HoldMutation<'a> {
    binding: &'a NftManagedHoldBinding,
    _namespace: File,
    _serial: MutexGuard<'static, ()>,
}

impl<'a> HoldMutation<'a> {
    pub(super) fn begin(binding: &'a NftManagedHoldBinding) -> Result<Self, NftApplyError> {
        // A callback must not re-enter release or wait on its own lock.
        let serial = MUTATION
            .try_lock()
            .map_err(|_| rejected("another managed hold mutation is in progress"))?;
        let (observed, namespace) = NftManagedHoldBinding::observe()?;
        if &observed != binding {
            return Err(rejected("managed hold boot or network namespace changed"));
        }
        Ok(Self {
            binding,
            _namespace: namespace,
            _serial: serial,
        })
    }

    pub(super) fn verify(&self) -> Result<(), NftApplyError> {
        if &NftManagedHoldBinding::capture()? != self.binding {
            return Err(rejected("managed hold boot or network namespace changed"));
        }
        Ok(())
    }
}

// Fake nft fixtures share the process gate but must not contend with one another.
#[cfg(test)]
pub(crate) fn test_serial() -> MutexGuard<'static, ()> {
    static TEST_SERIAL: Mutex<()> = Mutex::new(());
    TEST_SERIAL.lock().expect("test serialization")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binding_from_another_boot_or_namespace_cannot_start_a_mutation() {
        let _serial = test_serial();
        let binding = NftManagedHoldBinding::capture().expect("kernel identity");
        let fingerprint = binding.journal_fingerprint();
        let mut wrong_boot = binding.clone();
        wrong_boot.boot_id.push('x');
        let mut wrong_namespace = binding;
        wrong_namespace.namespace_inode ^= 1;
        for stale in [wrong_boot, wrong_namespace] {
            assert_ne!(stale.journal_fingerprint(), fingerprint);
            assert!(HoldMutation::begin(&stale).is_err());
        }
    }
}
