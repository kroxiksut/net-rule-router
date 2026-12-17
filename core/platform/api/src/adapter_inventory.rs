//! Passive observation of the membership reported by an adapter source.

pub use crate::adapters::AdapterInventory;
use crate::error::PlatformError;

pub trait AdapterInventorySource: Send + Sync {
    /// Reads the source's observed rows. Completeness describes the traversal
    /// of those rows. Field validity, topology coherence and adapter absence
    /// require separate evidence.
    fn read_inventory(&self) -> AdapterInventory;
}

/// Diagnostic source for platforms without an adapter inventory mechanism.
pub struct UnsupportedAdapterInventorySource;

impl AdapterInventorySource for UnsupportedAdapterInventorySource {
    fn read_inventory(&self) -> AdapterInventory {
        AdapterInventory::Unavailable(PlatformError::NotSupported {
            reason: "diagnostic adapter inventory is unsupported on this platform",
        })
    }
}
