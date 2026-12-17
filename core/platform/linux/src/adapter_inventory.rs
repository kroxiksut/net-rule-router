//! Linux diagnostic adapter inventory source.

use nrr_platform_api::adapter_inventory::{AdapterInventory, AdapterInventorySource};

pub struct LinuxAdapterInventorySource;

impl AdapterInventorySource for LinuxAdapterInventorySource {
    fn read_inventory(&self) -> AdapterInventory {
        #[cfg(target_os = "linux")]
        {
            crate::adapters::collect_adapter_inventory()
        }
        #[cfg(not(target_os = "linux"))]
        {
            use nrr_platform_api::adapter_inventory::UnsupportedAdapterInventorySource;

            UnsupportedAdapterInventorySource.read_inventory()
        }
    }
}
