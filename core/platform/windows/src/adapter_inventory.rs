//! Windows diagnostic adapter inventory source.

use nrr_platform_api::adapter_inventory::{AdapterInventory, AdapterInventorySource};

pub struct WindowsAdapterInventorySource;

impl AdapterInventorySource for WindowsAdapterInventorySource {
    fn read_inventory(&self) -> AdapterInventory {
        #[cfg(windows)]
        {
            crate::win32_ffi::adapters::enumerate_adapter_inventory()
        }
        #[cfg(not(windows))]
        {
            use nrr_platform_api::adapter_inventory::UnsupportedAdapterInventorySource;

            UnsupportedAdapterInventorySource.read_inventory()
        }
    }
}
