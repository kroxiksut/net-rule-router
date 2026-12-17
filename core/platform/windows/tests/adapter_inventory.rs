use nrr_platform_api::adapter_inventory::{AdapterInventory, AdapterInventorySource};
use nrr_platform_windows::adapter_inventory::WindowsAdapterInventorySource;

#[cfg(not(windows))]
#[test]
fn windows_inventory_is_unavailable_without_windows() {
    use nrr_platform_api::error::PlatformError;

    assert!(matches!(
        WindowsAdapterInventorySource.read_inventory(),
        AdapterInventory::Unavailable(PlatformError::NotSupported { .. })
    ));
}

#[cfg(windows)]
#[test]
#[ignore = "requires a Windows test host with a readable IP Helper adapter inventory"]
fn windows_inventory_port_reads_the_live_source() {
    let source: &dyn AdapterInventorySource = &WindowsAdapterInventorySource;
    assert!(matches!(
        source.read_inventory(),
        AdapterInventory::Complete(_) | AdapterInventory::Partial(_)
    ));
}
