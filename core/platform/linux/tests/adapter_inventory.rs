use nrr_platform_api::adapter_inventory::{AdapterInventory, AdapterInventorySource};
use nrr_platform_linux::adapter_inventory::LinuxAdapterInventorySource;

#[cfg(not(target_os = "linux"))]
#[test]
fn linux_inventory_is_unavailable_without_linux() {
    use nrr_platform_api::error::PlatformError;

    assert!(matches!(
        LinuxAdapterInventorySource.read_inventory(),
        AdapterInventory::Unavailable(PlatformError::NotSupported { .. })
    ));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a Linux test host with a readable sysfs adapter inventory"]
fn linux_inventory_port_reads_the_live_source() {
    let source: &dyn AdapterInventorySource = &LinuxAdapterInventorySource;
    assert!(matches!(
        source.read_inventory(),
        AdapterInventory::Complete(_) | AdapterInventory::Partial(_)
    ));
}
