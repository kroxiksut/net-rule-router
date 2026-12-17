use nrr_platform_api::adapter_inventory::{
    AdapterInventory, AdapterInventorySource, UnsupportedAdapterInventorySource,
};
use nrr_platform_api::adapters::{AdapterEventSource, MockAdapterEventSource};
use nrr_platform_api::error::PlatformError;

#[test]
fn unsupported_inventory_stays_unavailable_with_an_empty_legacy_listing() {
    let legacy = MockAdapterEventSource::new();
    assert!(legacy.enumerate_all().is_ok_and(|rows| rows.is_empty()));

    let source: &dyn AdapterInventorySource = &UnsupportedAdapterInventorySource;
    assert!(matches!(
        source.read_inventory(),
        AdapterInventory::Unavailable(PlatformError::NotSupported { .. })
    ));
}
