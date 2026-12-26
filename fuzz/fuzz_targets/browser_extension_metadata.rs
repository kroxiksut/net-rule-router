#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_platform_api::browser_extension_inventory::fuzz_extension_metadata;

fuzz_target!(|bytes: &[u8]| {
    fuzz_extension_metadata(bytes);
});
