#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() <= 32 * 1024 {
        nrr_platform_linux::route_table::fuzz_lookup_interface(data);
    }
});
