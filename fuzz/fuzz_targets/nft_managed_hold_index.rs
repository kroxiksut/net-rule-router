#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_platform_linux::nft_managed_hold::{fuzz_table_index, MAX_LISTING_BYTES};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= MAX_LISTING_BYTES {
        let _ = fuzz_table_index(bytes);
    }
});
