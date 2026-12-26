#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_platform_api::enforcement::managed_plan::{decode, MAX_PLAN_BYTES};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= MAX_PLAN_BYTES {
        let _ = decode(bytes);
    }
});
