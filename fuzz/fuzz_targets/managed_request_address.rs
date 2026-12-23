#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_domain::managed_policy_request::{ManagedRequestAddress, MAX_REQUEST_ADDRESS_INPUT_BYTES};

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_REQUEST_ADDRESS_INPUT_BYTES {
        return;
    }
    if let Ok(value) = std::str::from_utf8(data) {
        if let Some(address) = ManagedRequestAddress::parse(value) {
            assert_eq!(ManagedRequestAddress::parse(address.value()), Some(address));
        }
    }
});
