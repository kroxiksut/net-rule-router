#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_service_runtime::dns_resolver_ports::fuzz_doh_headers;

fuzz_target!(|data: &[u8]| {
    fuzz_doh_headers(data);
});
