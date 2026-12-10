#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    // The D-Bus primary header is fixed-size. The parser must never panic on
    // a truncated header or on attacker-controlled lengths and byte order.
    if bytes.len() <= 16 {
        let _ = zbus::message::PrimaryHeader::parse_with_len(bytes);
    }
});
