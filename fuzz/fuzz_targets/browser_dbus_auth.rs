#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= 4096 {
        zbus::connection::handshake::nrr_fuzz_commands(bytes, false);
        zbus::connection::handshake::nrr_fuzz_commands(bytes, true);
    }
});
