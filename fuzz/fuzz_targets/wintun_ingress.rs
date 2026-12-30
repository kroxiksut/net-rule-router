#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../core/platform/windows/src/fake_ip/packet_relay/markers.rs"]
mod markers;

fuzz_target!(|packet: &[u8]| {
    if let Some(slot) = markers::slot(packet, b"TestRun0001", false) {
        assert!(slot < 64);
        // A new run must reject every transaction ID from the previous one.
        if slot % 4 != 3 {
            assert_eq!(markers::slot(packet, b"TestRun0002", false), None);
        }
    }
});
