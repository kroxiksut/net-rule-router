#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_shared::initiator_evidence::{CandidateId, Hostname};

fuzz_target!(|data: &[u8]| {
    // The longest accepted text is a 254-byte hostname with a root dot.
    // Include one extra byte to exercise both validators' rejection paths.
    if data.len() > 255 {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(hostname) = Hostname::new(text) {
        let canonical = hostname.as_str();
        assert!(canonical.len() <= 253);
        assert!(!canonical.ends_with('.'));
        assert!(!canonical.bytes().any(|byte| byte.is_ascii_uppercase()));
        assert!(Hostname::new(canonical).is_some_and(|again| again == hostname));
    }
    let _ = CandidateId::new(text);
});
