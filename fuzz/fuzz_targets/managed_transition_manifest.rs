#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_storage::managed_policy_transition::{
    fuzz_managed_transition_manifest, MAX_MANIFEST_BYTES,
};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= MAX_MANIFEST_BYTES {
        fuzz_managed_transition_manifest(bytes);
    }
});
