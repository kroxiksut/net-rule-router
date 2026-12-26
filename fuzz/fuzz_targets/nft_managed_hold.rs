#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_platform_api::enforcement::UserPrincipal;
use nrr_platform_linux::nft_managed_hold::{NftManagedHoldPlan, MAX_LISTING_BYTES};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= MAX_LISTING_BYTES {
        let scope = [(
            UserPrincipal::from_linux_uid(1001),
            std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
        )];
        if let Ok(plan) = NftManagedHoldPlan::new([7; 32], &scope) {
            let _ = plan.matches_listing_bytes(bytes);
        }
    }
});
