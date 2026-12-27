#![no_main]

use libfuzzer_sys::fuzz_target;
use nrr_platform_linux::nft_apply::matches_managed_policy_bytes;
use nrr_platform_linux::nft_ir::{NftFamily, NftMatch, NftRule, NftRuleset, NftVerdict};

fuzz_target!(|bytes: &[u8]| {
    let mut ruleset = NftRuleset {
        family: NftFamily::Inet,
        table: "nrr".into(),
        chain: "output".into(),
        rules: Vec::new(),
        forward: Vec::new(),
    };
    let _ = matches_managed_policy_bytes(&ruleset, bytes);
    ruleset.rules.push(NftRule {
        matches: vec![
            NftMatch::SkUid(1001),
            NftMatch::DstV4 {
                net: [192, 0, 2, 1].into(),
                prefix: 32,
            },
        ],
        verdict: NftVerdict::Drop,
        comment: "test".into(),
    });
    let _ = matches_managed_policy_bytes(&ruleset, bytes);
});
