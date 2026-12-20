use std::net::Ipv4Addr;

/// Compare host conditions across the single-address and packed WFP forms.
pub(crate) fn same_v4_hosts(
    single_a: Option<Ipv4Addr>,
    set_a: &[Ipv4Addr],
    single_b: Option<Ipv4Addr>,
    set_b: &[Ipv4Addr],
) -> bool {
    let hosts = |single: Option<Ipv4Addr>, set: &[Ipv4Addr]| {
        single
            .into_iter()
            .chain(set.iter().copied())
            .collect::<std::collections::BTreeSet<_>>()
    };
    hosts(single_a, set_a) == hosts(single_b, set_b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_packed_host_matches_the_native_single_host_form() {
        let host = Ipv4Addr::new(192, 0, 2, 1);
        assert!(same_v4_hosts(Some(host), &[], None, &[host]));
        assert!(!same_v4_hosts(Some(host), &[], None, &[]));
    }

    #[test]
    fn host_conditions_are_unordered() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        assert!(same_v4_hosts(None, &[a, b], None, &[b, a]));
        assert!(!same_v4_hosts(None, &[a, b], None, &[a]));
    }
}
