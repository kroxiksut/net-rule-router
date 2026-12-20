#[derive(Default)]
pub(super) struct EgressSample {
    pub(super) on_secondary: usize,
    pub(super) elsewhere: usize,
    pub(super) unavailable: usize,
    pub(super) skipped: usize,
}

pub(super) fn sample_first_contact_egress(
    destinations: impl IntoIterator<Item = std::net::IpAddr>,
    secondary: std::num::NonZeroU64,
    mut observe: impl FnMut(std::net::IpAddr) -> Option<std::num::NonZeroU64>,
    expired: impl Fn() -> bool,
) -> [EgressSample; 2] {
    const MAX_LOOKUPS: usize = 8;
    let mut counts = [EgressSample::default(), EgressSample::default()];
    let mut lookups = 0;
    for destination in destinations {
        let count = &mut counts[usize::from(destination.is_ipv6())];
        if lookups >= MAX_LOOKUPS || expired() {
            count.skipped += 1;
            continue;
        }
        lookups += 1;
        match observe(destination) {
            Some(interface) if interface == secondary => count.on_secondary += 1,
            Some(_) => count.elsewhere += 1,
            None => count.unavailable += 1,
        }
    }
    counts
}

#[cfg(test)]
mod sampling_tests {
    use super::*;

    #[test]
    fn diagnostic_sampling_bounds_lookups_and_counts_skipped() {
        let destination = "192.0.2.1".parse().expect("test address");
        let secondary = std::num::NonZeroU64::new(1).expect("interface");
        let mut calls = 0;
        let counts = sample_first_contact_egress(
            [destination; 100],
            secondary,
            |_| {
                calls += 1;
                Some(secondary)
            },
            || false,
        );
        assert_eq!(calls, 8);
        assert_eq!(counts[0].on_secondary, 8);
        assert_eq!(counts[0].skipped, 92);
    }

    #[test]
    fn diagnostic_sampling_stops_when_budget_expires() {
        let destination = "2001:db8::1".parse().expect("test address");
        let secondary = std::num::NonZeroU64::new(1).expect("interface");
        let counts = sample_first_contact_egress(
            [destination; 3],
            secondary,
            |_| panic!("expired budget must not issue a lookup"),
            || true,
        );
        assert_eq!(counts[1].skipped, 3);
    }
}

