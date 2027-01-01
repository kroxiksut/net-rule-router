/// The id is one of three barriers between a forged answer and the cache
/// that routes, pins and kill-switch exemptions are derived from. It used
/// to be a counter: one observed query gave away every id after it.
#[test]
fn query_ids_are_not_a_counter() {
    let ids: Vec<u16> = (0..32).map(|_| next_query_id()).collect();
    let consecutive = ids
        .windows(2)
        .filter(|w| w[1] == w[0].wrapping_add(1))
        .count();
    assert!(
        consecutive < 4,
        "{consecutive} of 31 pairs increment by one, which is what a counter does: {ids:?}",
    );
    let distinct: std::collections::HashSet<u16> = ids.iter().copied().collect();
    assert!(distinct.len() > 24, "too many repeats: {ids:?}");
}

/// The query socket must be CONNECTED to the upstream it asks. Unconnected,
/// it accepts an answer from anyone who guesses the ephemeral port, and what
/// that answer feeds is the host cache the routes, pins and kill-switch
/// exemptions are derived from.
#[test]
fn the_query_socket_only_accepts_the_server_it_asked() {
    let server: std::net::SocketAddr = "127.0.0.1:5353".parse().expect("addr");
    let egress = crate::dns_egress::DnsEgress::primary(server);
    let resolver = DirectUdpUpstreamResolver::new(server, Duration::from_millis(50), 1);
    let sock = resolver.open_socket(&egress).expect("socket");
    assert_eq!(
        sock.peer_addr().expect("connected socket has a peer"),
        server,
    );
}
use super::*;
use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
};
use nrr_domain::RuleId;
use nrr_platform_api::dns::DnsResolverError;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::per_sid_orchestrator::ActiveRulesSnapshot;

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

// ── PortUpstreamResolver ──────────────────────────────────────────────────

struct FakeResolver {
    answer: Result<ResolvedRecord, DnsResolverError>,
}
impl DnsResolverPort for FakeResolver {
    fn resolve(
        &self,
        _hostname: &str,
        _family: AddressFamily,
    ) -> Result<ResolvedRecord, DnsResolverError> {
        self.answer.clone()
    }
}

// ── PoisonFallbackUpstreamResolver ────────────────────────────────────────

struct FixedUpstream {
    answer: Result<ResolvedAddresses, ResolveError>,
    calls: AtomicUsize,
}
impl FixedUpstream {
    fn new(answer: Result<ResolvedAddresses, ResolveError>) -> Arc<Self> {
        Arc::new(Self {
            answer,
            calls: AtomicUsize::new(0),
        })
    }
    fn ok(addresses: Vec<Ipv4Addr>) -> Arc<Self> {
        Self::new(Ok(ResolvedAddresses {
            addresses: addresses.into_iter().map(IpAddr::V4).collect(),
            ttl_seconds: 60,
        }))
    }
}
impl UpstreamResolver for FixedUpstream {
    fn resolve_within(
        &self,
        _hostname: &str,
        _family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answer.clone()
    }
}

#[test]
fn poison_fallback_leaves_clean_answers_alone() {
    let inner = FixedUpstream::ok(vec![ip(100, 64, 0, 78)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("video.example", AddressFamily::Ipv4)
            .expect("clean")
            .addresses,
        vec![ip(100, 64, 0, 78)]
    );
    assert_eq!(
        fallback.calls.load(Ordering::SeqCst),
        0,
        "no fallback fired"
    );
}

#[test]
fn a_replaced_answer_is_counted_for_the_status_card_and_a_clean_one_is_not() {
    let inner = FixedUpstream::ok(vec![ip(192, 0, 2, 1), ip(203, 0, 113, 7)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(inner as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![fallback as Arc<dyn UpstreamResolver>]);
    r.resolve("tampered-by-isp.example", AddressFamily::Ipv4)
        .expect("fallback answers");
    let clean = PoisonFallbackUpstreamResolver::new(
        FixedUpstream::ok(vec![ip(100, 64, 0, 9)]) as Arc<dyn UpstreamResolver>
    );
    clean
        .resolve("untouched.example", AddressFamily::Ipv4)
        .expect("clean");
    let machine = crate::dns_tamper_summary::current(true);
    assert!(!machine.examples.iter().any(|h| h == "untouched.example"));
    assert!(machine.affected_hosts >= 1);
}

#[test]
fn the_port_adapter_refuses_to_hand_a_placeholder_to_the_cache() {
    // What the seeder and the DNS refresh write goes straight into the
    // cache the relay dials from, so an unconfirmed placeholder there is a
    // rule pointing at nowhere that nothing re-queries.
    let port =
        UpstreamResolverPort::new(
            FixedUpstream::ok(vec![ip(192, 0, 2, 1), ip(203, 0, 113, 7)])
                as Arc<dyn UpstreamResolver>,
        );
    assert_eq!(
        port.resolve("secure.example", AddressFamily::Ipv4),
        Err(DnsResolverError::Timeout {
            hostname: "secure.example".to_string()
        }),
        "transient, not NXDOMAIN — the name exists, we were not told where"
    );
}

#[test]
fn the_port_adapter_passes_a_real_answer_through() {
    let port = UpstreamResolverPort::new(
        FixedUpstream::ok(vec![ip(100, 64, 0, 157)]) as Arc<dyn UpstreamResolver>
    );
    let record = port
        .resolve("WWW.Social.Example", AddressFamily::Ipv4)
        .expect("resolved");
    assert_eq!(record.canonical_hostname, "www.social.example");
    assert_eq!(record.addresses, vec![ip(100, 64, 0, 157)]);
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn the_confirming_query_follows_the_egress_policy() {
    // On the primary link the interception that produced the placeholder
    // answers the confirmation too, so the second source agrees with the
    // first and nothing is ever pinned. The policy is what moves the query
    // somewhere the provider is not.
    let tunnel_resolver = spawn_fake_dns(|query| {
        vec![build_a_response(query, &[ip(100, 64, 0, 157)], 60).expect("resp")]
    });
    struct ViaTunnel(std::net::SocketAddr);
    impl crate::dns_egress::DnsEgressPolicy for ViaTunnel {
        fn decide(&self, _attempt: u32) -> Option<crate::dns_egress::DnsEgress> {
            Some(crate::dns_egress::DnsEgress {
                server: self.0,
                bind: Some(Ipv4Addr::LOCALHOST.into()),
                interface_index: Some(loopback_index()),
                via_secondary: true,
            })
        }

        fn binding_is_current(&self, egress: &crate::dns_egress::DnsEgress) -> bool {
            self.decide(0).as_ref() == Some(egress)
        }
    }

    // Documentation space standing in for the name.
    let inner = FixedUpstream::ok(vec![ip(192, 0, 2, 1), ip(203, 0, 113, 7)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(PoisonFallbackUpstreamResolver::public_fallbacks(
            Some(Arc::new(ViaTunnel(tunnel_resolver))),
            pin_test_interface,
        ));

    assert_eq!(
        r.resolve("www.social.example", AddressFamily::Ipv4)
            .expect("confirmed")
            .addresses,
        vec![ip(100, 64, 0, 157)]
    );
}

#[test]
fn poison_fallback_rescues_loopback_stub_answers() {
    // A filtering upstream answers the rule host with 127.0.0.1 — the
    // fallback's clean answer must win.
    let inner = FixedUpstream::ok(vec![ip(127, 0, 0, 1)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 0, 78)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("www.video.example", AddressFamily::Ipv4)
            .expect("rescued")
            .addresses,
        vec![ip(100, 64, 0, 78)]
    );
}

#[test]
fn poison_fallback_rescues_nxdomain() {
    // The provider NXDOMAINs a rotating video-CDN node; a public resolver
    // knows it.
    let inner = FixedUpstream::new(Err(ResolveError::NoRecords));
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 0, 74)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("rr5.example", AddressFamily::Ipv4)
            .expect("rescued")
            .addresses,
        vec![ip(100, 64, 0, 74)]
    );
}

/// "Nothing to pin" arrives two ways, and only one of them is an alarm.
///
/// An answer full of placeholders is somebody interfering. An EMPTY answer is
/// what a zone apex normally has — most rule hosts are suffixes, and
/// `example.com` itself often carries no A record at all. Both leave nothing to
/// enforce on, so the resolver treats them alike; what must NOT be alike is the
/// verdict when a second source says the same thing, because agreement is
/// confirmation of absence, not a failure to confirm.
#[test]
fn an_empty_answer_and_a_placeholder_answer_both_carry_nothing_to_pin() {
    let empty = ResolvedAddresses {
        addresses: Vec::new(),
        ttl_seconds: 60,
    };
    let placeholder = ResolvedAddresses {
        addresses: vec![IpAddr::V4(ip(127, 0, 0, 1))],
        ttl_seconds: 60,
    };
    let real = ResolvedAddresses {
        addresses: vec![IpAddr::V4(ip(100, 64, 0, 78))],
        ttl_seconds: 60,
    };
    assert!(carries_nothing_to_pin(&empty, AddressFamily::Ipv4));
    assert!(carries_nothing_to_pin(&placeholder, AddressFamily::Ipv4));
    assert!(!carries_nothing_to_pin(&real, AddressFamily::Ipv4));
    // A real address travelling beside a placeholder still leaves something to
    // enforce on — the screen drops the placeholder, it does not drop the answer.
    let mixed = ResolvedAddresses {
        addresses: vec![IpAddr::V4(ip(127, 0, 0, 1)), IpAddr::V4(ip(100, 64, 0, 78))],
        ttl_seconds: 60,
    };
    assert!(!carries_nothing_to_pin(&mixed, AddressFamily::Ipv4));
    // The family is part of the question: v4 addresses pin nothing for an AAAA.
    assert!(carries_nothing_to_pin(&real, AddressFamily::Ipv6));
    let loopback6 = ResolvedAddresses {
        addresses: vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)],
        ttl_seconds: 60,
    };
    assert!(carries_nothing_to_pin(&loopback6, AddressFamily::Ipv6));
    assert!(!carries_nothing_to_pin(
        &v6_answer(&[v6(7)]),
        AddressFamily::Ipv6
    ));
}

#[test]
fn poison_fallback_returns_the_original_when_fallbacks_fail_too() {
    let inner = FixedUpstream::ok(vec![ip(127, 0, 0, 1)]);
    let dead = FixedUpstream::new(Err(ResolveError::Unavailable("down".into())));
    let poisoned_too = FixedUpstream::ok(vec![ip(0, 0, 0, 0)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![
            Arc::clone(&dead) as Arc<dyn UpstreamResolver>,
            Arc::clone(&poisoned_too) as Arc<dyn UpstreamResolver>,
        ]);
    // Original poisoned answer comes back unchanged (downstream
    // sanitization refuses to cache/route it — behaviour unchanged).
    assert_eq!(
        r.resolve("app.example", AddressFamily::Ipv4)
            .expect("original")
            .addresses,
        vec![ip(127, 0, 0, 1)]
    );
    assert_eq!(dead.calls.load(Ordering::SeqCst), 1);
    assert_eq!(poisoned_too.calls.load(Ordering::SeqCst), 1);
}

/// The observed provider placeholder — a pair of `.0` addresses. It is not
/// loopback, so only the address-sanity screen catches it.
#[test]
fn poison_fallback_rescues_a_documentation_space_placeholder() {
    let inner = FixedUpstream::ok(vec![ip(192, 0, 2, 1), ip(203, 0, 113, 7)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 0, 135)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("secure.example", AddressFamily::Ipv4)
            .expect("rescued")
            .addresses,
        vec![ip(100, 64, 0, 135)]
    );
}

/// A synthetic address travelling with a real one leaves the answer
/// usable — no second source, no added latency.
#[test]
fn poison_fallback_ignores_a_single_suspicious_address() {
    let inner = FixedUpstream::ok(vec![ip(192, 0, 2, 1), ip(100, 64, 0, 78)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("x.example", AddressFamily::Ipv4)
            .expect("clean")
            .addresses
            .len(),
        2
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn address_reuse_by_an_unrelated_host_asks_a_second_source() {
    let recent = Arc::new(RecentRuleAddressIndex::new());
    let shared = vec![ip(100, 64, 55, 7), ip(100, 64, 55, 8)];
    recent.record("secure.example", &shared);

    let inner = FixedUpstream::ok(shared.clone());
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 0, 159)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>])
        .with_recent_addresses(Arc::clone(&recent));
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv4)
            .expect("rescued")
            .addresses,
        vec![ip(100, 64, 0, 159)]
    );
}

/// Re-resolving a host, and a genuinely shared front end, must not drag the
/// public resolvers in — that is the common case.
#[test]
fn re_resolution_and_shared_front_ends_do_not_ask_a_second_source() {
    let recent = Arc::new(RecentRuleAddressIndex::new());
    let shared = vec![ip(100, 64, 55, 7), ip(100, 64, 55, 8)];
    recent.record("static.chatapp.test", &shared);

    let inner = FixedUpstream::ok(shared.clone());
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>])
        .with_recent_addresses(Arc::clone(&recent));
    // Same origin, two labels deep.
    assert_eq!(
        r.resolve("crashlogs.chatapp.test", AddressFamily::Ipv4)
            .expect("clean")
            .addresses,
        shared
    );
    // An address nobody remembers ends the scan on the first lookup.
    let fresh = FixedUpstream::ok(vec![ip(100, 64, 55, 7), ip(100, 64, 41, 9)]);
    let r2 = PoisonFallbackUpstreamResolver::new(fresh as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>])
        .with_recent_addresses(recent);
    assert_eq!(
        r2.resolve("other.example", AddressFamily::Ipv4)
            .expect("clean")
            .addresses
            .len(),
        2
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
}

/// One operator, two registrable domains (`chatapp.example` / `api.chatapp.test`,
/// `chatapp.example` / `chatapp.test`) legitimately share a front end, and the
/// origin check cannot see it. The honest second source then answers with
/// the very address set that raised the alarm — testing IT for the same
/// suspicion would make confirmation impossible and tax every such query
/// with the full budget. Agreement is the proof.
#[test]
fn a_second_source_that_agrees_settles_the_reuse_alarm() {
    let recent = Arc::new(RecentRuleAddressIndex::new());
    let shared = vec![ip(100, 64, 79, 10)];
    recent.record("chatapp.example", &shared);

    let inner = FixedUpstream::ok(shared.clone());
    // Same set, listed the other way round: agreement is about the set.
    let agrees = FixedUpstream::ok(shared.clone());
    let never = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![
            Arc::clone(&agrees) as Arc<dyn UpstreamResolver>,
            Arc::clone(&never) as Arc<dyn UpstreamResolver>,
        ])
        .with_recent_addresses(recent);

    assert_eq!(
        r.resolve("api.chatapp.test", AddressFamily::Ipv4)
            .expect("confirmed")
            .addresses,
        shared
    );
    // The first agreement ends it — no walking the whole fallback list.
    assert_eq!(agrees.calls.load(Ordering::SeqCst), 1);
    assert_eq!(never.calls.load(Ordering::SeqCst), 0);
}

/// Agreement only rescues a set that could carry traffic — a second source
/// repeating a loopback placeholder confirms nothing.
#[test]
fn agreement_on_an_unusable_set_confirms_nothing() {
    let recent = Arc::new(RecentRuleAddressIndex::new());
    let shared = vec![ip(127, 0, 0, 1)];
    recent.record("secure.example", &shared);

    let inner = FixedUpstream::ok(shared.clone());
    let agrees = FixedUpstream::ok(shared.clone());
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&agrees) as Arc<dyn UpstreamResolver>])
        .with_recent_addresses(recent);

    assert_eq!(
        r.resolve("app.example", AddressFamily::Ipv4)
            .expect("original")
            .addresses,
        shared
    );
    assert_eq!(agrees.calls.load(Ordering::SeqCst), 1);
}

/// Without the memory wired the reuse trigger is simply off — it must never
/// fire on a fresh index and never panic.
#[test]
fn the_reuse_trigger_is_inert_when_the_memory_is_not_wired() {
    let inner = FixedUpstream::ok(vec![ip(100, 64, 55, 7)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("anything.example", AddressFamily::Ipv4)
            .expect("clean")
            .addresses,
        vec![ip(100, 64, 55, 7)]
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
}

/// A second source that repeats the placeholder confirms nothing — the
/// upstream answer comes back and the downstream gate refuses to pin it.
#[test]
fn a_second_source_repeating_the_placeholder_is_not_a_confirmation() {
    let stub = vec![ip(192, 0, 2, 1), ip(203, 0, 113, 7)];
    let inner = FixedUpstream::ok(stub.clone());
    let echo = FixedUpstream::ok(stub.clone());
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&echo) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("secure.example", AddressFamily::Ipv4)
            .expect("original")
            .addresses,
        stub
    );
    assert_eq!(echo.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn poison_fallback_does_not_fire_on_transport_failure() {
    // Unavailable = the attempt/egress machinery's job; the fallback must
    // not add three more timeouts on top.
    let inner = FixedUpstream::new(Err(ResolveError::Unavailable("timeout".into())));
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert!(r.resolve("x.example", AddressFamily::Ipv4).is_err());
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
}

// ── Address family carried through ────────────────────────────────────────

fn v6(last: u16) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)
}

fn v6_answer(ips: &[std::net::Ipv6Addr]) -> ResolvedAddresses {
    ResolvedAddresses {
        addresses: ips.iter().copied().map(IpAddr::V6).collect(),
        ttl_seconds: 60,
    }
}

/// Answers each family from its own list and remembers what it was asked —
/// a family-blind fake is how a hardcoded `Ipv4` went unnoticed.
struct ByFamily {
    v4: Result<ResolvedAddresses, ResolveError>,
    v6: Result<ResolvedAddresses, ResolveError>,
    asked: Mutex<Vec<AddressFamily>>,
}
impl ByFamily {
    fn new(
        v4: Result<ResolvedAddresses, ResolveError>,
        v6: Result<ResolvedAddresses, ResolveError>,
    ) -> Arc<Self> {
        Arc::new(Self {
            v4,
            v6,
            asked: Mutex::new(Vec::new()),
        })
    }
    fn asked(&self) -> Vec<AddressFamily> {
        self.asked.lock().unwrap().clone()
    }
}
impl UpstreamResolver for ByFamily {
    fn resolve_within(
        &self,
        _hostname: &str,
        family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.asked.lock().unwrap().push(family);
        match family {
            AddressFamily::Ipv4 => self.v4.clone(),
            AddressFamily::Ipv6 => self.v6.clone(),
        }
    }
}

fn v4_answer(ips: &[Ipv4Addr]) -> ResolvedAddresses {
    ResolvedAddresses {
        addresses: ips.iter().copied().map(IpAddr::V4).collect(),
        ttl_seconds: 60,
    }
}

#[test]
fn the_port_upstream_asks_the_port_for_the_family_it_was_asked() {
    struct Recording(Mutex<Vec<AddressFamily>>);
    impl DnsResolverPort for Recording {
        fn resolve(
            &self,
            hostname: &str,
            family: AddressFamily,
        ) -> Result<ResolvedRecord, DnsResolverError> {
            self.0.lock().unwrap().push(family);
            Ok(ResolvedRecord {
                canonical_hostname: hostname.into(),
                addresses: vec![match family {
                    AddressFamily::Ipv4 => IpAddr::V4(ip(100, 64, 0, 159)),
                    AddressFamily::Ipv6 => IpAddr::V6(v6(9)),
                }],
                ttl_seconds: Some(30),
            })
        }
    }
    let port = Arc::new(Recording(Mutex::new(Vec::new())));
    let r = PortUpstreamResolver::new(Arc::clone(&port) as Arc<dyn DnsResolverPort>);
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv6)
            .unwrap()
            .addresses,
        vec![IpAddr::V6(v6(9))]
    );
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv4)
            .unwrap()
            .addresses,
        vec![IpAddr::V4(ip(100, 64, 0, 159))]
    );
    assert_eq!(
        *port.0.lock().unwrap(),
        vec![AddressFamily::Ipv6, AddressFamily::Ipv4]
    );
}

/// A clean AAAA goes up as an AAAA, comes back whole, and costs no second
/// source — the same "nothing on the answered path" the A path keeps.
#[test]
fn poison_fallback_carries_an_aaaa_to_the_upstream() {
    let inner = ByFamily::new(
        Ok(v4_answer(&[ip(100, 64, 0, 78)])),
        Ok(v6_answer(&[v6(1), v6(2)])),
    );
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 1, 4)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv6)
            .expect("answered")
            .addresses,
        vec![IpAddr::V6(v6(1)), IpAddr::V6(v6(2))]
    );
    // The A path is unchanged: one upstream question, of its own family.
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv4)
            .expect("answered")
            .addresses,
        vec![IpAddr::V4(ip(100, 64, 0, 78))]
    );
    assert_eq!(
        inner.asked(),
        vec![AddressFamily::Ipv6, AddressFamily::Ipv4]
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
}

/// Most names have no AAAA. Doubting that would put the public resolvers on
/// nearly every IPv6 query; the A asked beside it carries the doubt instead.
#[test]
fn an_empty_aaaa_is_not_doubted() {
    let inner = ByFamily::new(
        Ok(v4_answer(&[ip(100, 64, 0, 78)])),
        Err(ResolveError::NoRecords),
    );
    let fallback = ByFamily::new(Ok(v4_answer(&[])), Ok(v6_answer(&[v6(3)])));
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv6),
        Err(ResolveError::NoRecords)
    );
    assert!(fallback.asked().is_empty());
}

/// An AAAA answer of placeholders only is doubted like an A one, and the
/// second source is asked the same question — for an AAAA.
#[test]
fn a_placeholder_aaaa_is_confirmed_over_aaaa() {
    let inner = ByFamily::new(
        Err(ResolveError::NoRecords),
        Ok(v6_answer(&[std::net::Ipv6Addr::UNSPECIFIED])),
    );
    let fallback = ByFamily::new(Ok(v4_answer(&[ip(100, 64, 1, 4)])), Ok(v6_answer(&[v6(5)])));
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv6)
            .expect("rescued")
            .addresses,
        vec![IpAddr::V6(v6(5))]
    );
    assert_eq!(fallback.asked(), vec![AddressFamily::Ipv6]);
}

/// The seeder side of the chain: an AAAA answer reaches the cache writer as
/// v6, screened by the v6 rule rather than emptied by the v4 one.
#[test]
fn the_port_adapter_passes_an_aaaa_answer_through() {
    let upstream = ByFamily::new(
        Err(ResolveError::NoRecords),
        Ok(ResolvedAddresses {
            addresses: vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), IpAddr::V6(v6(6))],
            ttl_seconds: 60,
        }),
    );
    let port = UpstreamResolverPort::new(upstream as Arc<dyn UpstreamResolver>);
    let record = port
        .resolve("assistant.example", AddressFamily::Ipv6)
        .expect("resolved");
    assert_eq!(record.addresses, vec![IpAddr::V6(v6(6))]);

    let placeholder = ByFamily::new(
        Err(ResolveError::NoRecords),
        Ok(v6_answer(&[std::net::Ipv6Addr::UNSPECIFIED])),
    );
    let port = UpstreamResolverPort::new(placeholder as Arc<dyn UpstreamResolver>);
    assert_eq!(
        port.resolve("assistant.example", AddressFamily::Ipv6),
        Err(DnsResolverError::Timeout {
            hostname: "assistant.example".to_string()
        })
    );
}

#[test]
fn upstream_maps_record_ttl_and_default() {
    // TTL present → carried through.
    let r = PortUpstreamResolver::new(Arc::new(FakeResolver {
        answer: Ok(ResolvedRecord {
            canonical_hostname: "assistant.example".into(),
            addresses: vec![IpAddr::V4(ip(100, 64, 0, 159))],
            ttl_seconds: Some(42),
        }),
    }));
    assert_eq!(
        r.resolve("assistant.example", AddressFamily::Ipv4),
        Ok(ResolvedAddresses {
            addresses: vec![IpAddr::V4(ip(100, 64, 0, 159))],
            ttl_seconds: 42,
        })
    );
    // TTL absent → default.
    let r = PortUpstreamResolver::new(Arc::new(FakeResolver {
        answer: Ok(ResolvedRecord {
            canonical_hostname: "short.example".into(),
            addresses: vec![IpAddr::V4(ip(100, 64, 1, 4))],
            ttl_seconds: None,
        }),
    }));
    assert_eq!(
        r.resolve("short.example", AddressFamily::Ipv4)
            .unwrap()
            .ttl_seconds,
        DEFAULT_TTL_SECS
    );
}

#[test]
fn upstream_maps_authoritative_vs_transient_errors() {
    // NXDOMAIN (authoritative) → NoRecords.
    let r = PortUpstreamResolver::new(Arc::new(FakeResolver {
        answer: Err(DnsResolverError::NxDomain {
            hostname: "nope.example".into(),
        }),
    }));
    assert_eq!(
        r.resolve("nope.example", AddressFamily::Ipv4),
        Err(ResolveError::NoRecords)
    );
    // Timeout (transient) → Unavailable.
    let r = PortUpstreamResolver::new(Arc::new(FakeResolver {
        answer: Err(DnsResolverError::Timeout {
            hostname: "slow.example".into(),
        }),
    }));
    assert!(matches!(
        r.resolve("slow.example", AddressFamily::Ipv4),
        Err(ResolveError::Unavailable(_))
    ));
}

// ── ActiveRuleHostOracle ──────────────────────────────────────────────────

struct FakeRules {
    primary: CanonicalRuleSet,
    secondary: CanonicalRuleSet,
}
impl RulesProvider for FakeRules {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        Some(ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: self.primary.clone(),
                secondary: self.secondary.clone(),
            },
        })
    }
}

fn exact_rule(id: &str, host: &str) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::ExactFqdn(host.into())),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

#[test]
fn oracle_matches_secondary_rule_only() {
    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(vec![exact_rule("r-p", "example.com")]),
        secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "assistant.example")]),
    });
    let oracle = ActiveRuleHostOracle::new(rules, Arc::new(|| Some("S-1-5-21-1".to_string())));
    assert!(
        oracle.is_rule_host("assistant.example"),
        "secondary rule host"
    );
    assert!(
        !oracle.is_rule_host("example.com"),
        "primary-only match is not a secondary rule host"
    );
    assert!(!oracle.is_rule_host("random.example.net"), "unmatched host");
}

#[test]
fn oracle_fails_open_when_no_active_user() {
    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(vec![]),
        secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "assistant.example")]),
    });
    // No routing-active SID → nothing is a rule host (fail-open).
    let oracle = ActiveRuleHostOracle::new(rules, Arc::new(|| None));
    assert!(!oracle.is_rule_host("assistant.example"));
}

// ── Several users served at once ─────────────────────────────────────────

const ALICE: &str = "S-1-5-21-100-1001";
const BOB: &str = "S-1-5-21-100-1002";

mod managed_dns;

/// Each user's own book, by SID.
struct PerUserRules(Vec<(&'static str, CanonicalRuleBook)>);

impl RulesProvider for PerUserRules {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        None
    }
    fn active_rules_for(&self, principal: &str) -> Option<ActiveRulesSnapshot> {
        self.0
            .iter()
            .find(|(sid, _)| *sid == principal)
            .map(|(_, book)| ActiveRulesSnapshot {
                rule_book: book.clone(),
            })
    }
}

fn secondary_book(rules: Vec<CanonicalRule>) -> CanonicalRuleBook {
    CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![]),
        secondary: CanonicalRuleSet::from_rules(rules),
    }
}

#[test]
fn redirect_hold_reads_live_policy_for_every_served_user_and_preserves_unknown_policy() {
    struct ChangingRules(Mutex<RulesRead>);

    impl RulesProvider for ChangingRules {
        fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
            None
        }

        fn rules_read_for(&self, principal: &str) -> RulesRead {
            if principal == BOB {
                self.0.lock().expect("read test rules").clone()
            } else {
                RulesRead::NoPolicy
            }
        }
    }

    let rules = Arc::new(ChangingRules(Mutex::new(RulesRead::NoPolicy)));
    let oracle = ActiveRuleHostOracle::new(rules.clone(), Arc::new(|| Some(ALICE.into())))
        .with_served(Arc::new(|| vec![ALICE.into(), BOB.into()]));
    assert!(!oracle.protected_dns_may_exist());

    let address_rule = |address_match| CanonicalRule {
        address_match: Some(address_match),
        ..exact_rule("secondary", "protected.example")
    };
    let write = |read| *rules.0.lock().expect("write test rules") = read;
    write(RulesRead::Rules(ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![exact_rule("primary", "safe.example")]),
            secondary: CanonicalRuleSet::from_rules(vec![address_rule(
                CanonicalAddressMatch::ExactIp("192.0.2.22".parse().expect("ip")),
            )]),
        },
    }));
    assert!(!oracle.protected_dns_may_exist());

    write(RulesRead::Rules(ActiveRulesSnapshot {
        rule_book: secondary_book(vec![address_rule(CanonicalAddressMatch::AnyZoneDomain(
            "protected".into(),
        ))]),
    }));
    assert!(oracle.protected_dns_may_exist());
    write(RulesRead::Unreadable("unavailable".into()));
    assert!(oracle.protected_dns_may_exist());
    write(RulesRead::NoPolicy);
    assert!(!oracle.protected_dns_may_exist());

    let without_attribution = ActiveRuleHostOracle::new(rules, Arc::new(|| None));
    assert!(without_attribution.protected_dns_may_exist());
}

/// Alice routes the resolver; Bob's rule host is still a rule host, owned by
/// Bob alone.
fn two_users() -> (Arc<PerUserRules>, ResolverPrincipalsFn) {
    let rules = Arc::new(PerUserRules(vec![
        (
            ALICE,
            secondary_book(vec![exact_rule("a", "alice-site.example")]),
        ),
        (
            BOB,
            secondary_book(vec![exact_rule("b", "bob-site.example")]),
        ),
    ]));
    let served: ResolverPrincipalsFn = Arc::new(|| vec![ALICE.to_owned(), BOB.to_owned()]);
    (rules, served)
}

#[test]
fn a_host_is_a_rule_host_for_whichever_served_user_names_it() {
    let (rules, served) = two_users();
    let routing_only = ActiveRuleHostOracle::new(
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        Arc::new(|| Some(ALICE.to_owned())),
    );
    // The failure this fixes: the routing user's book alone missed Bob's host.
    assert!(!routing_only.is_rule_host("bob-site.example"));

    let oracle = routing_only.with_served(served);
    assert!(oracle.is_rule_host("alice-site.example"));
    assert!(oracle.is_rule_host("bob-site.example"));
    assert!(!oracle.is_rule_host("nobody.example"));
    assert_eq!(oracle.owners_of("bob-site.example"), vec![BOB.to_owned()]);
    assert_eq!(
        oracle.owners_of("alice-site.example"),
        vec![ALICE.to_owned()]
    );
    assert!(oracle.owners_of("nobody.example").is_empty());
}

#[test]
fn shared_dns_cannot_choose_alices_secondary_for_two_served_users() {
    use crate::dns_egress::{
        DnsEgressPolicy, NamedDnsEgress, SecondaryPreferredEgress, SecondarySource,
    };
    use std::num::NonZeroU32;
    use std::sync::atomic::AtomicBool;

    let rules = Arc::new(PerUserRules(vec![
        (
            ALICE,
            secondary_book(vec![
                exact_rule("a", "alice-site.example"),
                exact_rule("shared-a", "shared.example"),
            ]),
        ),
        (
            BOB,
            secondary_book(vec![
                exact_rule("b", "bob-site.example"),
                exact_rule("shared-b", "shared.example"),
            ]),
        ),
    ]));
    let served: ResolverPrincipalsFn = Arc::new(|| vec![ALICE.into(), BOB.into()]);
    let paused = Arc::new(crate::routing_pause::PausedPrincipals::default());
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.into())))
            .with_served(served)
            .with_paused(Arc::clone(&paused)),
    );
    let source = Arc::new(|| {
        Some(SecondarySource {
            address: Ipv4Addr::new(10, 1, 0, 2),
            interface_index: NonZeroU32::MIN,
        })
    });
    let enabled = Arc::new(AtomicBool::new(false));
    let policy = Arc::new(
        SecondaryPreferredEgress::new(Arc::clone(&enabled), source).with_rule_hosts(oracle),
    );
    for name in ["alice-site.example", "bob-site.example", "shared.example"] {
        assert_eq!(
            policy.decide_for(name, 0),
            NamedDnsEgress::SecondaryUnavailable,
            "{name}"
        );
    }
    assert_eq!(
        policy.decide_for("ordinary.example", 0),
        NamedDnsEgress::CallerUpstream
    );
    crate::routing_pause::PausedPrincipals::set_for_test(&paused, BOB, true);
    assert_eq!(
        policy.decide_for("alice-site.example", 0),
        NamedDnsEgress::SecondaryUnavailable,
        "a paused served user still makes the shared request ambiguous"
    );
    enabled.store(true, Ordering::SeqCst);
    assert_eq!(
        policy.decide_for("ordinary.example", 0),
        NamedDnsEgress::SecondaryUnavailable
    );
    let (provider, addr) = listening_dns();
    let resolver =
        DirectUdpUpstreamResolver::new(addr, Duration::from_millis(30), 1).with_egress(policy);
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        assert!(resolver.resolve("shared.example", family).is_err());
        assert!(resolver.resolve("ordinary.example", family).is_err());
    }
    assert!(
        !heard_a_query(&provider),
        "refusal must not query the primary"
    );
}

/// A paused user's rule host gets its real address: a substituted one would
/// carry it over the tunnel through the relay, and their guard would withhold
/// it while their own filters are down.
#[test]
fn a_paused_users_rule_hosts_resolve_like_any_other_name() {
    use crate::dns_resolver::LeakGuardPosture;
    let (rules, served) = two_users();
    let paused = Arc::new(crate::routing_pause::PausedPrincipals::default());
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.to_owned())))
            .with_served(Arc::clone(&served))
            .with_paused(Arc::clone(&paused)),
    );
    crate::routing_pause::PausedPrincipals::set_for_test(&paused, BOB, true);

    assert!(!oracle.is_rule_host("bob-site.example"));
    assert!(oracle.owners_of("bob-site.example").is_empty());
    assert!(
        oracle.is_rule_host("alice-site.example"),
        "Alice is not paused"
    );
    let guard = HostOwnersLeakGuard::new(
        Arc::clone(&oracle),
        served,
        Arc::new(|sid: &str| sid == BOB),
    );
    assert!(!guard.blocking_for_host("bob-site.example"));

    crate::routing_pause::PausedPrincipals::set_for_test(&paused, BOB, false);
    assert!(
        oracle.is_rule_host("bob-site.example"),
        "back with the resume"
    );
}

#[test]
fn one_users_guard_withholds_only_the_hosts_that_users_rules_name() {
    use crate::dns_resolver::LeakGuardPosture;
    let (rules, served) = two_users();
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.to_owned())))
            .with_served(Arc::clone(&served)),
    );
    // Bob's tunnel is down; Alice's is up.
    let guard = HostOwnersLeakGuard::new(oracle, served, Arc::new(|sid: &str| sid == BOB));
    assert!(guard.blocking(), "someone's guard holds");
    assert!(guard.blocking_for_host("bob-site.example"));
    assert!(
        !guard.blocking_for_host("alice-site.example"),
        "Bob's guard must not fail Alice's names"
    );
}

#[test]
fn one_answer_cannot_mix_permits_from_different_routing_users() {
    use crate::dns_resolver::EnforcedAddressView;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let first = ip(203, 0, 113, 30);
    let second = ip(203, 0, 113, 31);
    let calls = AtomicUsize::new(0);
    let view = ActiveSidEnforcedAddresses {
        active_sid: Arc::new(move || {
            Some(if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                ALICE.to_owned()
            } else {
                BOB.to_owned()
            })
        }),
        register: Arc::new(crate::enforced_addresses::EnforcedAddressRegister::default()),
        owners: None,
    };
    view.register.publish(ALICE, [first]);
    view.register.publish(BOB, [second]);
    let missing = view.unenforced_for_host("example.com", &[first, second]);
    assert_eq!(
        missing,
        vec![second],
        "one answer must use one routing user"
    );
}

#[test]
fn an_answer_is_held_until_carried_for_each_owner_of_its_host() {
    use crate::dns_resolver::EnforcedAddressView;
    let (rules, served) = two_users();
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.to_owned()))).with_served(served),
    );
    let view = ActiveSidEnforcedAddresses {
        active_sid: Arc::new(|| Some(ALICE.to_owned())),
        register: Arc::new(crate::enforced_addresses::EnforcedAddressRegister::default()),
        owners: None,
    }
    .with_host_owners(oracle);
    let bob_ip = ip(203, 0, 113, 20);
    view.register.publish(ALICE, [bob_ip]);
    // Carried for Alice is not carried for Bob, whose rule names the host.
    assert_eq!(
        view.unenforced_for_host("bob-site.example", &[bob_ip]),
        vec![bob_ip]
    );
    view.register.publish(BOB, [bob_ip]);
    assert!(view
        .unenforced_for_host("bob-site.example", &[bob_ip])
        .is_empty());
}

#[test]
fn direct_answers_are_steered_off_every_served_users_additional_link() {
    use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
    use std::time::Instant;
    let (rules, served) = two_users();
    let fqdn = Arc::new(MockFqdnCacheLookup::new());
    let bob_ip = ip(203, 0, 113, 21);
    fqdn.set_ips("bob-site.example", vec![bob_ip]);
    let owned = ActiveSecondaryOwnedIps::new(
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        Arc::new(|| Some(ALICE.to_owned())),
        Arc::clone(&fqdn) as Arc<dyn crate::fqdn_cache_lookup::FqdnCacheLookup>,
    );
    assert!(!owned.owned_ips_at(Instant::now()).contains(&bob_ip));
    let owned = ActiveSecondaryOwnedIps::new(rules, Arc::new(|| Some(ALICE.to_owned())), fqdn)
        .with_served(served);
    assert!(owned.owned_ips_at(Instant::now()).contains(&bob_ip));
}

// ── ActiveSecondaryOwnedIps — direct-answer steering set ─────────────────

/// The  case: `workspace.search.example` (direct) shares every
/// front-end address with `aistudio.search.example` (secondary rule). While the
/// secondary cannot carry traffic those addresses are BLOCKED by the
/// fail-closed posture, so the steering set must stay armed — an empty set
/// here is what handed the direct host a set of addresses that could only
/// be dropped.
#[test]
fn steering_set_stays_armed_so_a_shared_direct_host_is_not_strangled() {
    use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
    use std::time::Instant;
    let shared = ip(100, 64, 0, 164);
    let fqdn = Arc::new(MockFqdnCacheLookup::new());
    fqdn.set_ips("aistudio.search.example", vec![shared]);
    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(vec![]),
        secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "aistudio.search.example")]),
    });
    let owned =
        ActiveSecondaryOwnedIps::new(rules, Arc::new(|| Some("S-1-5-21-1".to_string())), fqdn);
    let t0 = Instant::now();
    assert!(owned.owned_ips_at(t0).contains(&shared));
    // The posture the  gate used to blank: still armed, so the
    // listener strips the shared address from the direct host's answer (and,
    // when every address is shared, flags the reply for the collateral
    // rescue) instead of relaying addresses that will be dropped.
    let t1 = t0 + OWNED_SET_MEMO_TTL + Duration::from_millis(1);
    assert!(
        owned.owned_ips_at(t1).contains(&shared),
        "steering must not stand down while the secondary is unusable"
    );
}

/// Notes which thread read the rule store.
struct ThreadNotingRules {
    inner: FakeRules,
    readers: std::sync::Mutex<Vec<std::thread::ThreadId>>,
}

impl RulesProvider for ThreadNotingRules {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        self.readers
            .lock()
            .expect("readers")
            .push(std::thread::current().id());
        self.inner.active_rules()
    }
}

/// Every direct answer reads the steering set, and rebuilding it reads the
/// rule store behind the lock every writer holds, then walks the address
/// cache. A query that happens to find the set stale must not pay that: it
/// answers by the set it has, and the rebuild runs beside it.
#[test]
fn a_stale_steering_set_is_rebuilt_off_the_query_thread() {
    use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
    use std::time::Instant;
    let (old, new) = (ip(198, 51, 100, 1), ip(198, 51, 100, 2));
    let fqdn = Arc::new(MockFqdnCacheLookup::new());
    fqdn.set_ips("tunnel.example", vec![old]);
    let rules = Arc::new(ThreadNotingRules {
        inner: FakeRules {
            primary: CanonicalRuleSet::from_rules(vec![]),
            secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "tunnel.example")]),
        },
        readers: std::sync::Mutex::new(Vec::new()),
    });
    let owned = ActiveSecondaryOwnedIps::new(
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        Arc::new(|| Some("S-1-5-21-1".to_string())),
        Arc::clone(&fqdn) as Arc<dyn crate::fqdn_cache_lookup::FqdnCacheLookup>,
    );
    let t0 = Instant::now();
    assert!(owned.owned_ips_at(t0).contains(&old));
    fqdn.set_ips("tunnel.example", vec![new]);

    let t1 = t0 + OWNED_SET_MEMO_TTL + Duration::from_millis(1);
    assert!(
        owned.owned_ips_at(t1).contains(&old),
        "the stale set answers"
    );
    let here = std::thread::current().id();
    let read_here = || {
        rules
            .readers
            .lock()
            .expect("readers")
            .iter()
            .filter(|reader| **reader == here)
            .count()
    };
    assert_eq!(read_here(), 1, "the query thread read the rule store");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !owned.owned_ips_at(t1).contains(&new) {
        assert!(Instant::now() < deadline, "the set never caught up");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(read_here(), 1);
}

/// An address the cache holds but no live resolution has confirmed inside
/// the enforcement window is not enforced, so it must not be steered away
/// from either — the steering set and the pin/block set read the same port
/// and therefore narrow together.
#[test]
fn steering_set_follows_the_enforcement_confirmation_window() {
    use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
    use std::time::Instant;
    let fqdn = Arc::new(MockFqdnCacheLookup::new());
    // The mock models "the port answered nothing for this host", which is
    // what the SQLite adapter does once every row falls out of the window.
    fqdn.set_ips("aistudio.search.example", vec![]);
    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(vec![]),
        secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "aistudio.search.example")]),
    });
    let owned =
        ActiveSecondaryOwnedIps::new(rules, Arc::new(|| Some("S-1-5-21-1".to_string())), fqdn);
    assert!(owned.owned_ips_at(Instant::now()).is_empty());
}

/// A network the additional link carries is steered like a pinned host
/// address, except where a narrower main-link rule names the address.
#[test]
fn steering_set_covers_secondary_networks() {
    use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
    use std::time::Instant;
    let subnet = |id: &str, net: &str| CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::Subnet(
            nrr_shared::ip_block::IpBlock::parse(net).expect("test network literal"),
        )),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    };
    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(vec![subnet("p", "198.51.100.128/25")]),
        secondary: CanonicalRuleSet::from_rules(vec![subnet("s", "198.51.100.0/24")]),
    });
    let owned = ActiveSecondaryOwnedIps::new(
        rules,
        Arc::new(|| Some("S-1-5-21-1".to_string())),
        Arc::new(MockFqdnCacheLookup::new()),
    );
    let set = owned.owned_ips_at(Instant::now());
    // Steering follows what enforcement carries.
    let carried = crate::wfp_codegen::current_rule_shape_support().network_destination;
    assert_eq!(set.contains(&ip(198, 51, 100, 7)), carried);
    assert!(
        !set.contains(&ip(198, 51, 100, 200)),
        "the longer main prefix wins"
    );
    assert!(!set.contains(&ip(192, 0, 2, 1)));
}

// ── build_resolution_entry ────────────────────────────────────────────────

#[test]
fn entry_drops_non_routable_and_keeps_ttl_and_source() {
    let now = SystemTime::UNIX_EPOCH;
    let resolved = ResolvedAddresses {
        addresses: vec![
            IpAddr::V4(ip(127, 0, 0, 1)),
            IpAddr::V4(ip(203, 0, 113, 7)),
            IpAddr::V4(ip(0, 0, 0, 0)),
        ],
        ttl_seconds: 77,
    };
    let entry = build_resolution_entry("assistant.example", &resolved, now).expect("routable IP");
    assert_eq!(entry.canonical_hostname, "assistant.example");
    assert_eq!(entry.resolved_ips, vec![ip(203, 0, 113, 7)]); // loopback + unspecified dropped
    assert_eq!(entry.ttl_seconds, Some(77));
    assert_eq!(entry.source, StorageResolutionSource::Dns);
}

#[test]
fn entry_is_none_when_all_non_routable() {
    // An ad-block hosts pin to 127.0.0.1 must NOT become a /32 out the secondary adapter.
    let resolved = ResolvedAddresses {
        addresses: vec![IpAddr::V4(ip(127, 0, 0, 1))],
        ttl_seconds: 60,
    };
    assert!(build_resolution_entry("blocked.example", &resolved, SystemTime::UNIX_EPOCH).is_none());
}

// ── HookSyncReconciler ────────────────────────────────────────────────────

#[test]
fn reconciler_installs_when_hook_completes_within_deadline() {
    let ran = Arc::new(AtomicUsize::new(0));
    let r = Arc::clone(&ran);
    let hook: RouteRecomputeHook = Arc::new(move || {
        r.fetch_add(1, Ordering::SeqCst);
    });
    let out = HookSyncReconciler::new(hook).reconcile_now(Duration::from_secs(2));
    assert_eq!(out, ReconcileOutcome::Installed);
    // `Installed` is only returned after the completion signal, which the
    // worker sends AFTER running the hook — so the reconcile really ran.
    assert_eq!(ran.load(Ordering::SeqCst), 1);
}

/// Only a request that brings a fact no pass input sees runs the forced hook;
/// every other one takes the plain hook, which may skip an unchanged pass.
#[test]
fn only_a_forced_request_runs_the_forced_hook() {
    let plain = Arc::new(AtomicUsize::new(0));
    let forced = Arc::new(AtomicUsize::new(0));
    let (p, f) = (Arc::clone(&plain), Arc::clone(&forced));
    let reconciler = HookSyncReconciler::new(Arc::new(move || {
        p.fetch_add(1, Ordering::SeqCst);
    }))
    .with_forced_hook(Arc::new(move || {
        f.fetch_add(1, Ordering::SeqCst);
    }));
    let wait = Duration::from_secs(5);
    assert_eq!(reconciler.reconcile_now(wait), ReconcileOutcome::Installed);
    reconciler.request_reconcile();
    assert_eq!(forced.load(Ordering::SeqCst), 0, "a plain request forced");
    assert_eq!(
        reconciler.reconcile_forced(wait),
        ReconcileOutcome::Installed
    );
    assert_eq!(forced.load(Ordering::SeqCst), 1);
    // The force is spent by the run that carried it.
    assert_eq!(reconciler.reconcile_now(wait), ReconcileOutcome::Installed);
    assert_eq!(forced.load(Ordering::SeqCst), 1);
}

/// Each family's first contact reaches its own hook, and a family without
/// one routes nothing: an AAAA answer never lands in the v4 hook, whose
/// planner would route nothing for it anyway, and vice versa.
#[test]
fn each_familys_first_contact_reaches_its_own_hook() {
    use std::sync::Mutex;
    let hook: RouteRecomputeHook = Arc::new(|| {});
    let seen4 = Arc::new(Mutex::new(Vec::new()));
    let seen6 = Arc::new(Mutex::new(Vec::new()));
    let (s4, s6) = (Arc::clone(&seen4), Arc::clone(&seen6));
    let reconciler = HookSyncReconciler::new(Arc::clone(&hook))
        .with_first_contact(Arc::new(move |addresses: &[std::net::Ipv4Addr]| {
            s4.lock().expect("lock").extend_from_slice(addresses);
            addresses.len()
        }))
        .with_first_contact_v6(Arc::new(move |addresses: &[std::net::Ipv6Addr]| {
            s6.lock().expect("lock").extend_from_slice(addresses);
            addresses.len()
        }));
    let v4 = std::net::Ipv4Addr::new(203, 0, 113, 7);
    let v6: std::net::Ipv6Addr = "2001:db8::7".parse().expect("literal");
    assert_eq!(reconciler.install_first_contact(&[v4]), 1);
    assert_eq!(reconciler.install_first_contact_v6(&[v6]), 1);
    assert_eq!(*seen4.lock().expect("lock"), vec![v4]);
    assert_eq!(*seen6.lock().expect("lock"), vec![v6]);

    let v4_only = HookSyncReconciler::new(hook)
        .with_first_contact(Arc::new(|a: &[std::net::Ipv4Addr]| a.len()));
    assert_eq!(
        v4_only.install_first_contact_v6(&[v6]),
        0,
        "no v6 hook, no v6 route — the answer waits for the full run as before"
    );
}

#[test]
fn reconciler_reports_deadline_exceeded_for_a_slow_hook() {
    // Hook far slower than the deadline → fail open on latency.
    let hook: RouteRecomputeHook = Arc::new(|| {
        std::thread::sleep(Duration::from_millis(300));
    });
    let out = HookSyncReconciler::new(hook).reconcile_now(Duration::from_millis(30));
    assert_eq!(out, ReconcileOutcome::DeadlineExceeded);
}

#[test]
fn a_panicking_hook_fails_its_round_promptly_and_the_next_round_still_runs() {
    // A dead worker left `worker_spawned` set, so every later reconcile
    // waited out its deadline and every rule host was withheld until restart.
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let hook: RouteRecomputeHook = Arc::new(move || {
        if c.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("reconcile blew up");
        }
    });
    let reconciler = HookSyncReconciler::new(hook);
    let deadline = Duration::from_secs(5);

    let started = std::time::Instant::now();
    assert_eq!(
        reconciler.reconcile_now(deadline),
        ReconcileOutcome::DeadlineExceeded,
        "a panicked round did not install"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the failure is reported at once, not at the deadline ({:?})",
        started.elapsed()
    );

    assert_eq!(
        reconciler.reconcile_now(deadline),
        ReconcileOutcome::Installed
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "one run per round, no retry spin"
    );
}

type Gate = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

/// A hook that counts its runs and holds each one until [`open`] is called, so
/// a test decides when a run ends instead of guessing how long it takes.
fn gated_hook() -> (RouteRecomputeHook, Arc<AtomicUsize>, Gate) {
    let ran = Arc::new(AtomicUsize::new(0));
    let gate: Gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let hook: RouteRecomputeHook = {
        let (ran, gate) = (Arc::clone(&ran), Arc::clone(&gate));
        Arc::new(move || {
            ran.fetch_add(1, Ordering::SeqCst);
            let (open, opened) = &*gate;
            let mut open = open.lock().expect("gate");
            while !*open {
                open = opened.wait(open).expect("gate");
            }
        })
    };
    (hook, ran, gate)
}

fn open(gate: &Gate) {
    *gate.0.lock().expect("gate") = true;
    gate.1.notify_all();
}

/// Requests registered so far, read from the reconciler itself.
fn requested(reconciler: &HookSyncReconciler) -> u64 {
    reconciler.state.0.lock().expect("state").requested
}

/// Waits for `done`, bounded so a regression fails instead of hanging.
fn wait_until(done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never happened");
        std::thread::yield_now();
    }
}

/// The deadline only bounds a hang; every run here is released by the test.
const NO_DEADLINE: Duration = Duration::from_secs(60);

#[test]
fn concurrent_reconciles_coalesce_onto_a_shared_run() {
    // Under the armed block-all a burst of direct-host answers used to spawn
    // a full reconcile EACH, convoying on the orchestrator lock. The first run
    // is held until all eight callers have registered: it may cover some of
    // them, and one more run covers the rest.
    let (hook, ran, gate) = gated_hook();
    let reconciler = Arc::new(HookSyncReconciler::new(hook));
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let rc = Arc::clone(&reconciler);
            std::thread::spawn(move || rc.reconcile_now(NO_DEADLINE))
        })
        .collect();
    wait_until(|| requested(&reconciler) == 8);
    open(&gate);
    for caller in callers {
        assert_eq!(
            caller.join().expect("caller thread"),
            ReconcileOutcome::Installed,
            "a generous deadline must always confirm install"
        );
    }
    let runs = ran.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&runs),
        "8 concurrent callers coalesced into {runs} hook runs (expected at most 2)"
    );
}

#[test]
fn a_caller_is_only_satisfied_by_a_run_that_started_after_its_request() {
    // The first call's run is already in flight when the second call
    // registers — the second must NOT be credited by it (its facts landed
    // mid-run) and instead waits for the next run.
    let (hook, ran, gate) = gated_hook();
    let reconciler = Arc::new(HookSyncReconciler::new(hook));
    let rc = Arc::clone(&reconciler);
    let first = std::thread::spawn(move || rc.reconcile_now(NO_DEADLINE));
    wait_until(|| ran.load(Ordering::SeqCst) == 1);
    let rc = Arc::clone(&reconciler);
    let second = std::thread::spawn(move || rc.reconcile_now(NO_DEADLINE));
    wait_until(|| requested(&reconciler) == 2);
    open(&gate);
    assert_eq!(
        first.join().expect("first caller"),
        ReconcileOutcome::Installed
    );
    assert_eq!(
        second.join().expect("second caller"),
        ReconcileOutcome::Installed
    );
    assert_eq!(
        ran.load(Ordering::SeqCst),
        2,
        "the in-flight run must not satisfy a request registered after it started"
    );
}

// ── DirectUdpUpstreamResolver ───────────────────────────────────

use crate::dns_wire::{build_a_response, build_error_response, RCODE_NXDOMAIN};
use std::net::UdpSocket;

/// One-shot fake DNS server on 127.0.0.1: receives a single query and sends
/// back every frame `reply` produces for it.
fn spawn_fake_dns(reply: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> std::net::SocketAddr {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fake dns");
    let addr = sock.local_addr().expect("fake dns addr");
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("cfg fake dns");
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((n, src)) = sock.recv_from(&mut buf) {
            for frame in reply(&buf[..n]) {
                let _ = sock.send_to(&frame, src);
            }
        }
    });
    addr
}

#[test]
fn direct_udp_resolves_answers_and_ttl_from_fake_server() {
    let addr = spawn_fake_dns(|query| {
        // The response builders echo the query's id + question, so the
        // client's id/question match passes without knowing the id here.
        vec![build_a_response(query, &[ip(100, 64, 1, 4), ip(100, 64, 5, 8)], 90).expect("resp")]
    });
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
    let resolved = r
        .resolve("assistant.example", AddressFamily::Ipv4)
        .expect("resolved");
    assert_eq!(
        resolved.addresses,
        vec![ip(100, 64, 1, 4), ip(100, 64, 5, 8)]
    );
    assert_eq!(resolved.ttl_seconds, 90);
}

#[test]
fn scoped_secondary_resolves_a_and_aaaa_without_using_the_primary() {
    use crate::dns_egress::{ScopedSecondaryEgress, SecondarySource};
    use crate::dns_wire::build_aaaa_response;
    use std::net::Ipv6Addr;
    use std::num::NonZeroU32;

    for (sid, family, expected) in [
        ("alice", AddressFamily::Ipv4, IpAddr::V4(ip(192, 0, 2, 1))),
        (
            "bob",
            AddressFamily::Ipv6,
            IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().expect("ipv6")),
        ),
    ] {
        let server = spawn_fake_dns(move |query| match family {
            AddressFamily::Ipv4 => {
                vec![build_a_response(query, &[ip(192, 0, 2, 1)], 60).expect("A")]
            }
            AddressFamily::Ipv6 => {
                vec![
                    build_aaaa_response(query, &["2001:db8::2".parse().expect("ipv6")], 60)
                        .expect("AAAA"),
                ]
            }
        });
        let (primary, primary_addr) = listening_dns();
        let source = Arc::new(|owner: &str| {
            matches!(owner, "alice" | "bob").then_some(SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: NonZeroU32::MIN,
            })
        });
        let policy = ScopedSecondaryEgress::new(sid.to_owned(), source).with_test_server(server);
        let mut resolver = DirectUdpUpstreamResolver::new(primary_addr, Duration::from_secs(2), 1)
            .with_egress(Arc::new(policy));
        resolver.pin_interface = |_, _, _| Ok(());
        let answer = resolver
            .resolve_tunnel_only_within("example.com", family, Duration::from_secs(2))
            .expect("scoped answer");
        assert_eq!(answer.addresses, vec![expected]);
        assert!(
            !heard_a_query(&primary),
            "the primary must not receive the query"
        );
    }
}

#[test]
fn cold_owner_relay_answer_arriving_after_one_second_stays_on_secondary() {
    use crate::dns_egress::{ScopedSecondaryEgress, SecondarySource};
    let secondary = spawn_fake_dns(|query| {
        std::thread::sleep(Duration::from_millis(1400));
        vec![build_a_response(query, &[ip(192, 0, 2, 1)], 60).expect("answer")]
    });
    let (primary, primary_addr) = listening_dns();
    let policy = ScopedSecondaryEgress::new(
        "alice".into(),
        Arc::new(|owner| {
            assert_eq!(owner, "alice");
            Some(SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: NonZeroU32::MIN,
            })
        }),
    )
    .with_test_server(secondary);
    let mut resolver = DirectUdpUpstreamResolver::for_owner(policy, OwnerDnsUse::Relay);
    resolver.server = primary_addr;
    resolver.pin_interface = |_, _, _| Ok(());
    let result = resolver.resolve_bound_owner_query("cold.example", AddressFamily::Ipv4);
    assert!(!heard_a_query(&primary), "owner DNS reached the primary");
    assert_eq!(
        result
            .expect("late answer from the owner's secondary")
            .addresses,
        vec![ip(192, 0, 2, 1)]
    );
}

#[test]
fn owner_lookup_finishing_after_dns_deadline_must_not_send() {
    use crate::dns_egress::{ScopedSecondaryEgress, SecondarySource};
    use std::sync::atomic::AtomicBool;

    let (secondary, secondary_addr) = listening_dns();
    let (primary, primary_addr) = listening_dns();
    let first = AtomicBool::new(true);
    let policy = ScopedSecondaryEgress::new(
        "alice".into(),
        Arc::new(move |_| {
            if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
            }
            Some(SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: NonZeroU32::MIN,
            })
        }),
    )
    .with_test_server(secondary_addr);
    let mut resolver = DirectUdpUpstreamResolver::for_owner(policy, OwnerDnsUse::Relay);
    resolver.server = primary_addr;
    resolver.pin_interface = |_, _, _| Ok(());
    let result = resolver.resolve_tunnel_only_within(
        "late.example",
        AddressFamily::Ipv4,
        Duration::from_millis(50),
    );
    assert!(matches!(result, Err(ResolveError::Unavailable(_))));
    assert!(!heard_a_query(&primary), "owner DNS reached the primary");
    assert!(
        !heard_a_query(&secondary),
        "query went out after the whole-call deadline"
    );
}

#[test]
fn owner_flow_dns_honors_a_hosts_file_block_without_sending_the_name() {
    let hosts = nrr_platform_api::hosts_file::StaticHostsFileReader::from_pairs([(
        "blocked.example",
        Ipv4Addr::UNSPECIFIED,
    )]);
    let answer = resolve_secondary_for_owner(
        "blocked.example",
        AddressFamily::Ipv4,
        "alice",
        Arc::new(|_| panic!("local block must finish before selecting a DNS source")),
        &hosts,
    );
    assert!(answer.is_none());
}

#[test]
fn scoped_secondary_preserves_routable_hosts_file_entries() {
    let hosts = nrr_platform_api::hosts_file::StaticHostsFileReader::from_pairs([(
        "example.com",
        Ipv4Addr::new(192, 0, 2, 8),
    )]);
    let answer = resolve_secondary_for_owner(
        "Example.COM.",
        AddressFamily::Ipv4,
        "alice",
        Arc::new(|_| panic!("a hosts-file answer must not start DNS")),
        &hosts,
    )
    .expect("hosts entry");
    assert_eq!(answer.addresses, vec![ip(192, 0, 2, 8)]);
    assert_eq!(answer.ttl_seconds, None);
}

/// An answer far larger than a classic datagram is read whole, not failed
/// against the server (which would rotate the machine off a working resolver).
#[test]
fn direct_udp_reads_an_oversized_answer_whole() {
    let addr = spawn_fake_dns(|query| {
        let mut reply = build_a_response(query, &[ip(100, 64, 1, 4)], 90).expect("resp");
        // Bytes past the declared sections, as a padding middlebox leaves them.
        reply.resize(9000, 0);
        vec![reply]
    });
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
    let resolved = r
        .resolve("assistant.example", AddressFamily::Ipv4)
        .expect("an oversized answer still resolves");
    assert_eq!(resolved.addresses, vec![ip(100, 64, 1, 4)]);
}

/// A server that never answers used to cost `attempts x timeout` no matter
/// what the caller could afford: two attempts of 1.5 s each, while the client's
/// stub resolver gives up after about one second and re-asks. The budget is the
/// whole call, retry included.
#[test]
fn direct_udp_gives_the_whole_call_back_inside_the_budget() {
    // Bound but never read from: the query is sent, nothing ever replies.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind silent");
    let addr = silent.local_addr().expect("silent addr");
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_millis(1500), 2);
    let started = std::time::Instant::now();
    let outcome = r.resolve_within(
        "assistant.example",
        AddressFamily::Ipv4,
        Duration::from_millis(300),
    );
    let spent = started.elapsed();
    assert!(
        matches!(outcome, Err(ResolveError::Unavailable(_))),
        "a silent server cannot resolve: {outcome:?}",
    );
    assert!(
        spent < Duration::from_millis(900),
        "the call spent {spent:?} of a 300ms budget — the stages are not sharing it",
    );
}

/// The `message_key` lines `run` writes to the operational log.
fn logged_lines(msg_key: &str, run: impl FnOnce()) -> Vec<serde_json::Value> {
    logged_lines_with_mode(msg_key, nrr_diagnostics::LoggingMode::Default, run)
}

fn logged_lines_with_mode(
    msg_key: &str,
    mode: nrr_diagnostics::LoggingMode,
    run: impl FnOnce(),
) -> Vec<serde_json::Value> {
    use tracing_subscriber::layer::SubscriberExt;
    let dir = tempfile::TempDir::new().expect("temp dir");
    let writer = Arc::new(nrr_diagnostics::LogWriter::open(
        nrr_diagnostics::LogWriterConfig::new(dir.path()),
    ));
    writer.filter().set_mode(mode);
    let subscriber =
        tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
    tracing::subscriber::with_default(subscriber, run);
    let wanted = format!("diag.event.{msg_key}");
    let mut lines = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("logs dir") {
        let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read");
        lines.extend(
            text.lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("ndjson"))
                .filter(|line| line["message_key"] == wanted.as_str()),
        );
    }
    lines
}

#[test]
fn no_records_reports_the_upstream_and_selected_channel() {
    for rcode in [RCODE_NXDOMAIN, 0] {
        let addr = spawn_fake_dns(move |query| {
            vec![build_error_response(query, rcode).expect("empty DNS answer")]
        });
        let resolver = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
        let lines = logged_lines_with_mode(
            "dns-upstream-no-records",
            nrr_diagnostics::LoggingMode::DeveloperTrace,
            || {
                assert_eq!(
                    resolver.resolve("absent.example", AddressFamily::Ipv4),
                    Err(ResolveError::NoRecords)
                );
            },
        );
        assert_eq!(lines.len(), 1, "missing upstream decision: {lines:?}");
        assert_eq!(lines[0]["payload"]["upstream"], addr.to_string());
        assert_eq!(lines[0]["payload"]["via_secondary"], false);
        assert_eq!(lines[0]["payload"]["family"], "ipv4");
        assert_eq!(lines[0]["payload"]["host"], "absent.example");
    }
}

#[test]
fn no_records_in_diagnostic_mode_redacts_upstream_address() {
    let addr = spawn_fake_dns(|query| {
        vec![build_error_response(query, RCODE_NXDOMAIN).expect("empty DNS answer")]
    });
    let resolver = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
    let lines = logged_lines_with_mode(
        "dns-upstream-no-records",
        nrr_diagnostics::LoggingMode::Diagnostic,
        || {
            assert_eq!(
                resolver.resolve("absent.example", AddressFamily::Ipv4),
                Err(ResolveError::NoRecords)
            );
        },
    );
    assert_eq!(lines.len(), 1, "missing diagnostic event: {lines:?}");
    assert_eq!(lines[0]["payload"]["upstream"], "<redacted>");
    assert_eq!(lines[0]["payload"]["host"], "absent.example");
    assert_eq!(lines[0]["payload"]["via_secondary"], false);
}

/// A zone apex with no address of its own: the second source answers «no such
/// address» — an answer that agrees, not a failure to report. The seeding of
/// rule hosts asks exactly these, and each one used to raise a warning.
#[test]
fn a_second_source_saying_no_records_agrees_and_raises_no_warning() {
    let inner = FixedUpstream::new(Err(ResolveError::NoRecords));
    let second = FixedUpstream::new(Err(ResolveError::NoRecords));
    let r = PoisonFallbackUpstreamResolver::new(inner as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![second as Arc<dyn UpstreamResolver>]);
    let lines = logged_lines("dns-resolver-unconfirmed-answer", || {
        let outcome = r.resolve_within("cdn.example", AddressFamily::Ipv4, Duration::from_secs(2));
        assert_eq!(outcome, Err(ResolveError::NoRecords));
    });
    assert!(lines.is_empty(), "{lines:?}");
}

/// A second source that could not answer is a real gap, and the line says why.
#[test]
fn a_failed_second_source_is_reported_with_its_reason() {
    let inner = FixedUpstream::new(Err(ResolveError::NoRecords));
    let second = FixedUpstream::new(Err(ResolveError::Unavailable("receive timed out".into())));
    let r = PoisonFallbackUpstreamResolver::new(inner as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![second as Arc<dyn UpstreamResolver>]);
    let lines = logged_lines("dns-resolver-unconfirmed-answer", || {
        let _ = r.resolve_within(
            "blocked.example",
            AddressFamily::Ipv4,
            Duration::from_secs(2),
        );
    });
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["payload"]["second_source"], "receive timed out");
}

#[test]
fn an_unconfirmed_round_names_what_cut_it_short() {
    assert_eq!(unconfirmed_because(true, None), "out of time");
    assert_eq!(unconfirmed_because(false, Some("refused")), "refused");
    assert_eq!(
        unconfirmed_because(true, Some("refused")),
        "refused; then out of time"
    );
    assert_eq!(unconfirmed_because(false, None), "no usable answer");
}

/// The confirmation round is a second opinion, not a second budget: once the
/// caller's deadline is gone there is nobody left to answer.
#[test]
fn the_second_opinion_does_not_outlive_the_caller_deadline() {
    let inner = FixedUpstream::new(Err(ResolveError::NoRecords));
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind silent");
    let addr = silent.local_addr().expect("silent addr");
    let slow: Arc<dyn UpstreamResolver> = Arc::new(DirectUdpUpstreamResolver::new(
        addr,
        Duration::from_millis(1500),
        2,
    ));
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![slow]);
    let started = std::time::Instant::now();
    let _ = r.resolve_within(
        "assistant.example",
        AddressFamily::Ipv4,
        Duration::from_millis(250),
    );
    let spent = started.elapsed();
    assert!(
        spent < Duration::from_millis(900),
        "the confirmation round spent {spent:?} past a 250ms budget",
    );
}

#[test]
fn direct_udp_resolves_ptr_names_from_fake_server() {
    // Fake server replies to the PTR query with one PTR RR (owner = pointer
    // to the question, RDATA = uncompressed target name).
    let addr = spawn_fake_dns(|query| {
        let q = crate::dns_wire::parse_question(query).expect("question");
        let mut resp = query[..q.question_end].to_vec();
        resp[2] = 0x80; // QR=1
        resp[3] = 0x80; // RA, RCODE 0
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C]); // owner → question
        resp.extend_from_slice(&crate::dns_wire::QTYPE_PTR.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        resp.extend_from_slice(&3600u32.to_be_bytes());
        let mut rdata = Vec::new();
        for label in ["feed", "example"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        vec![resp]
    });
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
    let names = r.resolve_ptr(ip(203, 0, 113, 100)).expect("ptr names");
    assert_eq!(names, vec!["feed.example".to_string()]);
}

/// A PTR answer past 2 KiB is read whole: on Windows a smaller buffer fails
/// the receive, and the answer would count as a transport failure.
#[test]
fn direct_udp_reads_an_oversized_ptr_answer_whole() {
    let addr = spawn_fake_dns(|query| {
        let mut reply = build_error_response(query, RCODE_NXDOMAIN).expect("nx");
        reply.resize(9000, 0);
        vec![reply]
    });
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
    assert_eq!(
        r.resolve_ptr(ip(203, 0, 113, 100)),
        Err(ResolveError::NoRecords)
    );
}

#[test]
fn direct_udp_nxdomain_is_authoritative_no_records() {
    let addr =
        spawn_fake_dns(|query| vec![build_error_response(query, RCODE_NXDOMAIN).expect("nx")]);
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 3);
    assert_eq!(
        r.resolve("gone.example", AddressFamily::Ipv4),
        Err(ResolveError::NoRecords),
        "NXDOMAIN must not be retried as transient"
    );
}

#[test]
fn direct_udp_ignores_mismatched_datagram_then_accepts_answer() {
    let addr = spawn_fake_dns(|query| {
        let good = build_a_response(query, &[ip(100, 64, 9, 9)], 60).expect("resp");
        let mut wrong_id = good.clone();
        wrong_id[0] ^= 0xFF; // late reply of some other query
        vec![wrong_id, good]
    });
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_secs(2), 1);
    let resolved = r
        .resolve("assistant.example", AddressFamily::Ipv4)
        .expect("resolved");
    assert_eq!(resolved.addresses, vec![ip(100, 64, 9, 9)]);
}

#[test]
fn direct_udp_reports_unavailable_when_nothing_answers() {
    // Bind-then-drop reserves a port that is closed by the time we query:
    // the ICMP port-unreachable surfaces as a transient recv error, the
    // window drains, and the resolver reports Unavailable (never hangs).
    let addr = {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        sock.local_addr().expect("addr")
    };
    let r = DirectUdpUpstreamResolver::new(addr, Duration::from_millis(120), 2);
    match r.resolve("assistant.example", AddressFamily::Ipv4) {
        Err(ResolveError::Unavailable(_)) => {}
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

#[test]
fn direct_udp_unencodable_name_is_no_records_without_network() {
    // Never resolvable → authoritative, and no socket traffic is attempted
    // (the server address is irrelevant/unroutable here).
    let r = DirectUdpUpstreamResolver::new(
        std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        Duration::from_millis(50),
        1,
    );
    assert_eq!(
        r.resolve("a..b", AddressFamily::Ipv4),
        Err(ResolveError::NoRecords)
    );
}

// ── HostsBypassDnsResolver ──────────────────────────────────────

use nrr_platform_api::dns::MockDnsResolver;

fn system_with(host: &str, ips: &[Ipv4Addr]) -> Arc<dyn DnsResolverPort> {
    let mock = MockDnsResolver::new();
    mock.set_response(
        host,
        ResolvedRecord {
            canonical_hostname: host.to_string(),
            addresses: ips.iter().copied().map(IpAddr::V4).collect(),
            ttl_seconds: Some(300),
        },
    );
    Arc::new(mock)
}

#[test]
fn hosts_bypass_off_uses_the_system_resolver() {
    let r = HostsBypassDnsResolver::new(
        system_with("pinned.example", &[ip(10, 0, 0, 1)]),
        Arc::new(|| false),
        Arc::new(|| panic!("upstream must not be consulted when bypass is off")),
        Duration::from_millis(200),
    );
    let rec = r
        .resolve("pinned.example", AddressFamily::Ipv4)
        .expect("system answer");
    assert_eq!(rec.addresses, vec![ip(10, 0, 0, 1)]);
}

#[test]
fn hosts_bypass_on_resolves_directly_past_the_system() {
    let addr = spawn_fake_dns(|query| {
        vec![build_a_response(query, &[ip(203, 0, 113, 7)], 120).expect("resp")]
    });
    let r = HostsBypassDnsResolver::new(
        // System would answer with the hosts-file pin — must NOT be used.
        system_with("pinned.example", &[ip(127, 0, 0, 1)]),
        Arc::new(|| true),
        Arc::new(move || Some(addr)),
        Duration::from_secs(2),
    );
    let rec = r
        .resolve("pinned.example", AddressFamily::Ipv4)
        .expect("direct answer");
    assert_eq!(
        rec.addresses,
        vec![ip(203, 0, 113, 7)],
        "hosts pin bypassed"
    );
    assert_eq!(rec.ttl_seconds, Some(120));
    assert_eq!(rec.canonical_hostname, "pinned.example");
}

/// A hosts file that sends a rule host to a real address of its own: every
/// program connects there, past the public answer the bypass asked for, so
/// that address is the rule's too. A black-hole pin is never one.
#[test]
fn hosts_bypass_keeps_the_address_the_hosts_file_sends_programs_to() {
    use nrr_platform_api::hosts_file::StaticHostsFileReader;
    // The fake server answers one query, so each lookup gets its own.
    let resolver = || {
        let addr = spawn_fake_dns(|query| {
            vec![build_a_response(query, &[ip(203, 0, 113, 7)], 120).expect("resp")]
        });
        HostsBypassDnsResolver::new(
            system_with("pinned.example", &[ip(198, 51, 100, 20)]),
            Arc::new(|| true),
            Arc::new(move || Some(addr)),
            Duration::from_secs(2),
        )
        .with_hosts(Arc::new(StaticHostsFileReader::from_pairs([
            ("pinned.example", ip(198, 51, 100, 20)),
            ("blackholed.example", ip(0, 0, 0, 0)),
        ])))
    };
    let rec = resolver()
        .resolve("pinned.example", AddressFamily::Ipv4)
        .expect("direct answer");
    assert_eq!(
        rec.addresses,
        vec![ip(203, 0, 113, 7), ip(198, 51, 100, 20)]
    );
    let rec = resolver()
        .resolve("blackholed.example", AddressFamily::Ipv4)
        .expect("direct answer");
    assert_eq!(rec.addresses, vec![ip(203, 0, 113, 7)]);
}

#[test]
fn hosts_bypass_falls_back_to_system_when_no_upstream() {
    let r = HostsBypassDnsResolver::new(
        system_with("host.example", &[ip(198, 51, 100, 4)]),
        Arc::new(|| true),
        Arc::new(|| None),
        Duration::from_millis(200),
    );
    let rec = r
        .resolve("host.example", AddressFamily::Ipv4)
        .expect("fallback answer");
    assert_eq!(rec.addresses, vec![ip(198, 51, 100, 4)]);
}

#[test]
fn hosts_bypass_falls_back_to_system_on_direct_timeout() {
    // Upstream present but nothing answers there (bind-then-drop reserves
    // a closed port) → transient direct failure → system fallback.
    let dead = {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        sock.local_addr().expect("addr")
    };
    let r = HostsBypassDnsResolver::new(
        system_with("host.example", &[ip(198, 51, 100, 9)]),
        Arc::new(|| true),
        Arc::new(move || Some(dead)),
        Duration::from_millis(120),
    );
    let rec = r
        .resolve("host.example", AddressFamily::Ipv4)
        .expect("fallback answer");
    assert_eq!(rec.addresses, vec![ip(198, 51, 100, 9)]);
}

/// First contacts are summed and written down once a minute, then counted
/// afresh: the answer path pays per query, the log does not.
#[test]
fn first_contact_timing_reports_once_a_minute_and_starts_over() {
    let timing = FirstContactTiming::default();
    let t0 = Instant::now();
    assert_eq!(timing.add(Duration::from_millis(2), t0), None);
    assert_eq!(
        timing.add(Duration::from_millis(12), t0 + Duration::from_secs(30)),
        None
    );
    let summary = timing
        .add(Duration::from_millis(1), t0 + Duration::from_secs(61))
        .expect("a minute has passed");
    assert_eq!(
        summary,
        FirstContactSummary {
            calls: 3,
            slow: 1,
            avg_us: 5_000,
            max_us: 12_000,
        }
    );
    assert_eq!(
        timing.add(Duration::from_millis(1), t0 + Duration::from_secs(62)),
        None,
        "the next minute starts from nothing"
    );
}

#[test]
fn a_host_the_upstream_censors_goes_straight_to_the_fallback_next_time() {
    let inner = FixedUpstream::ok(vec![ip(127, 0, 0, 1)]);
    let fallback = FixedUpstream::ok(vec![ip(100, 64, 0, 78)]);
    let r = PoisonFallbackUpstreamResolver::new(Arc::clone(&inner) as Arc<dyn UpstreamResolver>)
        .with_fallbacks(vec![Arc::clone(&fallback) as Arc<dyn UpstreamResolver>]);
    for _ in 0..2 {
        assert_eq!(
            r.resolve("Blocked.Example", AddressFamily::Ipv4)
                .expect("rescued")
                .addresses,
            vec![ip(100, 64, 0, 78)]
        );
    }
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1, "primary asked once");
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn the_censored_host_memory_expires_and_is_bounded() {
    let t0 = Instant::now();
    let mut memory = HostVerdicts::default();
    memory.remember(
        "a.example",
        AddressFamily::Ipv4,
        HostVerdict::UpstreamUnusable,
        t0,
    );
    assert_eq!(
        memory.recall(
            "A.EXAMPLE",
            AddressFamily::Ipv4,
            t0 + Duration::from_secs(1)
        ),
        Some(HostVerdict::UpstreamUnusable),
        "case-insensitive"
    );
    assert_eq!(
        memory.recall("a.example", AddressFamily::Ipv6, t0),
        None,
        "per family"
    );
    assert_eq!(
        memory.recall("a.example", AddressFamily::Ipv4, t0 + HostVerdicts::TTL),
        None,
        "expired"
    );
    for i in 0..HostVerdicts::CAPACITY * 2 {
        memory.remember(
            &format!("h{i}.example"),
            AddressFamily::Ipv4,
            HostVerdict::NothingToPin,
            t0,
        );
    }
    assert!(memory.entries.len() <= HostVerdicts::CAPACITY);
}

/// Counts the reads a DNS path makes of the rule store.
struct CountingRules {
    inner: PerUserRules,
    reads: std::sync::atomic::AtomicUsize,
}

impl RulesProvider for CountingRules {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        None
    }
    fn active_rules_for(&self, principal: &str) -> Option<ActiveRulesSnapshot> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.active_rules_for(principal)
    }
}

/// A DNS query costs no read of the rule store while nothing the books are
/// made of has moved: the store sits behind the lock every writer takes, and
/// a query waiting on it is a stalled page load. When something moves, the
/// next query reads the book again.
#[test]
fn a_rule_host_answer_reads_the_store_only_when_the_books_moved() {
    let rules = Arc::new(CountingRules {
        inner: PerUserRules(vec![(
            ALICE,
            secondary_book(vec![exact_rule("r-s", "tunnel.example")]),
        )]),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let stamp = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let seen = Arc::clone(&stamp);
    let oracle = ActiveRuleHostOracle::new(
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        Arc::new(|| Some(ALICE.to_owned())),
    )
    .with_books_stamp(Arc::new(move || seen.load(Ordering::SeqCst)));

    for _ in 0..50 {
        assert!(oracle.is_rule_host("tunnel.example"));
        assert!(!oracle.is_rule_host("elsewhere.example"));
    }
    assert_eq!(
        rules.reads.load(Ordering::SeqCst),
        1,
        "one read for 100 queries"
    );

    stamp.store(2, Ordering::SeqCst);
    assert!(oracle.is_rule_host("tunnel.example"));
    assert_eq!(
        rules.reads.load(Ordering::SeqCst),
        2,
        "a moved book is read again"
    );
}

/// A rule book behind a lock the test holds, as a writer holds the store's.
struct LockedRules {
    store: std::sync::Mutex<()>,
    book: std::sync::Mutex<CanonicalRuleBook>,
    reads: AtomicUsize,
}

impl RulesProvider for LockedRules {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        None
    }
    fn active_rules_for(&self, _principal: &str) -> Option<ActiveRulesSnapshot> {
        let _store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.reads.fetch_add(1, Ordering::SeqCst);
        Some(ActiveRulesSnapshot {
            rule_book: self
                .book
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        })
    }
}

/// When the safety re-read falls due while a writer holds the store, every
/// worker asking at that moment answers by the book it has instead of
/// parking on the lock: one stalled lookup per program is a broken internet.
/// The book is read once beside them, and a change shows once it is read.
#[test]
fn an_expired_book_answers_at_once_while_a_writer_holds_the_store() {
    let rules = Arc::new(LockedRules {
        store: std::sync::Mutex::new(()),
        book: std::sync::Mutex::new(secondary_book(vec![exact_rule("r-s", "tunnel.example")])),
        reads: AtomicUsize::new(0),
    });
    let mut books = RememberedBooks::new(Arc::clone(&rules) as Arc<dyn RulesProvider>);
    books.set_books_stamp(Arc::new(|| 1));
    let books = Arc::new(books);
    let names = |books: &RememberedBooks, at| {
        books
            .book_of_at(ALICE, at)
            .is_some_and(|book| book.names("tunnel.example"))
    };
    let t0 = Instant::now();
    assert!(names(&books, t0));

    // A change no counter follows, written while the writer holds the store.
    *rules.book.lock().expect("book") = secondary_book(vec![]);
    let writer = rules.store.lock().expect("store");
    let expired = t0 + BOOK_MEMO_TTL + Duration::from_millis(1);
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..8 {
        let (books, tx) = (Arc::clone(&books), tx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(names(&books, expired));
        });
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    for _ in 0..8 {
        let answer = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("a query waited on the store's lock");
        assert!(answer, "the remembered book answers");
    }
    drop(writer);

    let deadline = Instant::now() + Duration::from_secs(5);
    while names(&books, expired) {
        assert!(Instant::now() < deadline, "the change never showed");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(rules.reads.load(Ordering::SeqCst), 2, "one re-read for all");
}

/// The rule-host check runs on every query: against a large book it judges
/// only the rules that can name the query, not every rule the user has, and
/// still answers as the whole book would.
#[test]
fn a_rule_host_check_judges_only_the_rules_that_can_name_the_query() {
    let rule = |id: String, address: CanonicalAddressMatch| CanonicalRule {
        address_match: Some(address),
        ..exact_rule(&id, "unused.example")
    };
    let mut book: Vec<CanonicalRule> = (0..5000)
        .map(|i| {
            rule(
                format!("e{i}"),
                CanonicalAddressMatch::ExactFqdn(format!("site{i}.example")),
            )
        })
        .collect();
    book.push(rule(
        "s".into(),
        CanonicalAddressMatch::SuffixDomain("cdn.example".into()),
    ));
    book.push(rule(
        "z".into(),
        CanonicalAddressMatch::Zone("corp.intra".into()),
    ));
    book.push(rule("ru".into(), CanonicalAddressMatch::Zone("ru".into())));
    let rules = Arc::new(PerUserRules(vec![(ALICE, secondary_book(book))]));
    let oracle = ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.to_owned())))
        .with_books_stamp(Arc::new(|| 1));
    assert!(oracle.is_rule_host("site1.example"), "the book is read");

    let judged = |ask: &dyn Fn() -> bool| {
        crate::dns_observation_consumer::RULES_JUDGED.with(|n| n.set(0));
        let answer = ask();
        (
            answer,
            crate::dns_observation_consumer::RULES_JUDGED.with(std::cell::Cell::get),
        )
    };
    for (host, named) in [
        ("site4999.example", true),
        ("a.b.cdn.example", true),
        ("x.corp.intra", true),
        ("news.ru", true),
        ("nobody.example", false),
        ("site1.example.attacker.net", false),
    ] {
        let (answer, count) = judged(&|| oracle.is_rule_host(host));
        assert_eq!(answer, named, "{host}");
        assert!(count <= 3, "{host}: {count} of 5003 rules judged");
    }
    let (held, count) = judged(&|| oracle.held_only_by_public_zone("news.ru"));
    assert!(held);
    assert!(count <= 3, "{count} of 5003 rules judged");
}

/// Every question a query asks about its users used to lock the session
/// registry and copy the list again: is it a rule host, does a guard hold,
/// whose guard. One query asks the source once; the next query asks afresh,
/// so a user signing in is seen by the very next query.
#[test]
fn one_query_asks_who_is_served_once_and_the_next_query_asks_again() {
    use crate::dns_resolver::LeakGuardPosture;
    let (rules, _) = two_users();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served: ResolverPrincipalsFn = {
        let asked = Arc::clone(&asked);
        Arc::new(move || {
            asked.fetch_add(1, Ordering::SeqCst);
            vec![ALICE.to_owned(), BOB.to_owned()]
        })
    };
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.to_owned())))
            .with_served(Arc::clone(&served)),
    );
    let guard = HostOwnersLeakGuard::new(
        Arc::clone(&oracle),
        Arc::clone(&served),
        Arc::new(|sid: &str| sid == BOB),
    );
    let answer = || {
        (
            oracle.is_rule_host("bob-site.example"),
            guard.blocking_for_host("bob-site.example"),
            oracle.is_rule_host("nobody.example"),
            guard.blocking_for_host("alice-site.example"),
        )
    };
    assert_eq!(one_query(answer), (true, true, false, false));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "one ask for the whole query"
    );
    assert_eq!(one_query(answer), (true, true, false, false));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the next query asks afresh"
    );
    // Outside a query nothing is remembered.
    assert_eq!(answer(), (true, true, false, false));
    assert!(asked.load(Ordering::SeqCst) > 3);
}

// ── FCrDNS lookups and "DNS through the tunnel" ─────────────────────────────

/// A DNS server that only listens: whether it heard anything is the question.
fn listening_dns() -> (UdpSocket, std::net::SocketAddr) {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    sock.set_nonblocking(true).expect("nonblocking");
    let addr = sock.local_addr().expect("addr");
    (sock, addr)
}

fn heard_a_query(sock: &UdpSocket) -> bool {
    let mut buf = [0u8; 512];
    sock.recv_from(&mut buf).is_ok()
}

#[test]
fn secondary_tcp_retry_refuses_a_changed_binding() {
    use crate::dns_egress::{SecondaryPreferredEgress, SecondarySource};
    use std::num::NonZeroU32;
    use std::sync::Mutex;

    for replacement in [
        None,
        Some(SecondarySource {
            address: Ipv4Addr::new(127, 0, 0, 2),
            interface_index: NonZeroU32::MIN,
        }),
        Some(SecondarySource {
            address: Ipv4Addr::LOCALHOST,
            interface_index: NonZeroU32::new(2).expect("index"),
        }),
    ] {
        let (primary, primary_addr) = listening_dns();
        let (udp, tcp) = crate::dns_listener::udp_and_tcp_on_one_port();
        let server = udp.local_addr().expect("secondary DNS server");
        tcp.set_nonblocking(true).expect("nonblocking");
        udp.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let source = Arc::new(Mutex::new(Some(SecondarySource {
            address: Ipv4Addr::LOCALHOST,
            interface_index: NonZeroU32::MIN,
        })));
        let changed = Arc::clone(&source);
        let server_task = std::thread::spawn(move || {
            let mut query = [0u8; 512];
            let (size, peer) = udp.recv_from(&mut query).expect("udp query");
            *changed.lock().expect("source") = replacement;
            query[2] |= 0x82; // Response with TC set: retry would use the old binding.
            udp.send_to(&query[..size], peer)
                .expect("truncated response");
        });
        let rules = Arc::new(FakeRules {
            primary: CanonicalRuleSet::from_rules(Vec::new()),
            secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "routed.example")]),
        });
        let oracle = Arc::new(
            ActiveRuleHostOracle::new(rules, Arc::new(|| Some("S-1-5-21-1".into())))
                .with_served(Arc::new(|| vec!["S-1-5-21-1".into()])),
        );
        let policy = SecondaryPreferredEgress::new(
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(move || *source.lock().expect("source")),
        )
        .with_rule_hosts(oracle)
        .with_rule_host_server(server);
        let mut resolver =
            DirectUdpUpstreamResolver::new(primary_addr, Duration::from_millis(300), 1)
                .with_egress(Arc::new(policy));
        resolver.pin_interface = |_, _, _| Ok(());
        let result = resolver.resolve_tunnel_only_within(
            "routed.example",
            AddressFamily::Ipv4,
            Duration::from_secs(2),
        );
        server_task.join().expect("server task");
        assert!(matches!(result, Err(ResolveError::Unavailable(_))));
        assert!(
            tcp.accept().is_err(),
            "TCP SYN used a revoked secondary binding"
        );
        assert!(!heard_a_query(&primary), "revocation fell back to primary");
    }
}

#[test]
fn secondary_udp_does_not_send_after_binding_disappears() {
    use crate::dns_egress::{SecondaryPreferredEgress, SecondarySource};
    use std::num::NonZeroU32;

    let (primary, primary_addr) = listening_dns();
    let (secondary, secondary_addr) = listening_dns();
    let reads = AtomicUsize::new(0);
    let policy = SecondaryPreferredEgress::new(
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(move || {
            (reads.fetch_add(1, Ordering::Relaxed) == 0).then_some(SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: NonZeroU32::MIN,
            })
        }),
    )
    .with_rule_hosts(Arc::new(
        ActiveRuleHostOracle::new(
            Arc::new(FakeRules {
                primary: CanonicalRuleSet::from_rules(Vec::new()),
                secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "routed.example")]),
            }),
            Arc::new(|| Some("S-1-5-21-1".into())),
        )
        .with_served(Arc::new(|| vec!["S-1-5-21-1".into()])),
    ))
    .with_rule_host_server(secondary_addr);
    let mut resolver = DirectUdpUpstreamResolver::new(primary_addr, Duration::from_millis(100), 1)
        .with_egress(Arc::new(policy));
    resolver.pin_interface = |_, _, _| Ok(());
    let result = resolver.resolve_tunnel_only_within(
        "routed.example",
        AddressFamily::Ipv4,
        Duration::from_secs(1),
    );
    assert!(matches!(result, Err(ResolveError::Unavailable(_))));
    assert!(
        !heard_a_query(&secondary),
        "UDP query used a revoked secondary binding"
    );
    assert!(!heard_a_query(&primary), "revocation fell back to primary");
}

#[test]
fn secondary_udp_refuses_a_different_served_sid_on_the_same_binding() {
    use crate::dns_egress::{SecondaryPreferredEgress, SecondarySource};
    use std::num::NonZeroU32;
    use std::sync::Mutex;

    for replacement in [
        vec!["S-1-5-21-2".to_owned()],
        vec!["S-1-5-21-1".to_owned(), "S-1-5-21-2".to_owned()],
    ] {
        let (primary, primary_addr) = listening_dns();
        let (secondary, secondary_addr) = listening_dns();
        let served = Arc::new(Mutex::new(vec!["S-1-5-21-1".to_owned()]));
        let observed = Arc::clone(&served);
        let oracle = Arc::new(
            ActiveRuleHostOracle::new(
                Arc::new(FakeRules {
                    primary: CanonicalRuleSet::from_rules(Vec::new()),
                    secondary: CanonicalRuleSet::from_rules(vec![exact_rule(
                        "r-s",
                        "routed.example",
                    )]),
                }),
                Arc::new(|| Some("S-1-5-21-1".into())),
            )
            .with_served(Arc::new(move || observed.lock().expect("served").clone())),
        );
        let policy = SecondaryPreferredEgress::new(
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(move || {
                *served.lock().expect("served") = replacement.clone();
                Some(SecondarySource {
                    address: Ipv4Addr::LOCALHOST,
                    interface_index: NonZeroU32::MIN,
                })
            }),
        )
        .with_rule_hosts(oracle)
        .with_rule_host_server(secondary_addr);
        let mut resolver =
            DirectUdpUpstreamResolver::new(primary_addr, Duration::from_millis(100), 1)
                .with_egress(Arc::new(policy));
        resolver.pin_interface = |_, _, _| Ok(());
        let result = one_query(|| {
            resolver.resolve_tunnel_only_within(
                "routed.example",
                AddressFamily::Ipv4,
                Duration::from_secs(1),
            )
        });
        assert!(matches!(result, Err(ResolveError::Unavailable(_))));
        assert!(
            !heard_a_query(&secondary),
            "DNS used a different served SID on the same binding"
        );
        assert!(!heard_a_query(&primary), "SID change fell back to primary");
    }
}

#[test]
fn secondary_ptr_does_not_send_or_retry_after_binding_disappears() {
    use crate::dns_egress::{DnsEgress, SecondaryPreferredEgress};
    use std::num::NonZeroU32;

    let (secondary, secondary_addr) = listening_dns();
    let (primary, primary_addr) = listening_dns();
    let reads = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&reads);
    let policy = SecondaryPreferredEgress::new(
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        Arc::new(move || {
            observed.fetch_add(1, Ordering::Relaxed);
            None
        }),
    )
    .with_rule_hosts(Arc::new(
        ActiveRuleHostOracle::new(
            Arc::new(FakeRules {
                primary: CanonicalRuleSet::from_rules(Vec::new()),
                secondary: CanonicalRuleSet::from_rules(Vec::new()),
            }),
            Arc::new(|| Some("S-1-5-21-1".into())),
        )
        .with_served(Arc::new(|| vec!["S-1-5-21-1".into()])),
    ));
    let pinned = PinnedEgress {
        managed: None,
        egress: DnsEgress {
            server: secondary_addr,
            bind: Some(Ipv4Addr::LOCALHOST.into()),
            interface_index: Some(NonZeroU32::MIN),
            via_secondary: true,
        },
        owner: Some("S-1-5-21-1".into()),
        policy: Arc::new(policy),
    };
    let mut resolver = DirectUdpUpstreamResolver::new(primary_addr, Duration::from_millis(100), 2)
        .with_egress(Arc::new(pinned));
    resolver.pin_interface = |_, _, _| Ok(());
    assert!(resolver.resolve_ptr(Ipv4Addr::new(203, 0, 113, 9)).is_err());
    assert!(
        !heard_a_query(&secondary),
        "PTR used a revoked secondary binding"
    );
    assert!(!heard_a_query(&primary), "PTR fell back to primary");
    assert_eq!(reads.load(Ordering::Relaxed), 1, "revocation retried");
}

#[test]
fn secondary_dns_cannot_hand_cleartext_to_a_tun_forwarder() {
    use crate::dns_egress::{DnsEgressPolicy, SecondaryPreferredEgress, SecondarySource};

    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(Vec::new()),
        secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "routed.example")]),
    });
    let policy = SecondaryPreferredEgress::new(
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        Arc::new(|| {
            Some(SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: NonZeroU32::MIN,
            })
        }),
    )
    .with_rule_hosts(Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some("S-1-5-21-1".into())))
            .with_served(Arc::new(|| vec!["S-1-5-21-1".into()])),
    ));
    let mut resolver = DirectUdpUpstreamResolver::new(
        (Ipv4Addr::LOCALHOST, 53).into(),
        Duration::from_millis(100),
        1,
    );
    resolver.pin_interface = |_, _, _| Ok(());
    for attempt in 0..3 {
        let mut path = policy.decide(attempt).expect("live secondary");
        assert_eq!(
            path.server.port(),
            443,
            "secondary needs HTTPS when DoT is unavailable"
        );
        // A stale port-53 decision cannot reopen plaintext, even on retry.
        path.server.set_port(53);
        assert!(resolver.open_socket(&path).is_err());
    }
}

struct FixedTunnel(Option<crate::dns_egress::DnsEgress>);
impl crate::dns_egress::DnsEgressPolicy for FixedTunnel {
    fn decide(&self, _attempt: u32) -> Option<crate::dns_egress::DnsEgress> {
        self.0
    }

    fn binding_is_current(&self, egress: &crate::dns_egress::DnsEgress) -> bool {
        self.0.as_ref() == Some(egress)
    }
}

#[cfg(target_os = "linux")]
fn loopback_index() -> std::num::NonZeroU32 {
    std::fs::read_to_string("/sys/class/net/lo/ifindex")
        .expect("loopback index")
        .trim()
        .parse()
        .expect("nonzero loopback interface index")
}

#[cfg(windows)]
fn loopback_index() -> std::num::NonZeroU32 {
    use nrr_platform_windows::windows_api::{ProductionWindowsApi, RouteTablePort};
    ProductionWindowsApi
        .get_adapter_infos()
        .expect("IPv4 adapters")
        .iter()
        .find(|adapter| adapter.ipv4_addresses.contains(&Ipv4Addr::LOCALHOST))
        .and_then(|adapter| std::num::NonZeroU32::new(adapter.index))
        .expect("loopback interface index")
}

#[cfg(any(target_os = "linux", windows))]
fn pin_test_interface(
    socket: SocketHandle<'_>,
    index: NonZeroU32,
    destination: Ipv4Addr,
) -> Result<(), PlatformError> {
    use nrr_platform_api::source_link::InterfacePinner;
    #[cfg(target_os = "linux")]
    let pinner = nrr_platform_linux::source_link::BindToSourceDevice;
    #[cfg(windows)]
    let pinner = nrr_platform_windows::source_link::UnicastInterface;
    pinner.pin_ipv4(socket, index, destination)
}

#[cfg(target_os = "linux")]
#[test]
fn secondary_udp_socket_is_constrained_to_loopback_ifindex() {
    let server = (Ipv4Addr::LOCALHOST, 5353).into();
    let index = loopback_index();
    let egress = crate::dns_egress::DnsEgress {
        server,
        bind: Some(Ipv4Addr::LOCALHOST.into()),
        interface_index: Some(index),
        via_secondary: true,
    };
    let mut resolver = DirectUdpUpstreamResolver::new(server, Duration::from_millis(50), 1);
    resolver.pin_interface = pin_test_interface;
    let socket = resolver.open_socket(&egress).expect("socket");
    // Older supported kernels expose the bound interface by name only.
    let actual = socket2::SockRef::from(&socket)
        .device()
        .expect("socket interface");
    assert_eq!(
        actual.as_deref(),
        Some(b"lo".as_slice()),
        "a source IP alone does not constrain the socket to the assigned interface"
    );
}

#[test]
fn rejected_secondary_binding_sends_no_udp_query_or_tcp_handshake() {
    let (provider, provider_addr) = listening_dns();
    let (secondary, secondary_addr) = listening_dns();
    let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("secondary TCP server");
    tcp.set_nonblocking(true).expect("nonblocking TCP listener");
    let egress = crate::dns_egress::DnsEgress {
        server: secondary_addr,
        bind: Some(Ipv4Addr::LOCALHOST.into()),
        interface_index: Some(NonZeroU32::MIN),
        via_secondary: true,
    };
    let mut resolver = DirectUdpUpstreamResolver::new(provider_addr, Duration::from_millis(50), 2)
        .with_egress(Arc::new(FixedTunnel(Some(egress))));
    resolver.pin_interface = |_, _, _| {
        Err(PlatformError::NotSupported {
            reason: "test binding refused",
        })
    };
    let host = "protected.example";
    assert!(resolver.resolve(host, AddressFamily::Ipv4).is_err());
    let tcp_egress = BoundDnsEgress {
        managed: None,
        egress: crate::dns_egress::DnsEgress {
            server: tcp.local_addr().expect("TCP server address"),
            ..egress
        },
        owner: None,
    };
    assert!(resolver
        .attempt_tcp(&[], 1, host, 1, &tcp_egress, Duration::from_millis(50))
        .is_err());
    let tcp_connected = match tcp.accept() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(e) => panic!("TCP listener unavailable: {e}"),
    };
    assert_eq!(
        (
            heard_a_query(&provider),
            heard_a_query(&secondary),
            tcp_connected
        ),
        (false, false, false),
        "refusing the interface must stop the provider retry, secondary UDP and TCP handshake"
    );
}

/// With "DNS through the tunnel" off, the provider still never answers for a
/// name an additional-link rule names: a stub it handed back would be pinned
/// into the tunnel. A main-link rule host and any other name ask it as before.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn with_the_setting_off_only_additional_link_rule_hosts_skip_the_provider() {
    let (provider, provider_addr) = listening_dns();
    let (rule_host_resolver, rule_host_addr) = listening_dns();
    let rules = Arc::new(FakeRules {
        primary: CanonicalRuleSet::from_rules(vec![exact_rule("r-p", "main.example")]),
        secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "tunnel.example")]),
    });
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some("S-1-5-21-1".to_string())))
            .with_served(Arc::new(|| vec!["S-1-5-21-1".into()])),
    );
    let policy = crate::dns_egress::SecondaryPreferredEgress::new(
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(|| {
            Some(crate::dns_egress::SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: loopback_index(),
            })
        }),
    )
    .with_rule_hosts(oracle)
    .with_rule_host_server(rule_host_addr);
    let mut resolver = DirectUdpUpstreamResolver::new(provider_addr, Duration::from_millis(50), 1)
        .with_egress(Arc::new(policy));
    resolver.pin_interface = pin_test_interface;
    let asked = |host: &str| {
        let _ = resolver.resolve(host, AddressFamily::Ipv4);
        std::thread::sleep(Duration::from_millis(50));
        (heard_a_query(&provider), heard_a_query(&rule_host_resolver))
    };

    assert_eq!(
        asked("tunnel.example"),
        (false, true),
        "an additional-link rule host is asked through the tunnel only"
    );
    assert_eq!(
        asked("main.example"),
        (true, false),
        "a main-link rule host"
    );
    assert_eq!(
        asked("other.example"),
        (true, false),
        "a name no rule names"
    );
}

/// With "DNS through the tunnel" on, the reverse lookup of a dropped address
/// and its forward check never go to the provider's resolver: through the
/// tunnel when it is up, not at all while it is down.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn reverse_lookups_follow_dns_through_the_tunnel() {
    let (provider, provider_addr) = listening_dns();
    let (public, public_addr) = listening_dns();
    let upstream: Arc<dyn Fn() -> Option<std::net::SocketAddr> + Send + Sync> =
        Arc::new(move || Some(provider_addr));
    let setting_on = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let down = FcrdnsUpstreamResolver::new(Arc::clone(&upstream), Duration::from_millis(50))
        .with_tunnel_policy(Arc::new(FixedTunnel(None)), Arc::clone(&setting_on));
    assert!(down.resolve_ptr(ip(203, 0, 113, 9)).is_empty());
    assert!(down.resolve_a("named.example").is_empty());
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !heard_a_query(&provider),
        "tunnel down: the provider hears nothing"
    );

    let mut up = FcrdnsUpstreamResolver::new(Arc::clone(&upstream), Duration::from_millis(50))
        .with_tunnel_policy(
            Arc::new(FixedTunnel(Some(crate::dns_egress::DnsEgress {
                server: public_addr,
                bind: Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
                interface_index: Some(loopback_index()),
                via_secondary: true,
            }))),
            Arc::clone(&setting_on),
        );
    up.pin_interface = pin_test_interface;
    let _ = up.resolve_ptr(ip(203, 0, 113, 9));
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !heard_a_query(&provider),
        "tunnel up: the provider hears nothing"
    );
    assert!(heard_a_query(&public), "the lookup went through the tunnel");

    setting_on.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = down.resolve_ptr(ip(203, 0, 113, 9));
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        heard_a_query(&provider),
        "setting off: the provider is asked as before"
    );
}

#[test]
fn shared_ptr_does_not_fall_back_to_primary_when_secondary_is_unavailable() {
    let (provider, provider_addr) = listening_dns();
    let (rules, served) = two_users();
    let oracle = Arc::new(
        ActiveRuleHostOracle::new(rules, Arc::new(|| Some(ALICE.into()))).with_served(served),
    );
    let enabled = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let policy =
        crate::dns_egress::SecondaryPreferredEgress::new(Arc::clone(&enabled), Arc::new(|| None))
            .with_rule_hosts(oracle);
    let resolver = DirectUdpUpstreamResolver::new(provider_addr, Duration::from_millis(30), 1)
        .with_egress(Arc::new(policy));
    assert!(resolver.resolve_ptr(ip(203, 0, 113, 9)).is_err());
    assert!(
        !heard_a_query(&provider),
        "a refused PTR must not reach the provider"
    );
    enabled.store(false, std::sync::atomic::Ordering::SeqCst);
    let _ = resolver.resolve_ptr(ip(203, 0, 113, 9));
    assert!(heard_a_query(&provider), "feature off retains the provider");
}

#[test]
fn secondary_rule_host_never_uses_system_dns_when_background_dns_cannot_use_secondary() {
    let (_silent, addr) = listening_dns();
    let routed = "routed.example";
    let ordinary = "ordinary.example";
    let mut violations = Vec::new();
    for (case, bypass, captured, source) in [
        ("bypass disabled", false, Some(addr), None),
        ("upstream missing", true, None, None),
        (
            "direct query timeout",
            true,
            Some(addr),
            Some(Ipv4Addr::LOCALHOST),
        ),
    ] {
        let system = Arc::new(MockDnsResolver::new());
        for hostname in [routed, ordinary] {
            system.set_response(
                hostname,
                ResolvedRecord {
                    canonical_hostname: hostname.into(),
                    addresses: vec![ip(198, 51, 100, 7).into()],
                    ttl_seconds: Some(300),
                },
            );
        }
        let oracle = Arc::new(
            ActiveRuleHostOracle::new(
                Arc::new(FakeRules {
                    primary: CanonicalRuleSet::from_rules(Vec::new()),
                    secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", routed)]),
                }),
                Arc::new(|| Some("S-1-5-21-1".into())),
            )
            .with_served(Arc::new(|| vec!["S-1-5-21-1".into()])),
        );
        let policy = crate::dns_egress::SecondaryPreferredEgress::new(
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(move || {
                source.map(|address| crate::dns_egress::SecondarySource {
                    address,
                    interface_index: std::num::NonZeroU32::MIN,
                })
            }),
        )
        .with_rule_hosts(oracle)
        .with_rule_host_server(addr);
        let resolver = HostsBypassDnsResolver::new(
            Arc::clone(&system) as Arc<dyn DnsResolverPort>,
            Arc::new(move || bypass),
            Arc::new(move || captured),
            Duration::from_millis(30),
        )
        .with_egress(Arc::new(policy));

        let answer = resolver.resolve(routed, AddressFamily::Ipv4);
        assert_eq!(
            resolver
                .resolve(ordinary, AddressFamily::Ipv4)
                .expect("ordinary name must retain system DNS")
                .addresses,
            vec![IpAddr::V4(ip(198, 51, 100, 7))],
        );
        let system_queries = system.observed_queries();
        if answer.is_ok() || system_queries != [ordinary] {
            violations.push((case, answer, system_queries));
        }
    }
    assert!(
        violations.is_empty(),
        "secondary rule names must never reach the system resolver: {violations:?}"
    );
}

#[test]
fn explicit_dns_observation_distinguishes_no_eligible_egress_without_a_second_query() {
    struct NoEligible;
    impl crate::dns_egress::DnsEgressPolicy for NoEligible {
        fn decide(&self, _: u32) -> Option<crate::dns_egress::DnsEgress> {
            None
        }

        fn decide_for(&self, _: &str, _: u32) -> crate::dns_egress::NamedDnsEgress {
            crate::dns_egress::NamedDnsEgress::SecondaryUnavailable
        }
    }

    let (listener, addr) = listening_dns();
    let blocked = DirectUdpUpstreamResolver::new(addr, Duration::from_millis(100), 1)
        .with_egress(Arc::new(NoEligible));
    let (result, observation) = blocked.resolve_with_egress_observation(
        "no-egress.example",
        AddressFamily::Ipv4,
        Duration::from_secs(1),
    );
    assert!(matches!(result, Err(ResolveError::Unavailable(_))));
    assert!(!heard_a_query(&listener), "egress refusal sent a query");
    assert_eq!(observation, DnsEgressObservation::NoEligibleEgress);

    let allowed = DirectUdpUpstreamResolver::new(addr, Duration::from_millis(100), 1);
    let (result, observation) = allowed.resolve_with_egress_observation(
        "zero-budget.example",
        AddressFamily::Ipv4,
        Duration::ZERO,
    );
    assert!(matches!(result, Err(ResolveError::Unavailable(_))));
    assert_eq!(observation, DnsEgressObservation::Unknown);
    assert!(!heard_a_query(&listener), "zero budget sent a query");

    let (result, observation) = allowed.resolve_with_egress_observation(
        "timeout.example",
        AddressFamily::Ipv4,
        Duration::from_secs(1),
    );
    assert!(matches!(result, Err(ResolveError::Unavailable(_))));
    assert_eq!(observation, DnsEgressObservation::Unknown);
    assert!(
        heard_a_query(&listener),
        "the single allowed attempt did not send"
    );
    assert!(!heard_a_query(&listener), "observation sent an extra query");
}

#[test]
fn explicit_dns_observation_final_refusal_does_not_erase_a_prior_sent_retry() {
    struct RefuseAfterFirst;
    impl crate::dns_egress::DnsEgressPolicy for RefuseAfterFirst {
        fn decide(&self, _: u32) -> Option<crate::dns_egress::DnsEgress> {
            None
        }

        fn decide_for(&self, _: &str, attempt: u32) -> crate::dns_egress::NamedDnsEgress {
            if attempt == 0 {
                crate::dns_egress::NamedDnsEgress::CallerUpstream
            } else {
                crate::dns_egress::NamedDnsEgress::SecondaryUnavailable
            }
        }
    }

    let (listener, addr) = listening_dns();
    let resolver = DirectUdpUpstreamResolver::new(addr, Duration::from_millis(100), 2)
        .with_egress(Arc::new(RefuseAfterFirst));
    let (result, observation) = resolver.resolve_with_egress_observation(
        "retry.example",
        AddressFamily::Ipv4,
        Duration::from_secs(2),
    );
    assert!(matches!(result, Err(ResolveError::Unavailable(_))));
    assert_eq!(observation, DnsEgressObservation::NoEligibleEgress);
    assert!(heard_a_query(&listener), "first attempt should have sent");
    assert!(
        !heard_a_query(&listener),
        "refused retry sent another query"
    );
}

#[test]
fn explicit_dns_observation_concurrent_calls_do_not_exchange_decisions() {
    use std::sync::Condvar;

    struct Rendezvous {
        barrier: Arc<(Mutex<u8>, Condvar)>,
        refuse: bool,
    }
    impl crate::dns_egress::DnsEgressPolicy for Rendezvous {
        fn decide(&self, _: u32) -> Option<crate::dns_egress::DnsEgress> {
            None
        }

        fn decide_for(&self, _: &str, _: u32) -> crate::dns_egress::NamedDnsEgress {
            let (lock, changed) = &*self.barrier;
            let mut arrived = lock.lock().expect("test barrier");
            *arrived += 1;
            changed.notify_all();
            let (arrived, _) = changed
                .wait_timeout_while(arrived, Duration::from_secs(5), |count| *count < 2)
                .expect("test barrier wait");
            assert_eq!(*arrived, 2, "both DNS calls must overlap");
            if self.refuse {
                crate::dns_egress::NamedDnsEgress::SecondaryUnavailable
            } else {
                crate::dns_egress::NamedDnsEgress::CallerUpstream
            }
        }
    }

    let (listener, addr) = listening_dns();
    let barrier = Arc::new((Mutex::new(0), Condvar::new()));
    let make = |refuse| {
        DirectUdpUpstreamResolver::new(addr, Duration::from_millis(100), 1).with_egress(Arc::new(
            Rendezvous {
                barrier: Arc::clone(&barrier),
                refuse,
            },
        ))
    };
    let blocked = make(true);
    let allowed = make(false);
    let (blocked_result, allowed_result) = std::thread::scope(|scope| {
        let blocked = scope.spawn(|| {
            blocked.resolve_with_egress_observation(
                "shared.example",
                AddressFamily::Ipv4,
                Duration::from_secs(6),
            )
        });
        let allowed = scope.spawn(|| {
            allowed.resolve_with_egress_observation(
                "shared.example",
                AddressFamily::Ipv4,
                Duration::from_secs(6),
            )
        });
        (
            blocked.join().expect("blocked call"),
            allowed.join().expect("allowed call"),
        )
    });
    assert!(matches!(
        blocked_result.0,
        Err(ResolveError::Unavailable(_))
    ));
    assert!(matches!(
        allowed_result.0,
        Err(ResolveError::Unavailable(_))
    ));
    assert_eq!(blocked_result.1, DnsEgressObservation::NoEligibleEgress);
    assert_eq!(allowed_result.1, DnsEgressObservation::Unknown);
    assert!(
        heard_a_query(&listener),
        "allowed call should have sent once"
    );
    assert!(
        !heard_a_query(&listener),
        "concurrent calls sent an extra query"
    );
}
