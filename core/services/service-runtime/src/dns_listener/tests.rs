use super::*;
use crate::secondary_address_owners::SecondaryAddressOwners;
use nrr_platform_api::dns::AddressFamily;

mod managed_dns;
mod split_dns;

/// A name one server calls non-existent is not settled: the machine may
/// hold a resolver for a namespace nobody outside has heard of. The field
/// case is a corporate host and a machine on the LAN, both of which
/// stopped resolving once every name was pointed at us.
#[test]
fn a_non_existent_reply_is_recognised_and_a_real_answer_is_not() {
    use crate::dns_wire::{build_address_query, build_error_response, RCODE_SERVFAIL};
    let query = build_address_query(0x4242, "host.corp.example", QTYPE_A).expect("query");

    let nx = build_error_response(&query, RCODE_NXDOMAIN).expect("nx");
    assert!(reply_is_nxdomain(&nx));

    // Every other outcome leaves the answer alone: a server failure is
    // retried elsewhere, and a real answer is the end of the question.
    let servfail = build_error_response(&query, RCODE_SERVFAIL).expect("servfail");
    assert!(!reply_is_nxdomain(&servfail));
    let answer = build_a_response(&query, &[Ipv4Addr::new(10, 0, 0, 4)], 60).expect("a");
    assert!(!reply_is_nxdomain(&answer));

    // A truncated buffer is not an answer at all, so it is not a
    // non-existence either — treating it as one would send every
    // malformed reply on a second round of queries.
    assert!(!reply_is_nxdomain(&[]));
    assert!(!reply_is_nxdomain(&[0u8; 3]));
}

/// The forward path relays bytes straight to the client's stub resolver, so
/// what it accepts becomes the OS cache and, downstream, the rule host cache
/// the routes and kill-switch exemptions are built from.
#[test]
fn a_forwarded_reply_is_accepted_only_when_it_answers_our_query() {
    use crate::dns_wire::build_address_query;
    let query = build_address_query(0x1234, "example.com", QTYPE_A).expect("query");

    let mut good = query.clone();
    good[2] |= 0x80; // QR = response
    assert!(reply_answers_query(&query, &good));

    // Somebody else's transaction.
    let mut wrong_id = good.clone();
    wrong_id[0] = 0xFF;
    assert!(!reply_answers_query(&query, &wrong_id));

    // Right id, different question - the shape a blind forger produces
    // when it guesses the id but not what was asked.
    let mut other = build_address_query(0x1234, "evil.example", QTYPE_A).expect("query");
    other[2] |= 0x80;
    assert!(!reply_answers_query(&query, &other));

    // A query echoed back is not an answer.
    assert!(!reply_answers_query(&query, &query));

    // Case differences in the echoed name are legal (0x20 encoding).
    let mut mixed = build_address_query(0x1234, "ExAmPlE.CoM", QTYPE_A).expect("query");
    mixed[2] |= 0x80;
    assert!(reply_answers_query(&query, &mixed));
}
use crate::dns_resolver::{ReconcileOutcome, ResolvedAddresses};
use crate::dns_wire::{parse_question, QTYPE_HTTPS};
use std::net::{IpAddr, Ipv4Addr};

// ── Fake ports ────────────────────────────────────────────────────────────

struct Oracle(Vec<String>);
impl RuleHostOracle for Oracle {
    fn is_rule_host(&self, hostname: &str) -> bool {
        self.0.iter().any(|h| h.as_str() == hostname)
    }
}
struct Upstream(Result<ResolvedAddresses, ResolveError>);
impl UpstreamResolver for Upstream {
    fn resolve_within(
        &self,
        _h: &str,
        _family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.0.clone()
    }

    fn resolve_tunnel_only_within(
        &self,
        _h: &str,
        _family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.0.clone()
    }
}
struct NoopSink;
impl FactSink for NoopSink {
    fn record(&self, _h: &str, _r: &ResolvedAddresses) {}
}
struct OkReconciler;
impl SyncReconciler for OkReconciler {
    fn reconcile_now(&self, _d: Duration) -> ReconcileOutcome {
        ReconcileOutcome::Installed
    }
}

fn listener(
    rule_hosts: &[&str],
    upstream: Result<ResolvedAddresses, ResolveError>,
) -> DnsInterceptListener {
    DnsInterceptListener::new(
        Arc::new(Oracle(rule_hosts.iter().map(|s| s.to_string()).collect())),
        Arc::new(Upstream(upstream)),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        // TEST-NET-1 (RFC 5737): a forwarder that can never answer. Pointing
        // at 127.0.0.1:53 made these tests consult whatever resolver the
        // machine runs — our own service, when it is up.
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_millis(150),
        Duration::from_millis(150),
    )
}

#[test]
fn system_https_must_apply_the_tcp_rule_and_refuse_ambiguous_questions() {
    let l = listener(
        &["protected.example"],
        Err(ResolveError::Unavailable("offline".into())),
    );
    let q = query("protected.example", QTYPE_A);
    let reply = l
        .answer_system_https_wire(&q)
        .expect("DNS error over HTTPS");
    assert_eq!(reply[3] & 15, RCODE_SERVFAIL);
    assert_eq!(Some(reply), l.answer_bytes(&q, Transport::Tcp));
    assert!(
        l.answer_https_wire(&q).is_none(),
        "fixture stays restricted"
    );
    let mut invalid = query("example.net", QTYPE_A);
    invalid[5] = 2;
    assert!(l.answer_system_https_wire(&invalid).is_none());
    invalid[5] = 1;
    invalid[2] |= 0x80;
    assert!(l.answer_system_https_wire(&invalid).is_none());
}

#[test]
fn system_https_aaaa_preserves_ipv4_only_rule_policy() {
    let l = listener(
        &["protected.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(Arc::new(CarriesOnV4(true)));
    let q = query("protected.example", QTYPE_AAAA);
    let reply = l.answer_system_https_wire(&q).expect("NODATA over HTTPS");
    assert_eq!(reply[3] & 15, RCODE_NOERROR);
    assert_eq!(&reply[6..8], &[0, 0]);
    assert_eq!(Some(reply), l.answer_bytes(&q, Transport::Tcp));
}

/// Stands in for the fake-IP layer: says whether IPv4 can carry a name,
/// without allocating anything.
struct CarriesOnV4(bool);
impl crate::dns_resolver::FakeIpAnswerer for CarriesOnV4 {
    fn fake_answer(&self, _hostname: &str) -> Option<Vec<std::net::Ipv4Addr>> {
        panic!("the AAAA branch must never allocate a lease")
    }
    fn carries_on_v4(&self, _hostname: &str) -> bool {
        self.0
    }
}

/// A rule host IPv4 can carry: its AAAA is answered NODATA so the client
/// falls back to the family our rules route.
#[test]
fn aaaa_for_a_rule_host_is_answered_nodata_when_ipv4_can_carry_it() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(true)));
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0f, RCODE_NOERROR, "NOERROR, not NXDOMAIN");
            assert_eq!(&bytes[6..8], &[0, 0], "no answer records — NODATA");
        }
        other => panic!("expected a NODATA response, got {other:?}"),
    }
}

fn assert_empty_response(action: ListenerAction, rcode: u8) {
    let ListenerAction::Respond(bytes) = action else {
        panic!("expected a local DNS response, got {action:?}");
    };
    assert_eq!(bytes[3] & 0x0f, rcode);
    assert_eq!(&bytes[6..8], &[0, 0], "unexpected answer records");
}

/// Without an IPv6 route for this rule host, sending even its question over
/// the main link exposes which site the user asked about.
#[test]
fn aaaa_is_withheld_when_neither_the_relay_nor_an_ipv6_route_carries_the_name() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(false)));
    assert_empty_response(
        l.answer_query(&query("assistant.example", QTYPE_AAAA)),
        RCODE_SERVFAIL,
    );
}

/// Missing IPv6 routing is reported once per name: a browser asks
/// for the same host many times a minute, and a warning that repeats that
/// often is a warning nobody reads.
#[test]
fn a_rule_host_with_ipv6_withheld_is_reported_once() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(false)));
    for _ in 0..3 {
        assert_empty_response(
            l.answer_query(&query("assistant.example", QTYPE_AAAA)),
            RCODE_SERVFAIL,
        );
    }
    let seen = l
        .aaaa_outside_policy_reported
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    assert_eq!(
        seen.len(),
        1,
        "three lookups of one name must leave one report"
    );
}

/// A guard transition cannot release a protected name to the main-link
/// resolver. Other names keep their AAAA, HTTPS and TXT records.
#[test]
fn a_held_rule_host_is_not_asked_of_the_main_link_in_any_record_type() {
    let holding = Arc::new(AtomicBool::new(true));
    let posture = Arc::clone(&holding);
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(false)))
    .with_leak_guard_posture(Arc::new(move || posture.load(Ordering::Relaxed)));

    const QTYPE_TXT: u16 = 16;
    for blocking in [true, false] {
        holding.store(blocking, Ordering::Relaxed);
        for (qtype, rcode) in [
            (QTYPE_AAAA, RCODE_SERVFAIL),
            (QTYPE_HTTPS, RCODE_NOERROR),
            (QTYPE_TXT, RCODE_SERVFAIL),
        ] {
            assert_empty_response(l.answer_query(&query("assistant.example", qtype)), rcode);
            assert_eq!(
                l.answer_query(&query("vk.example", qtype)),
                ListenerAction::Forward,
                "qtype {qtype}, blocking={blocking}: a name no rule claims is relayed"
            );
        }
    }
}

fn resolved6(ips: &[std::net::Ipv6Addr]) -> ResolvedAddresses {
    ResolvedAddresses {
        addresses: ips.iter().copied().map(IpAddr::V6).collect(),
        ttl_seconds: 300,
    }
}

fn carried(guard: crate::enforcement_planner::Ipv6Guard) -> Ipv6DispositionFn {
    Arc::new(move || Some(guard))
}

/// Before the routing user's first plan lands (boot, sign-in), nothing routes
/// or pins a rule host's IPv6: its AAAA is NODATA and the upstream is not
/// asked, while its A is still answered and enforced. A host no rule names is
/// forwarded as ever.
#[test]
fn a_rule_hosts_aaaa_is_withheld_until_the_first_plan_lands() {
    let v6: std::net::Ipv6Addr = "2001:db8::7".parse().expect("v6");
    let unplanned: Ipv6DispositionFn = Arc::new(|| None);
    let l = listener(&["assistant.example"], Ok(resolved6(&[v6])))
        .with_fake_ip(std::sync::Arc::new(CarriesOnV4(false)))
        .with_ipv6_disposition(unplanned);
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0f, RCODE_NOERROR, "NOERROR, not NXDOMAIN");
            assert_eq!(&bytes[6..8], &[0, 0], "no AAAA handed out — NODATA");
        }
        other => panic!("expected NODATA before the first plan, got {other:?}"),
    }
    assert!(
        matches!(
            l.answer_query(&query("other.example", QTYPE_AAAA)),
            ListenerAction::Forward
        ),
        "a host no rule names is none of our business"
    );

    let a = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 7)])),
    )
    .with_ipv6_disposition(Arc::new(|| None));
    match a.answer_query(&query("assistant.example", QTYPE_A)) {
        ListenerAction::Respond(bytes) => assert_eq!(&bytes[6..8], &[0, 1], "the A is answered"),
        other => panic!("expected an A answer, got {other:?}"),
    }
}

/// The tunnel carries IPv6: the rule host's v6 is answered, not suppressed.
#[test]
fn aaaa_for_a_rule_host_is_routed_when_the_tunnel_carries_ipv6() {
    let v6: std::net::Ipv6Addr = "fd00::1".parse().expect("v6");
    let l = listener(&["assistant.example"], Ok(resolved6(&[v6])))
        .with_fake_ip(std::sync::Arc::new(CarriesOnV4(false)))
        .with_ipv6_disposition(carried(
            crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes,
        ));
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0f, RCODE_NOERROR);
            assert_eq!(&bytes[6..8], &[0, 1], "one AAAA record");
        }
        other => panic!("expected an AAAA answer, got {other:?}"),
    }
}

/// Only the main link carries IPv6: handing out a v6 address the tunnel
/// cannot take would leak it or stall on the block. NODATA, no upstream.
#[test]
fn aaaa_for_a_rule_host_is_nodata_when_only_the_main_link_carries_ipv6() {
    let l = listener(
        &["assistant.example"],
        Err(ResolveError::Unavailable("must not be asked".into())),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(false)))
    .with_ipv6_disposition(carried(crate::enforcement_planner::Ipv6Guard::FiltersOnly));
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0f, RCODE_NOERROR, "NOERROR, not NXDOMAIN");
            assert_eq!(&bytes[6..8], &[0, 0], "no answer records — NODATA");
        }
        other => panic!("expected a NODATA response, got {other:?}"),
    }
}

/// A fake-IP host is carried by the relay on IPv4 even when the tunnel
/// carries IPv6 — a real v6 answer would route around the relay.
#[test]
fn a_fake_ip_host_keeps_its_aaaa_suppressed_when_the_tunnel_carries_ipv6() {
    let v6: std::net::Ipv6Addr = "fd00::1".parse().expect("v6");
    let l = listener(&["assistant.example"], Ok(resolved6(&[v6])))
        .with_fake_ip(std::sync::Arc::new(CarriesOnV4(true)))
        .with_ipv6_disposition(carried(
            crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes,
        ));
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => assert_eq!(&bytes[6..8], &[0, 0], "NODATA"),
        other => panic!("expected a NODATA response, got {other:?}"),
    }
}

/// A host no rule covers is none of our business in either family.
#[test]
fn aaaa_for_a_non_rule_host_is_forwarded() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(true)));
    assert_eq!(
        l.answer_query(&query("example.com", QTYPE_AAAA)),
        ListenerAction::Forward
    );
}

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&[0x00, 0x01]);
    p
}

fn question(packet: &[u8]) -> crate::dns_wire::ParsedQuestion {
    parse_question(packet).expect("a well-formed question")
}

fn resolved(ips: &[Ipv4Addr]) -> ResolvedAddresses {
    ResolvedAddresses {
        addresses: ips.iter().copied().map(IpAddr::V4).collect(),
        ttl_seconds: 300,
    }
}

#[test]
fn intercepts_a_rule_host_and_builds_answer() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 159)])),
    );
    match l.answer_query(&query("assistant.example", QTYPE_A)) {
        ListenerAction::Respond(resp) => {
            let q = parse_question(&resp).expect("response parses");
            assert_eq!(q.qname, "assistant.example");
            assert_eq!(resp[2] & 0x80, 0x80, "QR set");
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1, "one answer");
            // RDATA is the resolved IP.
            assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 159]);
        }
        other => panic!("expected Respond, got {other:?}"),
    }
}

#[test]
fn withholds_secondary_aaaa_and_steers_ordinary_a() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    );
    assert_empty_response(
        l.answer_query(&query("assistant.example", QTYPE_AAAA)),
        RCODE_SERVFAIL,
    );
    assert_eq!(
        l.answer_query(&query("example.com", QTYPE_AAAA)),
        ListenerAction::Forward
    );
    // A for a non-rule host → forward WITH direct-answer steering.
    assert_eq!(
        l.answer_query(&query("example.com", QTYPE_A)),
        ListenerAction::ForwardFiltered
    );
}

/// A rule host answered with a virtual address, or whose IPv6 the tunnel
/// cannot carry, gets no HTTPS record: its `ipv4hint`/`ipv6hint` hand the
/// browser the real addresses, and a connection to them skips the per-site
/// routing (or waits on a family the tunnel drops).
#[test]
fn an_https_record_does_not_hand_out_addresses_the_rule_host_is_not_answered_with() {
    use crate::enforcement_planner::Ipv6Guard;
    let nodata = |action: ListenerAction, why: &str| match action {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0f, RCODE_NOERROR, "{why}: NOERROR");
            assert_eq!(&bytes[6..8], &[0, 0], "{why}: no answer records");
        }
        other => panic!("{why}: expected NODATA, got {other:?}"),
    };
    let virtual_addresses = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_fake_ip(std::sync::Arc::new(CarriesOnV4(true)));
    nodata(
        virtual_addresses.answer_query(&query("assistant.example", QTYPE_HTTPS)),
        "virtual addresses",
    );
    assert_eq!(
        virtual_addresses.answer_query(&query("example.com", QTYPE_HTTPS)),
        ListenerAction::Forward,
        "a name no rule claims keeps its record"
    );

    for (guard, why) in [
        (Some(Ipv6Guard::FiltersOnly), "the tunnel cannot carry IPv6"),
        (None, "no plan yet"),
    ] {
        let l = listener(
            &["assistant.example"],
            Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
        )
        .with_ipv6_disposition(Arc::new(move || guard));
        nodata(
            l.answer_query(&query("assistant.example", QTYPE_HTTPS)),
            why,
        );
    }
}

#[test]
fn an_https_question_for_a_secondary_rule_stays_local_even_without_fake_ip() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    );
    assert_empty_response(
        l.answer_query(&query("assistant.example", QTYPE_HTTPS)),
        RCODE_NOERROR,
    );
    assert_eq!(
        l.answer_query(&query("example.com", QTYPE_HTTPS)),
        ListenerAction::Forward,
        "direct host: not even steered"
    );
}

// ── direct-answer steering ────────────────────────────────────────

struct OwnedSet(Arc<SecondaryAddressOwners>);
impl crate::dns_resolver::SecondaryOwnedIps for OwnedSet {
    fn secondary_owned_ips(&self) -> Arc<SecondaryAddressOwners> {
        Arc::clone(&self.0)
    }
}

fn steering_listener(owned: &[Ipv4Addr]) -> DnsInterceptListener {
    steering_listener_over(SecondaryAddressOwners::from_named(owned.iter().copied()))
}

fn steering_listener_over(owners: SecondaryAddressOwners) -> DnsInterceptListener {
    listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_direct_answer_steering(Arc::new(OwnedSet(Arc::new(owners))))
}

/// Steering over a secondary network, with an exact main-link address inside
/// it, against the shape support that routes networks.
fn network_steering_listener() -> DnsInterceptListener {
    use nrr_domain::canonical::{
        CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
    };
    let rule = |id: &str, m: CanonicalAddressMatch| CanonicalRule {
        id: nrr_domain::RuleId(id.into()),
        enabled: true,
        address_match: Some(m),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    };
    let book = CanonicalRuleBook {
        primary: CanonicalRuleSet::from_rules(vec![rule(
            "p-ip",
            CanonicalAddressMatch::ExactIp(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        )]),
        secondary: CanonicalRuleSet::from_rules(vec![rule(
            "s-net",
            CanonicalAddressMatch::Subnet(
                nrr_shared::ip_block::IpBlock::parse("198.51.100.0/24")
                    .expect("test network literal"),
            ),
        )]),
    };
    let support = nrr_domain::rule_shape::RuleShapeSupport {
        network_destination: true,
        ..crate::wfp_codegen::current_rule_shape_support()
    };
    steering_listener_over(SecondaryAddressOwners::build_with_support(
        &book,
        &crate::fqdn_cache_lookup::MockFqdnCacheLookup::new(),
        support,
    ))
}

/// Build an upstream-style reply to `query(name, A)` carrying `ips`.
fn reply_for(name: &str, ips: &[Ipv4Addr]) -> Vec<u8> {
    crate::dns_wire::build_a_response(&query(name, QTYPE_A), ips, 300).expect("reply")
}

#[test]
fn steering_passes_clean_answers_through_untouched() {
    let l = steering_listener(&[Ipv4Addr::new(100, 64, 9, 9)]);
    let q = query("www.search.example", QTYPE_A);
    let reply = reply_for("www.search.example", &[Ipv4Addr::new(100, 64, 0, 147)]);
    assert_eq!(
        l.steer_direct_answer(&q, &question(&q), reply.clone(), QUERY_BUDGET),
        (reply, false)
    );
}

#[test]
fn steering_drops_secondary_pinned_addresses() {
    let pinned = Ipv4Addr::new(100, 64, 0, 151);
    let clean = Ipv4Addr::new(100, 64, 0, 134);
    let l = steering_listener(&[pinned]);
    let q = query("www.search.example", QTYPE_A);
    let reply = reply_for("www.search.example", &[pinned, clean]);
    let (steered, still_pinned) = l.steer_direct_answer(&q, &question(&q), reply, QUERY_BUDGET);
    assert!(!still_pinned, "a partially clean answer is not pinned");
    let out =
        crate::dns_wire::parse_address_response(0x1234, "www.search.example", QTYPE_A, &steered);
    match out {
        crate::dns_wire::AddressResponseOutcome::Answers { addresses, .. } => {
            assert_eq!(addresses, vec![clean], "pinned address filtered out");
        }
        other => panic!("expected Answers, got {other:?}"),
    }
}

#[test]
fn steering_with_empty_owned_set_is_a_no_op() {
    let l = steering_listener(&[]);
    let q = query("www.search.example", QTYPE_A);
    let pinned = Ipv4Addr::new(100, 64, 0, 151);
    let reply = reply_for("www.search.example", &[pinned]);
    assert_eq!(
        l.steer_direct_answer(&q, &question(&q), reply.clone(), QUERY_BUDGET),
        (reply, false)
    );
}

#[test]
fn steering_relays_error_replies_unchanged() {
    let l = steering_listener(&[Ipv4Addr::new(100, 64, 1, 1)]);
    let q = query("www.search.example", QTYPE_A);
    let nx = crate::dns_wire::build_error_response(&q, RCODE_NXDOMAIN).expect("nx");
    assert_eq!(
        l.steer_direct_answer(&q, &question(&q), nx.clone(), QUERY_BUDGET),
        (nx, false)
    );
}

#[test]
fn steering_reports_a_fully_pinned_reply() {
    // Every address is secondary-pinned, and the test forwarder (127.0.0.1
    // with a 150 ms budget) cannot produce a clean re-query → the terminal
    // fail-open path must hand the reply back flagged, so the caller can
    // offer it to the collateral fake-IP rescue.
    let pinned = Ipv4Addr::new(100, 64, 0, 133);
    let l = steering_listener(&[pinned]);
    let q = query("workspace.search.example", QTYPE_A);
    let reply = reply_for("workspace.search.example", &[pinned]);
    assert_eq!(
        l.steer_direct_answer(&q, &question(&q), reply.clone(), QUERY_BUDGET),
        (reply, true)
    );
}

/// An address a secondary network carries is steered away from a direct host
/// like a pinned one; an exact main-link address inside that network is not.
#[test]
fn steering_drops_addresses_inside_a_secondary_network() {
    let inside = Ipv4Addr::new(198, 51, 100, 7);
    let main_named = Ipv4Addr::new(198, 51, 100, 9);
    let outside = Ipv4Addr::new(192, 0, 2, 1);
    let l = network_steering_listener();
    let q = query("www.search.example", QTYPE_A);
    let reply = reply_for("www.search.example", &[inside, main_named, outside]);
    let (steered, still_pinned) = l.steer_direct_answer(&q, &question(&q), reply, QUERY_BUDGET);
    assert!(!still_pinned);
    match crate::dns_wire::parse_address_response(0x1234, "www.search.example", QTYPE_A, &steered) {
        crate::dns_wire::AddressResponseOutcome::Answers { addresses, .. } => {
            assert_eq!(addresses, vec![main_named, outside]);
        }
        other => panic!("expected Answers, got {other:?}"),
    }
}

/// A host whose every address the network carries is what the rule asked
/// for: relayed as-is, never offered to the collateral rescue.
#[test]
fn steering_leaves_an_answer_wholly_inside_a_secondary_network() {
    let l = network_steering_listener();
    let q = query("intranet.example", QTYPE_A);
    let reply = reply_for(
        "intranet.example",
        &[
            Ipv4Addr::new(198, 51, 100, 7),
            Ipv4Addr::new(198, 51, 100, 8),
        ],
    );
    assert_eq!(
        l.steer_direct_answer(&q, &question(&q), reply.clone(), QUERY_BUDGET),
        (reply, false)
    );
}

#[test]
fn doh_canary_gets_nxdomain_before_rule_gate_for_any_qtype() {
    // the Firefox DoH canary is NOT a rule host, yet must
    // be answered NXDOMAIN (not forwarded) so Firefox disables DoH. Verify for
    // both A and HTTPS (type 65) qtypes and a subdomain.
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    );
    for (name, qtype) in [
        ("use-application-dns.net", QTYPE_A),
        ("use-application-dns.net", QTYPE_HTTPS),
        ("x.use-application-dns.net", QTYPE_A),
    ] {
        match l.answer_query(&query(name, qtype)) {
            ListenerAction::Respond(resp) => {
                assert_eq!(resp[3] & 0x0F, RCODE_NXDOMAIN, "{name}/{qtype} → NXDOMAIN");
                assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "no answers");
            }
            other => panic!("expected NXDOMAIN Respond for {name}, got {other:?}"),
        }
    }
}

#[test]
fn rule_host_no_records_returns_nxdomain() {
    let l = listener(&["gone.example"], Err(ResolveError::NoRecords));
    match l.answer_query(&query("gone.example", QTYPE_A)) {
        ListenerAction::Respond(resp) => {
            assert_eq!(resp[3] & 0x0F, RCODE_NXDOMAIN);
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "no answers");
        }
        other => panic!("expected NXDOMAIN Respond, got {other:?}"),
    }
}

#[test]
fn a_secondary_rule_host_with_an_unavailable_upstream_returns_servfail() {
    let l = listener(
        &["assistant.example"],
        Err(ResolveError::Unavailable("timeout".into())),
    );
    assert_empty_response(
        l.answer_query(&query("assistant.example", QTYPE_A)),
        RCODE_SERVFAIL,
    );
}

#[test]
fn unparseable_datagram_is_forwarded() {
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    );
    assert_eq!(l.answer_query(&[0u8; 3]), ListenerAction::Forward);
}

// ── Collateral fake-IP ──────────────────────────────────────────────────

/// Claims every host: returns one fixed fake address and records what the
/// listener offered (host + the steered real set).
struct ClaimingFake {
    fake: Ipv4Addr,
    seen: std::sync::Mutex<Vec<(String, Vec<Ipv4Addr>)>>,
}
impl DirectFakeIpAnswerer for ClaimingFake {
    fn fake_direct_answer(&self, hostname: &str, real: &[Ipv4Addr]) -> Option<Vec<Ipv4Addr>> {
        self.seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((hostname.to_string(), real.to_vec()));
        Some(vec![self.fake])
    }
}

struct StubCompanions(&'static str);
impl CompanionCandidateLookup for StubCompanions {
    fn is_pending_secondary_companion(&self, hostname: &str) -> bool {
        hostname == self.0
    }
}

#[test]
fn a_parked_companion_suggestion_vetoes_the_collateral_rescue() {
    let l = listener(
        &["insta.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_companion_candidates(Arc::new(StubCompanions("static.cdninsta.test")));
    // The CDN of a site routed over the additional link: it belongs there,
    // not on the primary, whatever addresses it shares.
    assert!(l.companion_is_pending(&question(&query("static.cdninsta.test", QTYPE_A))));
    // An unrelated direct host stays collateral.
    assert!(!l.companion_is_pending(&question(&query("blog.example", QTYPE_A))));
}

#[test]
fn collateral_fake_rewrites_a_fully_pinned_reply() {
    let fake = Ipv4Addr::new(198, 18, 0, 9);
    let claiming = Arc::new(ClaimingFake {
        fake,
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let l = listener(
        &["aistudio.search.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_collateral_fake_ip(Arc::clone(&claiming) as Arc<dyn DirectFakeIpAnswerer>);
    let q = query("workspace.search.example", QTYPE_A);
    let pinned = Ipv4Addr::new(100, 64, 0, 133);
    let reply = reply_for("workspace.search.example", &[pinned]);
    let out = l
        .fake_collateral_response(&q, &question(&q), &reply)
        .expect("claimed");
    match crate::dns_wire::parse_address_response(0x1234, "workspace.search.example", QTYPE_A, &out)
    {
        crate::dns_wire::AddressResponseOutcome::Answers { addresses, .. } => {
            assert_eq!(addresses, vec![fake], "client gets the virtual address");
        }
        other => panic!("expected Answers, got {other:?}"),
    }
    // The rescue recorded the pinned real set — what the relay must dial
    // (out the primary; the route selector maps a non-rule host there).
    let seen = claiming.seen.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(
        seen.as_slice(),
        &[("workspace.search.example".to_string(), vec![pinned])]
    );
}

#[test]
fn collateral_fake_defaults_to_noop_and_skips_error_replies() {
    // Default (Noop) → never claims → the old fail-open path stands.
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    );
    let q = query("workspace.search.example", QTYPE_A);
    let reply = reply_for(
        "workspace.search.example",
        &[Ipv4Addr::new(100, 64, 0, 133)],
    );
    assert_eq!(l.fake_collateral_response(&q, &question(&q), &reply), None);
    // A claiming answerer must not rewrite an NXDOMAIN / error reply.
    let claiming = Arc::new(ClaimingFake {
        fake: Ipv4Addr::new(198, 18, 0, 9),
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let l = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
    )
    .with_collateral_fake_ip(claiming as Arc<dyn DirectFakeIpAnswerer>);
    let nx = crate::dns_wire::build_error_response(&q, RCODE_NXDOMAIN).expect("nx");
    assert_eq!(l.fake_collateral_response(&q, &question(&q), &nx), None);
}
// ── Per-datagram budget ──────────────────────────────────────────────────

#[test]
fn the_budget_cuts_a_forward_short_of_its_own_timeout() {
    // The stage timeout is the ceiling, the budget is the floor of the two:
    // spending two seconds on a client that re-asked a second ago is spent
    // for nobody.
    let l = DnsInterceptListener::new(
        Arc::new(Oracle(Vec::new())),
        Arc::new(Upstream(Ok(resolved(&[])))),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().expect("test-net address"),
        Duration::from_millis(150),
        Duration::from_secs(2),
    );
    let started = Instant::now();
    assert_eq!(
        l.forward_within(
            &query("example.com", QTYPE_A),
            Duration::from_millis(200),
            Transport::Udp,
        ),
        None
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the 2 s forward timeout must not outlive a 200 ms budget (took {:?})",
        started.elapsed()
    );
}

#[test]
fn an_exhausted_budget_forwards_nothing_at_all() {
    let l = listener(&[], Ok(resolved(&[])));
    let started = Instant::now();
    assert_eq!(
        l.forward_within(
            &query("example.com", QTYPE_A),
            Duration::ZERO,
            Transport::Udp
        ),
        None
    );
    assert!(started.elapsed() < Duration::from_millis(50));
}

#[test]
fn a_failed_forward_answers_servfail_instead_of_saying_nothing() {
    // Silence makes the client wait out its own timeout on top of ours; the
    // answer it is waiting for is not coming either way.
    let l = listener(&[], Ok(resolved(&[])));
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("server socket");
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("client timeout");
    let q = query("example.com", QTYPE_A);
    l.handle_datagram(
        &server,
        &q,
        client.local_addr().expect("client addr"),
        RULE_HOST_LANE_WAIT,
    );
    let mut buf = [0u8; 512];
    let n = client.recv(&mut buf).expect("a reply, not silence");
    assert!(n >= 12);
    assert_eq!(buf[0..2], q[0..2], "same transaction id");
    assert_eq!(buf[2] & 0x80, 0x80, "QR set");
    assert_eq!(buf[3] & 0x0F, RCODE_SERVFAIL);
}

// ── Direct path ───────────────────────────────────────────────────────────

const DIRECT_PINNED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const DIRECT_CLEAN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

/// Pins what a direct (non-rule) host hears for each query type: an `A`
/// answer loses only the addresses the additional route owns, anything else
/// is relayed as the upstream gave it.
#[test]
fn the_direct_path_answers_each_query_type_as_before() {
    let l = steering_listener(&[DIRECT_PINNED]);

    let a = query("shared.example", QTYPE_A);
    assert_eq!(l.answer_query(&a), ListenerAction::ForwardFiltered);
    let heard = l.answer_direct(
        &a,
        &question(&a),
        reply_for("shared.example", &[DIRECT_PINNED, DIRECT_CLEAN]),
        QUERY_BUDGET,
        &ManagedDnsScope::Independent,
    );
    match crate::dns_wire::parse_address_response(0x1234, "shared.example", QTYPE_A, &heard) {
        crate::dns_wire::AddressResponseOutcome::Answers { addresses, .. } => {
            assert_eq!(addresses, vec![IpAddr::V4(DIRECT_CLEAN)]);
        }
        other => panic!("expected the steered answer, got {other:?}"),
    }
    let clean = reply_for("shared.example", &[DIRECT_CLEAN]);
    assert_eq!(
        l.answer_direct(
            &a,
            &question(&a),
            clean.clone(),
            QUERY_BUDGET,
            &ManagedDnsScope::Independent
        ),
        clean,
        "a clean answer is relayed byte for byte"
    );

    for qtype in [QTYPE_AAAA, QTYPE_HTTPS] {
        assert_eq!(
            l.answer_query(&query("shared.example", qtype)),
            ListenerAction::Forward,
            "qtype {qtype} is relayed untouched"
        );
    }
}

#[test]
fn the_doh_canary_matches_without_regard_to_case_or_root_dot() {
    use crate::dns_resolver::is_doh_canary;
    for name in [
        "use-application-dns.net",
        "USE-Application-DNS.net.",
        "x.use-application-dns.net",
        ".use-application-dns.net",
    ] {
        assert!(is_doh_canary(name), "{name}");
    }
    for name in [
        "xuse-application-dns.net",
        "application-dns.net",
        "use-application-dns.net.example",
        "",
    ] {
        assert!(!is_doh_canary(name), "{name}");
    }
}

// ── Short-name completion ─────────────────────────────────────────────────

/// Answers every question from `answer`; stops after two quiet seconds.
fn fake_resolver(answer: fn(&[u8], &str) -> Option<Vec<u8>>) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("resolver socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("resolver timeout");
    let addr = socket.local_addr().expect("resolver addr");
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let q = &buf[..n];
            let Some(name) = parse_question(q).map(|p| p.qname) else {
                continue;
            };
            if let Some(reply) = answer(q, name.trim_end_matches('.')) {
                let _ = socket.send_to(&reply, from);
            }
        }
    });
    addr
}

/// Knows the printer's IPv4 only, and answers every question about it with it.
fn v4_only_printer(q: &[u8], name: &str) -> Option<Vec<u8>> {
    (name == "printer.branch.corp.example")
        .then(|| build_a_response(q, &[Ipv4Addr::new(192, 0, 2, 31)], 60))
        .flatten()
}

fn short_name_listener(namespaces: bool) -> DnsInterceptListener {
    short_name_listener_answering(namespaces, v4_only_printer)
}

fn short_name_listener_answering(
    namespaces: bool,
    answer: fn(&[u8], &str) -> Option<Vec<u8>>,
) -> DnsInterceptListener {
    let corporate = fake_resolver(answer);
    let l = DnsInterceptListener::new(
        Arc::new(Oracle(Vec::new())),
        Arc::new(Upstream(Ok(resolved(&[])))),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().expect("test-net address"),
        Duration::from_millis(150),
        Duration::from_millis(500),
    )
    .with_resolver_port(corporate.port());
    if !namespaces {
        return l;
    }
    let claims = crate::dns_resolver_service::ClaimsSnapshot::default();
    claims.publish(Arc::new([
        nrr_platform_api::dns_redirect::DnsNamespaceExemption {
            suffix: "branch.corp.example".to_string(),
            servers: vec![Ipv4Addr::LOCALHOST],
        },
    ]));
    l.with_claimed_namespaces(claims)
}

/// The field case: a corporate host reached by its bare name, which the
/// public upstream has already called non-existent.
#[test]
fn a_short_name_is_completed_with_the_namespace_its_connection_claims() {
    let q = query("printer", QTYPE_A);
    let budget = Duration::from_secs(2);
    let reply = short_name_listener(true)
        .complete_single_label(&q, "printer", budget)
        .expect("the completed answer");
    let id = u16::from_be_bytes([q[0], q[1]]);
    match crate::dns_wire::parse_address_response(id, "printer", QTYPE_A, &reply) {
        crate::dns_wire::AddressResponseOutcome::Answers { addresses, .. } => {
            assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31))]);
        }
        other => panic!("answered against the original question, got {other:?}"),
    }

    // Positive control: the same resolver with no claim completes nothing.
    assert_eq!(
        short_name_listener(false).complete_single_label(&q, "printer", budget),
        None
    );
    assert_eq!(
        crate::short_name_completions::global_short_name_completions()
            .qualify("printer")
            .as_deref(),
        Some("printer.branch.corp.example"),
        "an offer must be able to name the host the answer came from",
    );
}

/// A connection that announces no domain: the user named it, and the name is
/// asked of the machine's private resolvers and the upstream.
#[test]
fn a_short_name_is_completed_with_the_domain_the_user_named() {
    let q = query("printer", QTYPE_A);
    let budget = Duration::from_secs(2);
    let asks_this_machine =
        |l: DnsInterceptListener| l.with_private_resolvers(Arc::new(|_| vec![Ipv4Addr::LOCALHOST]));
    let named = asks_this_machine(short_name_listener(false))
        .with_short_name_suffix(Arc::new(|| Some("branch.corp.example".to_string())));
    assert!(named.complete_single_label(&q, "printer", budget).is_some());

    // Positive control: same resolvers, setting off.
    let unnamed =
        asks_this_machine(short_name_listener(false)).with_short_name_suffix(Arc::new(|| None));
    assert_eq!(unnamed.complete_single_label(&q, "printer", budget), None);
}

/// On a split-horizon domain the public upstream knows the name too, with
/// its outside address. The domain the user named is asked of the private
/// resolvers first, so the inside answer wins.
#[test]
fn a_short_name_under_the_named_domain_takes_the_private_answer_over_the_upstream() {
    fn outside_view(q: &[u8], name: &str) -> Option<Vec<u8>> {
        (name == "printer.branch.corp.example")
            .then(|| build_a_response(q, &[Ipv4Addr::new(100, 64, 0, 31)], 60))
            .flatten()
    }
    let public = fake_resolver(outside_view);
    let inside = fake_resolver(v4_only_printer);
    let listener = DnsInterceptListener::new(
        Arc::new(Oracle(Vec::new())),
        Arc::new(Upstream(Ok(resolved(&[])))),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        public,
        Duration::from_millis(150),
        Duration::from_millis(500),
    )
    .with_resolver_port(inside.port())
    .with_private_resolvers(Arc::new(|_| vec![Ipv4Addr::LOCALHOST]))
    .with_short_name_suffix(Arc::new(|| Some("branch.corp.example".to_string())));

    let q = query("printer", QTYPE_A);
    let reply = listener
        .complete_single_label(&q, "printer", Duration::from_secs(2))
        .expect("the completed answer");
    assert_eq!(
        parse_address_response(0x1234, "printer", QTYPE_A, &reply),
        AddressResponseOutcome::Answers {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31))],
            min_ttl: 60,
        }
    );
}

/// A completed name is answered with records of the type the client asked
/// for: an A record under an AAAA question is a positive the client caches
/// for a question it never got an answer to.
#[test]
fn a_short_name_is_completed_only_with_records_of_the_type_asked() {
    const PRINTER_V6: std::net::Ipv6Addr =
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x31);
    fn dual_stack_printer(q: &[u8], name: &str) -> Option<Vec<u8>> {
        if name != "printer.branch.corp.example" {
            return None;
        }
        match parse_question(q)?.qtype {
            QTYPE_AAAA => crate::dns_wire::build_aaaa_response(q, &[PRINTER_V6], 60),
            _ => v4_only_printer(q, name),
        }
    }
    let budget = Duration::from_secs(2);
    let dual = short_name_listener_answering(true, dual_stack_printer);

    let a = query("printer", QTYPE_A);
    let reply = dual
        .complete_single_label(&a, "printer", budget)
        .expect("A completed");
    assert_eq!(
        parse_address_response(0x1234, "printer", QTYPE_A, &reply),
        AddressResponseOutcome::Answers {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31))],
            min_ttl: 60,
        }
    );

    let aaaa = query("printer", QTYPE_AAAA);
    let reply = dual
        .complete_single_label(&aaaa, "printer", budget)
        .expect("AAAA completed");
    assert_eq!(
        parse_address_response(0x1234, "printer", QTYPE_AAAA, &reply),
        AddressResponseOutcome::Answers {
            addresses: vec![IpAddr::V6(PRINTER_V6)],
            min_ttl: 60,
        }
    );
    // A name with no IPv6 is not completed for an AAAA question at all.
    assert_eq!(
        short_name_listener(true).complete_single_label(&aaaa, "printer", budget),
        None
    );

    const QTYPE_TXT: u16 = 16;
    for qtype in [QTYPE_TXT, crate::dns_wire::QTYPE_HTTPS] {
        assert_eq!(
            dual.complete_single_label(&query("printer", qtype), "printer", budget),
            None,
            "qtype {qtype} is not an address question"
        );
    }
}

// ── Private resolvers ─────────────────────────────────────────────────────

const FIRST_RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const SECOND_RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 54);

fn two_private_resolvers_listener(forward_timeout: Duration) -> DnsInterceptListener {
    DnsInterceptListener::new(
        Arc::new(Oracle(Vec::new())),
        Arc::new(Upstream(Ok(resolved(&[])))),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().expect("test-net address"),
        Duration::from_millis(150),
        forward_timeout,
    )
    .with_private_resolvers(Arc::new(|_| vec![FIRST_RESOLVER, SECOND_RESOLVER]))
}

/// Asks on a clock only `script` moves: it gets each question's server,
/// window and bytes and returns the time the question took and the reply.
/// Returns the reply and every question as (server, window).
fn ask_on_a_manual_clock(
    listener: &DnsInterceptListener,
    budget: Duration,
    script: impl Fn(Ipv4Addr, Duration, &[u8]) -> (Duration, Option<Vec<u8>>),
) -> (Option<Vec<u8>>, Vec<(Ipv4Addr, Duration)>) {
    let q = query("host.corp.example", QTYPE_A);
    let start = Instant::now();
    let spent = std::cell::Cell::new(Duration::ZERO);
    let mut asked = Vec::new();
    let reply = listener.ask_private_resolvers_via(
        &q,
        "192.0.2.1:53".parse().expect("addr"),
        budget,
        || start + spent.get(),
        |target, window| {
            assert_eq!(target.port(), 53);
            let std::net::IpAddr::V4(server) = target.ip() else {
                panic!("private resolvers are IPv4");
            };
            asked.push((server, window));
            let (took, reply) = script(server, window, &q);
            spent.set(spent.get() + took);
            reply
        },
    );
    (reply, asked)
}

/// Every private resolver shares one budget. Before, each retry got the whole
/// of it again, and the worker sat on an answer the client had given up on.
#[test]
fn asking_the_private_resolvers_spends_one_budget_between_them() {
    // Longer than the budget: only the budget can bound the windows.
    let listener = two_private_resolvers_listener(Duration::from_secs(2));
    let budget = Duration::from_millis(400);
    let first_answer_after = Duration::from_millis(250);
    // A slow "no such name" from the first, silence from the second.
    let (reply, asked) = ask_on_a_manual_clock(&listener, budget, |server, window, q| {
        if server == FIRST_RESOLVER {
            (first_answer_after, build_error_response(q, RCODE_NXDOMAIN))
        } else {
            (window, None)
        }
    });
    assert_eq!(reply, None);
    assert_eq!(
        asked,
        vec![
            (FIRST_RESOLVER, budget),
            (SECOND_RESOLVER, budget - first_answer_after),
        ]
    );
}

/// A domain PC asks its internal names over and over; a line per query would
/// push the week the log is kept for out within a day.
#[test]
fn a_private_resolver_answering_every_query_is_logged_once() {
    use tracing_subscriber::layer::SubscriberExt;
    let listener = two_private_resolvers_listener(Duration::from_secs(2));
    let dir = tempfile::TempDir::new().expect("temp dir");
    let writer = Arc::new(nrr_diagnostics::LogWriter::open(
        nrr_diagnostics::LogWriterConfig::new(dir.path()),
    ));
    let subscriber =
        tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..50 {
            let (reply, _) = ask_on_a_manual_clock(&listener, Duration::from_secs(1), |_, _, q| {
                (
                    Duration::from_millis(5),
                    build_a_response(q, &[Ipv4Addr::new(10, 1, 2, 3)], 60),
                )
            });
            assert!(reply.is_some(), "the private resolver answers");
        }
    });
    let wanted = "diag.event.dns-listener-local-resolver-knows-name";
    let lines: usize = std::fs::read_dir(dir.path())
        .expect("logs dir")
        .map(|e| std::fs::read_to_string(e.expect("entry").path()).expect("read"))
        .map(|text| text.lines().filter(|l| l.contains(wanted)).count())
        .sum();
    assert_eq!(lines, 1, "one fact, one line");
}

/// The first resolver is mute and spends its whole window; the second answers.
fn mute_then_answering(
    server: Ipv4Addr,
    window: Duration,
    q: &[u8],
) -> (Duration, Option<Vec<u8>>) {
    if server == FIRST_RESOLVER {
        (window, None)
    } else {
        (
            Duration::ZERO,
            build_a_response(q, &[Ipv4Addr::new(192, 0, 2, 44)], 60),
        )
    }
}

/// One mute resolver is not the verdict of all of them: the next one is still
/// asked while the budget lasts.
#[test]
fn a_mute_private_resolver_hands_the_question_to_the_next_one() {
    let window = Duration::from_millis(150);
    let listener = two_private_resolvers_listener(window);
    let (reply, asked) =
        ask_on_a_manual_clock(&listener, Duration::from_secs(2), mute_then_answering);
    let reply = reply.expect("the second resolver answered");
    assert!(!reply_is_nxdomain(&reply));
    assert_eq!(
        asked,
        vec![(FIRST_RESOLVER, window), (SECOND_RESOLVER, window)]
    );
}

/// Positive control for the one above: a budget the first mute resolver
/// spends whole leaves nothing to ask the second with.
#[test]
fn a_spent_budget_asks_no_further_private_resolver() {
    // Longer than the budget: only the budget can stop the second ask.
    let listener = two_private_resolvers_listener(Duration::from_secs(2));
    let budget = Duration::from_millis(200);
    let (reply, asked) = ask_on_a_manual_clock(&listener, budget, mute_then_answering);
    assert_eq!(reply, None);
    assert_eq!(asked, vec![(FIRST_RESOLVER, budget)]);
}

/// A resolver on loopback that answers every question after `delay`.
fn udp_resolver_answering_after(delay: Duration) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("resolver socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("resolver timeout");
    let addr = socket.local_addr().expect("resolver addr");
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            std::thread::sleep(delay);
            if let Some(reply) = build_a_response(&buf[..n], &[Ipv4Addr::new(192, 0, 2, 44)], 60) {
                let _ = socket.send_to(&reply, from);
            }
        }
    });
    addr
}

/// The real socket path: an answer inside the window is relayed, and one that
/// comes after it is not waited for. Only lower bounds on time, which load
/// cannot break; a read the window failed to bound gets the late answer.
#[test]
fn a_forward_relays_an_answer_and_gives_up_at_the_window() {
    let listener = two_private_resolvers_listener(Duration::from_secs(2));
    let q = query("host.corp.example", QTYPE_A);

    let prompt = udp_resolver_answering_after(Duration::ZERO);
    let reply = listener
        .forward_to(
            &q,
            prompt,
            Duration::from_secs(30),
            &ManagedDnsScope::Independent,
        )
        .expect("an answer inside the window");
    assert!(reply_answers_query(&q, &reply));

    let late = udp_resolver_answering_after(Duration::from_secs(10));
    let window = Duration::from_millis(200);
    let started = Instant::now();
    let reply = listener.forward_to(&q, late, window, &ManagedDnsScope::Independent);
    let took = started.elapsed();
    assert_eq!(reply, None);
    // Slack for a timer that fires a tick early.
    assert!(
        took + Duration::from_millis(50) >= window,
        "gave up after {took:?} of a {window:?} window"
    );
}

#[test]
fn a_server_list_keeps_the_first_occurrence_of_each_resolver() {
    let a: SocketAddr = "192.0.2.1:53".parse().expect("addr");
    let b: SocketAddr = "192.0.2.2:53".parse().expect("addr");
    let c: SocketAddr = "192.0.2.3:53".parse().expect("addr");
    assert_eq!(first_occurrences(vec![b, a, b, c, a]), vec![b, a, c]);
}

// ── Rule-host admission control ───────────────────────────────────────────

/// Stands in for the FQDN cache: the addresses enforcement was built from.
struct CachedSink(Vec<Ipv4Addr>);
impl FactSink for CachedSink {
    fn record(&self, _h: &str, _r: &ResolvedAddresses) {}
    fn cached_routable_ips(&self, _hostname: &str) -> Vec<Ipv4Addr> {
        self.0.clone()
    }
}

/// The upstream that made this necessary: one that never comes back.
struct NeverAnswers;
impl UpstreamResolver for NeverAnswers {
    fn resolve_within(
        &self,
        _h: &str,
        _f: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        panic!("a saturated rule-host lane must not reach the upstream")
    }

    fn resolve_tunnel_only_within(
        &self,
        _h: &str,
        _f: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        panic!("a saturated rule-host lane must not reach the tunnel upstream")
    }
}

/// An upstream that takes everything it is allowed to, as a resolver waiting
/// on a server that has stopped answering does.
#[derive(Default)]
struct SpendsTheBudget(Mutex<Option<Duration>>);
impl UpstreamResolver for SpendsTheBudget {
    fn resolve_within(
        &self,
        _h: &str,
        _f: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        panic!("a secondary rule host must use the tunnel resolver")
    }

    fn resolve_tunnel_only_within(
        &self,
        _h: &str,
        _f: AddressFamily,
        budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        *self.0.lock().expect("record the upstream budget") = Some(budget);
        std::thread::sleep(budget.min(Duration::from_secs(5)));
        Err(ResolveError::Unavailable("nothing answered".into()))
    }
}

/// The datagram's remaining budget reaches the enforce-before-answer branch.
/// It used to stop at the forward path: the branch ran on the sum of its own
/// stage timeouts (about five seconds) while the client's stub resolver gave up
/// after one and re-asked, which is what the `client port closed` storm counted.
#[test]
fn the_rule_host_branch_answers_inside_the_budget_it_was_given() {
    let upstream = Arc::new(SpendsTheBudget::default());
    let l = DnsInterceptListener::new(
        Arc::new(Oracle(vec!["routed.example".to_string()])),
        Arc::clone(&upstream) as Arc<dyn UpstreamResolver>,
        Arc::new(CachedSink(Vec::new())),
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_millis(150),
        Duration::from_millis(150),
    );
    let started = Instant::now();
    let q = query("routed.example", QTYPE_A);
    let action = l.answer_query_within(
        &q,
        &question(&q),
        Duration::ZERO,
        Duration::from_millis(200),
        &ManagedDnsScope::Independent,
    );
    let spent = started.elapsed();
    assert_empty_response(action, RCODE_SERVFAIL);
    let budget_seen = upstream
        .0
        .lock()
        .expect("recorded upstream budget")
        .expect("tunnel lookup");
    assert!(!budget_seen.is_zero() && budget_seen <= Duration::from_millis(200));
    assert!(
        spent < Duration::from_millis(600),
        "the branch spent {spent:?} of a 200ms budget",
    );
}

fn saturated_listener(cached: &[Ipv4Addr]) -> DnsInterceptListener {
    saturated_listener_for(cached, Some(1))
}

fn saturated_listener_for(cached: &[Ipv4Addr], served: Option<usize>) -> DnsInterceptListener {
    struct Served(Option<usize>);

    impl RuleHostOracle for Served {
        fn is_rule_host(&self, hostname: &str) -> bool {
            hostname == "routed.example"
        }

        fn served_principal_count(&self) -> Option<usize> {
            self.0
        }
    }

    DnsInterceptListener::new(
        Arc::new(Served(served)),
        Arc::new(NeverAnswers),
        Arc::new(CachedSink(cached.to_vec())),
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_millis(150),
        Duration::from_millis(150),
    )
}

fn assert_no_unowned_cache_answer(served: Option<usize>) {
    let l = saturated_listener_for(&[Ipv4Addr::new(203, 0, 113, 7)], served);
    let _held: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
        .map(|_| l.rule_host_lane.enter(Duration::ZERO).expect("slot"))
        .collect();
    let request = query("routed.example", QTYPE_A);
    let action = l.answer_query_within(
        &request,
        &question(&request),
        Duration::ZERO,
        QUERY_BUDGET,
        &ManagedDnsScope::Independent,
    );
    assert_empty_response(action, RCODE_SERVFAIL);
    assert_eq!(
        l.answer_query(&query("ordinary.example", QTYPE_A)),
        ListenerAction::ForwardFiltered
    );
}

#[test]
fn owner_flow_dns_answers_locally_before_the_flow_identifies_the_user() {
    struct Virtual;
    impl FakeIpAnswerer for Virtual {
        fn fake_answer(&self, _: &str) -> Option<Vec<Ipv4Addr>> {
            Some(vec![Ipv4Addr::new(198, 18, 0, 7)])
        }
        fn carries_on_v4(&self, _: &str) -> bool {
            true
        }
    }

    let listener = saturated_listener_for(&[], Some(2))
        .with_owner_resolved_fake_ip(Arc::new(Virtual))
        .with_secondary_ipv4_ready(|_| true);
    let request = query("routed.example", QTYPE_A);
    let expected = build_a_response(
        &request,
        &[Ipv4Addr::new(198, 18, 0, 7)],
        listener.response_ttl,
    )
    .expect("virtual answer");
    assert_eq!(
        listener.answer_query(&request),
        ListenerAction::Respond(expected)
    );
    assert_empty_response(
        listener.answer_query(&query("routed.example", QTYPE_AAAA)),
        RCODE_NOERROR,
    );
    let down = listener.with_secondary_ipv4_ready(|_| false);
    assert_empty_response(down.answer_query(&request), RCODE_SERVFAIL);
}

#[test]
fn owner_flow_dns_withholds_when_the_guard_holds_or_the_relay_is_off() {
    let request = query("routed.example", QTYPE_A);
    for blocking in [false, true] {
        let mut listener = saturated_listener_for(&[Ipv4Addr::new(192, 0, 2, 1)], Some(2))
            .with_owner_resolved_fake_ip(Arc::new(NoopFakeIpAnswerer))
            .with_secondary_ipv4_ready(|_| true)
            .with_leak_guard_posture(Arc::new(move || blocking));
        if blocking {
            // Panics on allocation: a held name cannot receive a lease.
            listener = listener.with_owner_resolved_fake_ip(Arc::new(CarriesOnV4(true)));
        }
        assert_empty_response(listener.answer_query(&request), RCODE_SERVFAIL);
    }
}

#[test]
fn a_saturated_lane_never_answers_a_protected_name_from_another_users_cache() {
    assert_no_unowned_cache_answer(Some(2));
}

#[test]
fn a_saturated_lane_with_an_unavailable_user_list_withholds_protected_addresses() {
    assert_no_unowned_cache_answer(None);
}

/// Every slot taken: the name still resolves, from what enforcement already
/// holds, and the worker is free again immediately.
#[test]
fn a_saturated_rule_host_lane_answers_from_the_cache() {
    let cached = Ipv4Addr::new(203, 0, 113, 7);
    let l = saturated_listener(&[cached]);
    let _held: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
        .map(|_| l.rule_host_lane.enter(Duration::ZERO).expect("slot"))
        .collect();

    match l.answer_query(&query("routed.example", QTYPE_A)) {
        ListenerAction::Respond(bytes) => {
            match crate::dns_wire::parse_address_response(0x1234, "routed.example", QTYPE_A, &bytes)
            {
                crate::dns_wire::AddressResponseOutcome::Answers { addresses, .. } => {
                    assert_eq!(addresses, vec![cached]);
                }
                other => panic!("expected Answers, got {other:?}"),
            }
        }
        other => panic!("expected a response built from the cache, got {other:?}"),
    }
}

/// While the guard holds, a cached address is not handed out either: one the
/// census spared would carry the connection over the main link.
#[test]
fn a_saturated_lane_withholds_the_cache_while_the_guard_holds() {
    let l = saturated_listener(&[Ipv4Addr::new(203, 0, 113, 7)])
        .with_leak_guard_posture(Arc::new(|| true));
    let _held: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
        .map(|_| l.rule_host_lane.enter(Duration::ZERO).expect("slot"))
        .collect();

    match l.answer_query(&query("routed.example", QTYPE_A)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0F, RCODE_SERVFAIL, "SERVFAIL rcode");
        }
        other => panic!("expected SERVFAIL, got {other:?}"),
    }
}

/// Nothing cached and no slot: SERVFAIL, so the client re-asks in a moment
/// instead of waiting out its own timeout on an answer that is not coming.
#[test]
fn a_saturated_rule_host_lane_without_a_cache_entry_fails_fast() {
    let l = saturated_listener(&[]);
    let _held: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
        .map(|_| l.rule_host_lane.enter(Duration::ZERO).expect("slot"))
        .collect();

    match l.answer_query(&query("routed.example", QTYPE_A)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0F, RCODE_SERVFAIL, "SERVFAIL rcode");
        }
        other => panic!("expected SERVFAIL, got {other:?}"),
    }
}

/// The point of the cap: a name no rule claims is unaffected by rule hosts
/// queueing on a resolver that stopped answering.
#[test]
fn a_name_no_rule_claims_is_unaffected_by_a_saturated_lane() {
    let l = saturated_listener(&[]);
    let _held: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
        .map(|_| l.rule_host_lane.enter(Duration::ZERO).expect("slot"))
        .collect();

    let started = Instant::now();
    assert_eq!(
        l.answer_query(&query("vk.example", QTYPE_A)),
        ListenerAction::ForwardFiltered
    );
    assert!(
        started.elapsed() < RULE_HOST_LANE_WAIT,
        "a direct name must not wait for a rule-host slot"
    );
}

/// The slot is released when the answer is done, not held for the process.
#[test]
fn a_rule_host_slot_is_returned_after_the_query() {
    let l = saturated_listener(&[Ipv4Addr::new(203, 0, 113, 7)]);
    {
        let _held: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
            .map(|_| l.rule_host_lane.enter(Duration::ZERO).expect("slot"))
            .collect();
        assert!(l.rule_host_lane.enter(Duration::ZERO).is_none());
    }
    assert!(
        l.rule_host_lane.enter(Duration::ZERO).is_some(),
        "slots are free again once the permits drop"
    );
}

/// Any local process can send the listener a datagram that trips a receive
/// error. Counting those toward the fatal streak let sixteen of them switch
/// interception off for the whole machine.
#[test]
fn per_datagram_receive_errors_never_count_toward_the_fatal_streak() {
    use std::io::{Error, ErrorKind};
    for kind in [
        ErrorKind::WouldBlock,
        ErrorKind::TimedOut,
        ErrorKind::Interrupted,
    ] {
        assert_eq!(
            classify_recv_error(&Error::from(kind)),
            RecvErrorClass::Idle
        );
    }
    for kind in [
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionRefused,
        ErrorKind::ConnectionAborted,
    ] {
        assert_eq!(
            classify_recv_error(&Error::from(kind)),
            RecvErrorClass::PerDatagram,
            "{kind:?}"
        );
    }
    // A socket that is genuinely broken still ends the loop.
    for kind in [
        ErrorKind::InvalidInput,
        ErrorKind::PermissionDenied,
        ErrorKind::Other,
    ] {
        assert_eq!(
            classify_recv_error(&Error::from(kind)),
            RecvErrorClass::Unrecognised,
            "{kind:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn an_oversized_datagram_is_skipped_on_windows() {
    // WSAEMSGSIZE, what a datagram past the buffer comes back as.
    let oversized = std::io::Error::from_raw_os_error(10040);
    assert_eq!(classify_recv_error(&oversized), RecvErrorClass::PerDatagram);
    // WSAENOTSOCK: the socket itself is gone.
    let not_a_socket = std::io::Error::from_raw_os_error(10038);
    assert_eq!(
        classify_recv_error(&not_a_socket),
        RecvErrorClass::Unrecognised
    );
}

/// End to end over a real loopback socket: a datagram larger than the
/// receive buffer is at worst one skipped read on every OS, and the next
/// query is still read.
#[test]
fn an_oversized_datagram_leaves_the_socket_serving() {
    // Smaller than the listener's own buffer, which no datagram can exceed;
    // what is under test is the OS's behaviour at the boundary.
    const BUFFER: usize = 1024;
    let server = UdpSocket::bind("127.0.0.1:0").expect("bind server");
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    let target = server.local_addr().expect("server addr");
    client
        .send_to(&vec![0u8; BUFFER + 512], target)
        .expect("send oversized");
    client.send_to(b"next", target).expect("send next");

    let mut buf = [0u8; BUFFER];
    let mut next_seen = false;
    for _ in 0..2 {
        match server.recv_from(&mut buf) {
            // Linux and macOS: the oversized one arrives truncated.
            Ok((n, _)) if &buf[..n] == b"next" => {
                next_seen = true;
                break;
            }
            Ok((n, _)) => assert_eq!(n, BUFFER),
            Err(e) => assert_eq!(
                classify_recv_error(&e),
                RecvErrorClass::PerDatagram,
                "an oversized datagram must be per-datagram noise, got {e:?}"
            ),
        }
    }
    assert!(next_seen, "the query after the oversized one is still read");
}

// ── AAAA through the production resolver chain ───────────────────────────

/// Answers each family from its own list and remembers what it was asked. The
/// listener tests above use a family-blind upstream, which is how decorators
/// that quietly asked for `A` kept every AAAA at NODATA.
struct FamilyUpstream {
    v4: Vec<Ipv4Addr>,
    v6: Vec<std::net::Ipv6Addr>,
    asked: std::sync::Mutex<Vec<AddressFamily>>,
}
impl UpstreamResolver for FamilyUpstream {
    fn resolve_within(
        &self,
        _h: &str,
        _family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        panic!("the secondary resolver chain must not request a primary lookup")
    }

    fn resolve_tunnel_only_within(
        &self,
        _h: &str,
        family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.asked.lock().unwrap().push(family);
        let addresses: Vec<IpAddr> = match family {
            AddressFamily::Ipv4 => self.v4.iter().copied().map(IpAddr::V4).collect(),
            AddressFamily::Ipv6 => self.v6.iter().copied().map(IpAddr::V6).collect(),
        };
        if addresses.is_empty() {
            return Err(ResolveError::NoRecords);
        }
        Ok(ResolvedAddresses {
            addresses,
            ttl_seconds: 300,
        })
    }
}

#[derive(Default)]
struct RecordingSink(std::sync::Mutex<Vec<IpAddr>>);
impl FactSink for RecordingSink {
    fn record(&self, _h: &str, r: &ResolvedAddresses) {
        self.0.lock().unwrap().extend(r.addresses.iter().copied());
    }
}

struct NoSystemServers;
impl nrr_platform_api::dns::SystemDnsServersPort for NoSystemServers {
    fn upstream_candidates_v4(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsCandidate> {
        Vec::new()
    }
}

/// The listener over the decorators production stacks on the raw upstream.
fn chained_listener(
    upstream: Arc<FamilyUpstream>,
    sink: Arc<RecordingSink>,
    guard: crate::enforcement_planner::Ipv6Guard,
) -> DnsInterceptListener {
    let poison = crate::dns_resolver_ports::PoisonFallbackUpstreamResolver::new(
        upstream as Arc<dyn UpstreamResolver>,
    )
    .with_fallbacks(Vec::new());
    let chain = crate::local_namespace_fallback::LocalNamespaceFallbackResolver::new(
        Arc::new(poison),
        Arc::new(NoSystemServers),
        Duration::from_millis(1),
    );
    DnsInterceptListener::new(
        Arc::new(Oracle(vec!["assistant.example".to_string()])),
        Arc::new(chain),
        sink,
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_millis(150),
        Duration::from_millis(150),
    )
    .with_ipv6_disposition(carried(guard))
}

fn family_upstream() -> Arc<FamilyUpstream> {
    Arc::new(FamilyUpstream {
        v4: vec![Ipv4Addr::new(100, 64, 0, 78)],
        v6: vec!["2001:db8::7".parse().expect("v6")],
        asked: std::sync::Mutex::new(Vec::new()),
    })
}

/// The tunnel carries IPv6: the AAAA is asked upstream as an AAAA, answered,
/// and its address recorded so enforcement is built for it like for a v4 one.
#[test]
fn aaaa_through_the_resolver_chain_is_answered_and_recorded() {
    let upstream = family_upstream();
    let sink = Arc::new(RecordingSink::default());
    let l = chained_listener(
        Arc::clone(&upstream),
        Arc::clone(&sink),
        crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes,
    );
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => {
            assert_eq!(bytes[3] & 0x0f, RCODE_NOERROR);
            assert_eq!(&bytes[6..8], &[0, 1], "one AAAA record");
        }
        other => panic!("expected an AAAA answer, got {other:?}"),
    }
    let v6: std::net::Ipv6Addr = "2001:db8::7".parse().expect("v6");
    assert_eq!(*sink.0.lock().unwrap(), vec![IpAddr::V6(v6)]);
    assert_eq!(*upstream.asked.lock().unwrap(), vec![AddressFamily::Ipv6]);
}

/// Only the main link carries IPv6: the policy still says NODATA, and the
/// upstream is not asked at all.
#[test]
fn aaaa_through_the_resolver_chain_stays_nodata_when_the_tunnel_cannot_carry_it() {
    let upstream = family_upstream();
    let sink = Arc::new(RecordingSink::default());
    let l = chained_listener(
        Arc::clone(&upstream),
        Arc::clone(&sink),
        crate::enforcement_planner::Ipv6Guard::FiltersOnly,
    );
    match l.answer_query(&query("assistant.example", QTYPE_AAAA)) {
        ListenerAction::Respond(bytes) => assert_eq!(&bytes[6..8], &[0, 0], "NODATA"),
        other => panic!("expected a NODATA response, got {other:?}"),
    }
    assert!(upstream.asked.lock().unwrap().is_empty());
    assert!(sink.0.lock().unwrap().is_empty());
}

/// The A path through the same chain: one upstream question, of its family.
#[test]
fn a_through_the_resolver_chain_asks_once_for_a() {
    let upstream = family_upstream();
    let sink = Arc::new(RecordingSink::default());
    let l = chained_listener(
        Arc::clone(&upstream),
        Arc::clone(&sink),
        crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes,
    );
    match l.answer_query(&query("assistant.example", QTYPE_A)) {
        ListenerAction::Respond(bytes) => assert_eq!(&bytes[6..8], &[0, 1], "one A record"),
        other => panic!("expected an A answer, got {other:?}"),
    }
    assert_eq!(*upstream.asked.lock().unwrap(), vec![AddressFamily::Ipv4]);
    assert_eq!(
        *sink.0.lock().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 78))]
    );
}

// ── Names that got no address ───────────────────────────────────────────────

#[derive(Default)]
struct NotedNames(Mutex<Vec<String>>);
impl UnresolvedRuleHostObserver for NotedNames {
    fn note_unresolved(&self, hostname: &str) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(hostname.to_string());
    }
}
impl NotedNames {
    fn names(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

struct MissesDeadline;
impl SyncReconciler for MissesDeadline {
    fn reconcile_now(&self, _d: Duration) -> ReconcileOutcome {
        ReconcileOutcome::DeadlineExceeded
    }
}

/// The leak guard withholding a rule host's answer is the moment a site
/// fails before any connection: the name is reported.
#[test]
fn a_withheld_rule_host_is_reported_as_unresolved() {
    let noted = Arc::new(NotedNames::default());
    let l = DnsInterceptListener::new(
        Arc::new(Oracle(vec!["assistant.example".to_string()])),
        Arc::new(Upstream(Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 159)])))),
        Arc::new(NoopSink),
        Arc::new(MissesDeadline),
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_millis(150),
        Duration::from_millis(150),
    )
    .with_leak_guard_posture(Arc::new(|| true))
    .with_unresolved_observer(Arc::clone(&noted) as Arc<dyn UnresolvedRuleHostObserver>);
    match l.answer_query(&query("assistant.example", QTYPE_A)) {
        ListenerAction::Respond(bytes) => assert_eq!(bytes[3] & 0x0F, RCODE_SERVFAIL),
        other => panic!("expected SERVFAIL, got {other:?}"),
    }
    assert_eq!(noted.names(), ["assistant.example"]);
}

/// A full rule-host lane with nothing cached fails the name; one answered
/// from the cache, a direct name and an answered rule host do not.
#[test]
fn only_a_rule_host_left_without_an_address_is_reported() {
    let noted = Arc::new(NotedNames::default());
    let observer = Arc::clone(&noted) as Arc<dyn UnresolvedRuleHostObserver>;
    let mut empty = saturated_listener(&[]);
    empty = empty.with_unresolved_observer(Arc::clone(&observer));
    let mut cached = saturated_listener(&[Ipv4Addr::new(100, 64, 0, 7)]);
    cached = cached.with_unresolved_observer(Arc::clone(&observer));
    {
        let _full: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
            .map(|_| empty.rule_host_lane.enter(Duration::ZERO).expect("slot"))
            .collect();
        let _full_too: Vec<_> = (0..MAX_CONCURRENT_RULE_HOST_RESOLVES)
            .map(|_| cached.rule_host_lane.enter(Duration::ZERO).expect("slot"))
            .collect();
        empty.answer_query(&query("routed.example", QTYPE_A));
        cached.answer_query(&query("routed.example", QTYPE_A));
        empty.answer_query(&query("direct.example", QTYPE_A));
    }
    let answered = listener(
        &["assistant.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 159)])),
    )
    .with_unresolved_observer(observer);
    answered.answer_query(&query("assistant.example", QTYPE_A));
    assert_eq!(noted.names(), ["routed.example"]);
}

/// A failed protected address lookup is reported. HTTPS receives a local
/// empty answer so the client can request the addresses through their rules.
#[test]
fn an_unavailable_rule_host_is_reported_only_for_its_failed_address_lookup() {
    let noted = Arc::new(NotedNames::default());
    let l = listener(
        &["routed.example"],
        Err(ResolveError::Unavailable("nothing answered".into())),
    )
    .with_unresolved_observer(Arc::clone(&noted) as Arc<dyn UnresolvedRuleHostObserver>);
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("server socket");
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("client timeout");
    let to = client.local_addr().expect("client addr");
    for (qtype, rcode) in [(QTYPE_A, RCODE_SERVFAIL), (QTYPE_HTTPS, RCODE_NOERROR)] {
        let q = query("routed.example", qtype);
        l.handle_datagram(&server, &q, to, RULE_HOST_LANE_WAIT);
        let mut buf = [0u8; 512];
        let n = client.recv(&mut buf).expect("a reply, not silence");
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0F, rcode, "qtype {qtype}");
        assert_eq!(buf[6..8], [0, 0], "qtype {qtype}: empty answer section");
    }
    assert_eq!(noted.names(), ["routed.example"], "the A question only");
}

// ── Containment, shedding, DNS over TCP ───────────────────────────────────

/// Serves `l` on a loopback socket until the returned stop flag is set.
type Serving = (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>);

fn serving(l: Arc<DnsInterceptListener>) -> Serving {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener socket");
    let addr = socket.local_addr().expect("listener addr");
    let stop = Arc::new(AtomicBool::new(false));
    let thread = std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            let _ = l.serve_udp(&socket, &stop);
        }
    });
    (addr, stop, thread)
}

fn ask(client: &UdpSocket, to: SocketAddr, packet: &[u8]) -> Vec<u8> {
    client.send_to(packet, to).expect("send");
    let mut buf = [0u8; 4096];
    let n = client.recv(&mut buf).expect("a reply, not silence");
    buf[..n].to_vec()
}

/// A complete upstream TCP answer must not overflow a stub's UDP receive
/// budget. The stub must be able to retry the same protected name over TCP.
#[test]
fn oversized_udp_answer_respects_the_client_budget_and_tcp_stays_complete() {
    use crate::dns_wire::{is_truncated, read_tcp_message, write_tcp_message};
    let ips: Vec<_> = (1..=32).map(|n| Ipv4Addr::new(192, 0, 2, n)).collect();
    let l = Arc::new(listener(&["large.example"], Ok(resolved(&ips))));
    let (socket, tcp) = udp_and_tcp_on_one_port();
    let addr = socket.local_addr().expect("listener addr");
    let stop = Arc::new(AtomicBool::new(false));
    let thread = std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            let _ = l.serve_observed(&socket, Some(&tcp), &stop, &|| {}, &|| {});
        }
    });
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let base = query("large.example", QTYPE_A);
    for (advertised, budget, truncated) in [
        (None, 512, true),
        (Some(128u16), 512, true),
        (Some(512), 512, true),
        (Some(1232), 1232, false),
    ] {
        let mut request = base.clone();
        if let Some(size) = advertised {
            request[10..12].copy_from_slice(&1u16.to_be_bytes());
            request.extend_from_slice(&[0, 0, 41]); // root owner, OPT
            request.extend_from_slice(&size.to_be_bytes());
            request.extend_from_slice(&[0; 6]); // EDNS0, no flags/options
        }
        let reply = ask(&client, addr, &request);
        assert!(
            reply.len() <= budget,
            "advertised={advertised:?}, reply={}B",
            reply.len()
        );
        assert_eq!(is_truncated(&reply), truncated, "advertised={advertised:?}");
        assert_eq!(&reply[..2], &base[..2], "same transaction");
        assert_eq!(question(&reply), question(&base), "same question");
        if truncated {
            assert_eq!(
                &reply[6..10],
                &[0; 4],
                "no partial answer or authority RRsets"
            );
        } else {
            assert_eq!(&reply[6..8], &[0, 32], "all addresses fit EDNS budget");
        }
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("TCP retry");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("TCP timeout");
    write_tcp_message(&mut stream, &base).expect("TCP query");
    let reply = read_tcp_message(&mut stream, 65_535)
        .expect("TCP read")
        .expect("TCP answer");
    assert!(
        reply.len() > 512,
        "complete response needs TCP without EDNS"
    );
    assert!(!is_truncated(&reply));
    assert_eq!(&reply[6..8], &[0, 32]);
    drop(stream);
    stop.store(true, Ordering::SeqCst);
    thread.join().expect("listener stopped");
}

/// An oracle that panics on one name: the shape of any bug in one handler.
struct PanicsOn(&'static str);
impl RuleHostOracle for PanicsOn {
    fn is_rule_host(&self, hostname: &str) -> bool {
        assert_ne!(hostname, self.0, "a handler bug for exactly this name");
        true
    }
}

/// A panic in handling one datagram costs that datagram a SERVFAIL; the
/// worker and the listener go on answering everything else.
#[test]
fn a_panicking_handler_costs_one_query_and_the_listener_keeps_serving() {
    let l = Arc::new(DnsInterceptListener::new(
        Arc::new(PanicsOn("boom.example")),
        Arc::new(Upstream(Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 7)])))),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().expect("test-net address"),
        Duration::from_millis(150),
        Duration::from_millis(150),
    ));
    let (addr, stop, thread) = serving(l);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("client timeout");
    // More panics than there are workers: every worker must survive one.
    for _ in 0..(SERVE_WORKER_THREADS * 2) {
        let reply = ask(&client, addr, &query("boom.example", QTYPE_A));
        assert_eq!(
            reply[3] & 0x0F,
            RCODE_SERVFAIL,
            "the panicking query is failed, not dropped"
        );
    }
    let reply = ask(&client, addr, &query("fine.example", QTYPE_A));
    assert_eq!(reply[3] & 0x0F, RCODE_NOERROR);
    assert_eq!(&reply[6..8], &[0, 1], "one A record from the upstream");
    stop.store(true, Ordering::SeqCst);
    thread
        .join()
        .expect("the serve loop returns normally after panics in its workers");
}

/// One source gets its share and no more; the next source is untouched by it.
#[test]
fn a_source_past_its_share_is_refused_and_another_is_not() {
    let mut limiter = SourceLimiter::default();
    let now = Instant::now();
    let noisy: SocketAddr = "127.0.0.1:40000".parse().expect("addr");
    let quiet: SocketAddr = "127.0.0.1:40001".parse().expect("addr");
    let admitted = (0..1000).filter(|_| limiter.admit(noisy, now)).count();
    assert_eq!(admitted as f64, SOURCE_BURST, "the burst, then refusal");
    assert!(
        limiter.admit(quiet, now),
        "another source has its own share"
    );
    // The share refills with time, at the steady rate.
    let later = now + Duration::from_millis(100);
    let refilled = (0..1000).filter(|_| limiter.admit(noisy, later)).count();
    let expected = (SOURCE_RATE_PER_SEC / 10.0) as usize;
    assert!(
        (expected - 1..=expected + 1).contains(&refilled),
        "{refilled}"
    );
    // The table is bounded: a flood from many sockets does not grow it past the cap.
    for port in 1..(SOURCE_TABLE_CAP as u16 + 500) {
        limiter.admit(SocketAddr::from((Ipv4Addr::LOCALHOST, port)), later);
    }
    assert!(limiter.buckets.len() <= SOURCE_TABLE_CAP);
}

/// A table full of live sources admits a newcomer untracked; once those
/// sources fall quiet, the next newcomer finds room and gets a share of its own.
#[test]
fn a_full_source_table_makes_room_once_its_sources_fall_quiet() {
    let mut limiter = SourceLimiter::default();
    let now = Instant::now();
    for port in 1..=(SOURCE_TABLE_CAP as u16) {
        assert!(limiter.admit(SocketAddr::from((Ipv4Addr::LOCALHOST, port)), now));
    }
    let newcomer: SocketAddr = "127.0.0.1:60000".parse().expect("addr");
    assert!(
        limiter.admit(newcomer, now),
        "never refused for a full table"
    );
    assert!(!limiter.buckets.contains_key(&newcomer));

    let later = now + SOURCE_IDLE + Duration::from_millis(1);
    assert!(limiter.admit(newcomer, later));
    assert!(
        limiter.buckets.contains_key(&newcomer),
        "the quiet sources were forgotten and the newcomer is held to its share"
    );
    assert_eq!(limiter.buckets.len(), 1);
}

/// A flood from one socket must not prevent another socket from getting a
/// prompt answer. Drain the noisy socket's replies so the kernel's UDP receive
/// buffer cannot drop the quiet socket's packet before NRR sees it.
#[test]
fn a_flood_from_one_program_does_not_stall_another() {
    let l = Arc::new(listener(
        &["routed.example"],
        Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 9)])),
    ));
    let (addr, stop, thread) = serving(l);
    let flooding = Arc::new(AtomicBool::new(true));
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let flood_thread = std::thread::spawn({
        let flooding = Arc::clone(&flooding);
        move || {
            let noisy = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("noisy socket");
            noisy
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("noisy timeout");
            let packet = query("routed.example", QTYPE_A);
            let mut reply = [0u8; 512];
            let mut count = 0;
            let mut saw_refusal = false;
            let mut signalled = false;
            let deadline = Instant::now() + Duration::from_secs(30);
            while flooding.load(Ordering::SeqCst) && Instant::now() < deadline {
                noisy.send_to(&packet, addr).expect("send noisy query");
                let (size, _) = noisy.recv_from(&mut reply).expect("receive noisy reply");
                saw_refusal |= size >= 4 && reply[3] & 0x0F == RCODE_SERVFAIL;
                count += 1;
                if count >= SOURCE_BURST as usize + 300 && saw_refusal && !signalled {
                    ready_tx.send(()).expect("signal flood ready");
                    signalled = true;
                }
            }
        }
    });
    ready_rx
        .recv_timeout(Duration::from_secs(35))
        .expect("flood reached the source limit");
    let quiet = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("quiet socket");
    quiet
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("client timeout");
    let started = Instant::now();
    let reply = ask(&quiet, addr, &query("routed.example", QTYPE_A));
    assert_eq!(
        reply[3] & 0x0F,
        RCODE_NOERROR,
        "the other program is answered"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "and not after the flood drained"
    );
    flooding.store(false, Ordering::SeqCst);
    flood_thread.join().expect("flood thread");
    stop.store(true, Ordering::SeqCst);
    thread.join().expect("serve loop");
}

/// A receive loop that dies on its own, with no stop asked, still runs the
/// stop hook (the system's DNS is handed back) and ends every thread it
/// started, the TCP side included, so its caller sees the end and can report it.
#[test]
fn a_receive_loop_that_dies_hands_dns_back_and_ends_the_tcp_side_too() {
    let l = Arc::new(listener(&[], Ok(resolved(&[]))));
    let (socket, tcp) = udp_and_tcp_on_one_port();
    let stop = Arc::new(AtomicBool::new(false));
    let handed_back = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn({
        let stop = Arc::clone(&stop);
        let handed_back = Arc::clone(&handed_back);
        move || {
            let beats = AtomicUsize::new(0);
            let beat = || {
                assert!(
                    beats.fetch_add(1, Ordering::Relaxed) < 2,
                    "a bug in the receive loop"
                );
            };
            let on_stop = || handed_back.store(true, Ordering::SeqCst);
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                l.serve_observed(&socket, Some(&tcp), &stop, &beat, &on_stop)
            }));
            let _ = done_tx.send(unwound.is_err());
        }
    });
    let panicked = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the serve loop ended instead of waiting for a stop nobody sends");
    assert!(
        panicked,
        "the panic reaches the caller, which reports the exit"
    );
    assert!(handed_back.load(Ordering::SeqCst), "the stop hook ran");
    assert!(!stop.load(Ordering::SeqCst));
}

/// The reply check reads the echoed question as raw labels, so a compressed
/// echo still has to match and a question the parser refuses still counts.
#[test]
fn a_forwarded_reply_with_a_compressed_or_unlearnable_question_is_still_checked() {
    use crate::dns_wire::{build_address_query, build_error_response, DNS_HEADER_LEN};
    let query = build_address_query(0x2222, "shop.example", QTYPE_A).expect("query");
    // The echoed question as a pointer to a copy of the name placed after it.
    let mut compressed = query[..DNS_HEADER_LEN].to_vec();
    compressed.extend_from_slice(&[0xC0, 0x12, 0, 1, 0, 1]);
    compressed.extend_from_slice(&query[DNS_HEADER_LEN..DNS_HEADER_LEN + 14]);
    compressed[2] |= 0x80;
    assert!(reply_answers_query(&query, &compressed));
    // The same pointer, but to another name: not our answer.
    let mut other = build_address_query(0x2222, "evil.example", QTYPE_A).expect("query");
    other[2] |= 0x80;
    let mut forged = other[..DNS_HEADER_LEN].to_vec();
    forged.extend_from_slice(&[0xC0, 0x12, 0, 1, 0, 1]);
    forged.extend_from_slice(&other[DNS_HEADER_LEN..DNS_HEADER_LEN + 14]);
    assert!(!reply_answers_query(&query, &forged));

    // An SRV name the product never learns: still matched, not waved through.
    let srv = build_address_query(0x3333, "_ldap._tcp.dc.example", 33).expect("srv");
    let mut echoed = srv.clone();
    echoed[2] |= 0x80;
    assert!(reply_answers_query(&srv, &echoed));
    let mut wrong = build_address_query(0x3333, "_ldap._tcp.other.example", 33).expect("srv");
    wrong[2] |= 0x80;
    assert!(!reply_answers_query(&srv, &wrong));

    // A reply with no question at all is accepted only as an error reply.
    let mut formerr = build_error_response(&srv, 1).expect("formerr");
    formerr.truncate(DNS_HEADER_LEN);
    formerr[4..6].copy_from_slice(&[0, 0]);
    assert!(reply_answers_query(&srv, &formerr));
    let mut empty_ok = formerr.clone();
    empty_ok[3] &= 0xF0;
    assert!(
        !reply_answers_query(&srv, &empty_ok),
        "a NOERROR with no question is not ours"
    );
}

/// A query we cannot read a question from (none at all, or a name over the
/// wire limit) is forwarded raw. The server cannot echo a question it could
/// not read either, so only an error or a question-less reply is its answer;
/// a late answer to an EARLIER query of the same id, question and all, must
/// keep waiting rather than reach this client.
#[test]
fn a_query_without_a_readable_question_accepts_only_an_error_reply() {
    use crate::dns_wire::{build_address_query, DNS_HEADER_LEN};
    // QDCOUNT=0: the header alone.
    let bare = vec![0x5A, 0x5A, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    // A name over 255 bytes: five 63-byte labels.
    let mut overlong = vec![0x5A, 0x5A, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for _ in 0..5 {
        overlong.push(63);
        overlong.extend(std::iter::repeat_n(b'a', 63));
    }
    overlong.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert!(crate::dns_wire::question_key(&overlong).is_none());

    let mut stale = build_address_query(0x5A5A, "earlier.example", QTYPE_A).expect("query");
    stale[2] |= 0x80;
    let mut stale_nxdomain = stale.clone();
    stale_nxdomain[3] = (stale_nxdomain[3] & 0xF0) | 0x03;
    let mut formerr = bare.clone();
    formerr[2] |= 0x80;
    formerr[3] = 0x01;
    let mut empty_ok = bare.clone();
    empty_ok[2] |= 0x80;

    for query in [&bare, &overlong] {
        assert!(
            !reply_answers_query(query, &stale),
            "a complete answer to another question is not ours"
        );
        assert!(
            !reply_answers_query(query, &stale_nxdomain),
            "nor is an error answer to another question"
        );
        assert!(reply_answers_query(query, &formerr));
        assert!(reply_answers_query(query, &empty_ok));
        // The echoed query itself is still no answer.
        assert!(!reply_answers_query(query, query));
    }
    // A FORMERR that echoes the raw question is accepted as well.
    let mut echoed = overlong.clone();
    echoed[2] |= 0x80;
    echoed[3] = 0x01;
    assert!(echoed.len() > DNS_HEADER_LEN);
    assert!(reply_answers_query(&overlong, &echoed));
}

/// A UDP socket and a TCP listener on one loopback port, as the resolver binds
/// them. Hyper-V reserves 100-port windows per protocol, and the OS hands out
/// ephemeral ports in sequence, so asking it again lands in the same window.
/// Explicit ports below the ephemeral range, spread by a large stride, do not.
pub(crate) fn udp_and_tcp_on_one_port() -> (UdpSocket, TcpListener) {
    const LOW: u32 = 20_000;
    const SPAN: u32 = 28_000;
    let seed = std::process::id()
        ^ std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
    for n in 0..256u32 {
        let port = (LOW + (seed.wrapping_add(n.wrapping_mul(7_919)) % SPAN)) as u16;
        let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) else {
            continue;
        };
        if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            return (udp, tcp);
        }
    }
    panic!("no loopback port took both UDP and TCP");
}

/// An upstream whose UDP answer does not fit sets TC; the OS retries over
/// TCP to us, and that retry must come back whole — asked of the upstream
/// over TCP in turn.
#[test]
fn a_truncated_answer_is_served_whole_over_tcp() {
    use crate::dns_wire::{read_tcp_message, write_tcp_message};
    use std::io::{Read, Write};
    let full = [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)];
    // The fake upstream: UDP answers with TC and one address, TCP with both.
    let (udp_up, tcp_up) = udp_and_tcp_on_one_port();
    let up_addr = udp_up.local_addr().expect("upstream addr");
    udp_up
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("upstream timeout");
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = udp_up.recv_from(&mut buf) {
            if let Some(mut reply) = build_a_response(&buf[..n], &full[..1], 60) {
                reply[2] |= 0x02; // TC
                let _ = udp_up.send_to(&reply, from);
            }
        }
    });
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = tcp_up.accept() {
            if let Ok(Some(q)) = read_tcp_message(&mut stream, 4096) {
                if let Some(reply) = build_a_response(&q, &full, 60) {
                    let _ = write_tcp_message(&mut stream, &reply);
                }
            }
        }
    });

    let l = Arc::new(DnsInterceptListener::new(
        Arc::new(Oracle(Vec::new())),
        Arc::new(Upstream(Ok(resolved(&[])))),
        Arc::new(NoopSink),
        Arc::new(OkReconciler),
        up_addr,
        Duration::from_millis(150),
        Duration::from_millis(500),
    ));
    let (socket, tcp) = udp_and_tcp_on_one_port();
    let addr = socket.local_addr().expect("listener addr");
    let stop = Arc::new(AtomicBool::new(false));
    let thread = std::thread::spawn({
        let l = Arc::clone(&l);
        let stop = Arc::clone(&stop);
        move || {
            let _ = l.serve_observed(&socket, Some(&tcp), &stop, &|| {}, &|| {});
        }
    });

    // Over UDP the client sees the truncation, as the OS would.
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("client timeout");
    let over_udp = ask(&client, addr, &query("big.example", QTYPE_A));
    assert!(crate::dns_wire::is_truncated(&over_udp), "TC relayed as is");

    // The retry over TCP comes back whole.
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("tcp client");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("tcp timeout");
    write_tcp_message(&mut stream, &query("big.example", QTYPE_A)).expect("framed query");
    let over_tcp = read_tcp_message(&mut stream, 65_535)
        .expect("framed reply")
        .expect("a reply, not a closed stream");
    assert!(!crate::dns_wire::is_truncated(&over_tcp));
    assert_eq!(&over_tcp[6..8], &[0, 2], "both addresses");
    // A second query on the same connection, then the frame bound is enforced.
    write_tcp_message(&mut stream, &query("big.example", QTYPE_A)).expect("second query");
    assert!(read_tcp_message(&mut stream, 65_535)
        .expect("second reply")
        .is_some());
    stream
        .write_all(&[0xFF, 0xFF])
        .expect("an oversized length prefix");
    let mut rest = [0u8; 16];
    assert!(
        matches!(stream.read(&mut rest), Ok(0) | Err(_)),
        "the connection is closed, not read"
    );

    stop.store(true, Ordering::SeqCst);
    thread.join().expect("serve loop");
}

/// A peer that sends one byte just inside every idle timeout must still lose
/// the connection at its deadline: the per-call timeout alone let it hold a
/// thread for hours.
#[test]
fn a_trickling_peer_is_cut_off_at_the_deadline() {
    use std::io::Write;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
    let addr = listener.local_addr().expect("addr");
    let trickle = std::thread::spawn(move || {
        let mut peer = TcpStream::connect(addr).expect("connect");
        // A length prefix promising 4000 bytes, then the body a byte at a time.
        let _ = peer.write_all(&[0x0F, 0xA0]);
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            if peer.write_all(&[0]).is_err() {
                return;
            }
        }
    });
    let (mut stream, _) = listener.accept().expect("accept");
    let started = Instant::now();
    let mut reader = DeadlineStream::new(
        &mut stream,
        Duration::from_millis(400),
        Duration::from_millis(300),
    );
    let read = crate::dns_wire::read_tcp_message(&mut reader, 4096);
    assert!(read.is_err(), "the trickle never completed the message");
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "cut off at the deadline, not after the whole trickle: {:?}",
        started.elapsed()
    );
    drop(stream);
    let _ = trickle.join();
}

/// Every query used to cost a fresh buffer for the hand-off to a worker. A
/// buffer a worker is done with carries the next datagram, byte for byte.
#[test]
fn a_finished_query_buffer_carries_the_next_datagram() {
    let buffers = QueryBuffers::default();
    let first = buffers.filled(b"\x12\x34first query");
    let at = first.as_ptr();
    buffers.give_back(first);
    let second = buffers.filled(b"\xab\xcdsecond");
    assert_eq!(
        second, b"\xab\xcdsecond",
        "no byte of the earlier query left"
    );
    assert_eq!(second.as_ptr(), at, "the same buffer, no new allocation");
}

/// One oversized datagram must not leave the loop holding its buffer, and a
/// flood of returns must not grow the spare list without bound.
#[test]
fn spare_query_buffers_stay_small_and_few() {
    let buffers = QueryBuffers::default();
    buffers.give_back(vec![0; SPARE_QUERY_BUFFER_BYTES * 4]);
    assert!(buffers.filled(b"q").capacity() <= SPARE_QUERY_BUFFER_BYTES);
    for _ in 0..SPARE_QUERY_BUFFERS * 4 {
        buffers.give_back(Vec::with_capacity(512));
    }
    assert!(buffers.spare.lock().map_or(0, |s| s.len()) <= SPARE_QUERY_BUFFERS);
}

#[test]
fn secondary_rule_host_never_forwards_raw_a_after_upstream_timeout() {
    let listener = listener(
        &["routed.example"],
        Err(ResolveError::Unavailable("timeout".into())),
    )
    .with_leak_guard_posture(Arc::new(|| false));
    assert_eq!(
        listener.answer_query(&query("ordinary.example", QTYPE_A)),
        ListenerAction::ForwardFiltered,
        "ordinary A still uses the system resolver"
    );
    let outcome = listener.answer_query(&query("routed.example", QTYPE_A));
    assert!(
        matches!(&outcome, ListenerAction::Respond(bytes) if bytes[3] & 0x0f == RCODE_SERVFAIL),
        "a failed additional-channel lookup must answer SERVFAIL without sending the name to the main link: {outcome:?}"
    );
}

#[test]
fn secondary_rule_host_never_forwards_raw_aaaa_without_an_ipv6_plan() {
    let listener = listener(
        &["routed.example"],
        Err(ResolveError::Unavailable("timeout".into())),
    )
    .with_ipv6_disposition(carried(crate::enforcement_planner::Ipv6Guard::Off))
    .with_leak_guard_posture(Arc::new(|| false));
    assert_eq!(
        listener.answer_query(&query("ordinary.example", QTYPE_AAAA)),
        ListenerAction::Forward,
        "ordinary AAAA still uses the system resolver"
    );
    let outcome = listener.answer_query(&query("routed.example", QTYPE_AAAA));
    assert!(
        matches!(
            &outcome,
            ListenerAction::Respond(bytes)
                if bytes[3] & 0x0f == RCODE_SERVFAIL
                    && bytes[6..8] == [0, 0]
        ),
        "the rule still applies to the DNS name while IPv6 routing is off: {outcome:?}"
    );
}

#[test]
fn ipv4_only_secondary_answers_aaaa_locally_without_a_client_visible_failure() {
    for (ready, blocking, expected_rcode) in [
        (true, false, RCODE_NOERROR),
        (false, false, RCODE_SERVFAIL),
        (true, true, RCODE_SERVFAIL),
    ] {
        let listener = listener(
            &["routed.example"],
            Ok(resolved(&[Ipv4Addr::new(100, 64, 1, 4)])),
        )
        .with_ipv6_disposition(carried(crate::enforcement_planner::Ipv6Guard::Off))
        .with_secondary_ipv4_ready(move |name| ready && name == "routed.example")
        .with_leak_guard_posture(Arc::new(move || blocking));

        let outcome = listener.answer_query(&query("routed.example", QTYPE_AAAA));
        assert!(
            matches!(&outcome, ListenerAction::Respond(bytes)
                if bytes[3] & 0x0f == expected_rcode && bytes[6..8] == [0, 0]),
            "ready={ready}, blocking={blocking}: {outcome:?}"
        );
    }
}
