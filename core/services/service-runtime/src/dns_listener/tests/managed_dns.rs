use super::*;
use crate::managed_policy_transition::ManagedDnsAuthority;

const ALICE: &str = "S-1-5-21-100-1001";
const BOB: &str = "S-1-5-21-100-1002";

fn applied() -> ManagedDnsAuthority {
    let authority = ManagedDnsAuthority::default();
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    authority
}

struct ManagedOracle {
    authority: ManagedDnsAuthority,
    users: &'static [&'static str],
    rule_host: bool,
    replace_on_classification: bool,
}

impl RuleHostOracle for ManagedOracle {
    fn managed_dns_scope(&self) -> ManagedDnsScope {
        self.authority
            .scope(|| Some(self.users.iter().map(|user| (*user).to_owned()).collect()))
    }

    fn is_rule_host(&self, _hostname: &str) -> bool {
        if self.replace_on_classification {
            self.authority.publish_for_test(ALICE, &[ALICE, BOB]);
        }
        self.rule_host
    }

    fn managed_requires_secondary(
        &self,
        _binding: &crate::managed_policy_transition::ManagedDnsBinding,
        _hostname: &str,
    ) -> Option<bool> {
        Some(self.rule_host)
    }
}

struct ManagedReconcile {
    replacement: Option<ManagedDnsAuthority>,
    called: Arc<AtomicBool>,
}

impl SyncReconciler for ManagedReconcile {
    fn reconcile_now(&self, _deadline: Duration) -> ReconcileOutcome {
        self.called.store(true, Ordering::SeqCst);
        if let Some(authority) = &self.replacement {
            authority.publish_for_test(ALICE, &[ALICE, BOB]);
        }
        ReconcileOutcome::Installed
    }
}

fn managed_listener(
    oracle: ManagedOracle,
    reconciler: Arc<dyn SyncReconciler>,
    primary: SocketAddr,
) -> DnsInterceptListener {
    DnsInterceptListener::new(
        Arc::new(oracle),
        Arc::new(Upstream(Ok(resolved(&[Ipv4Addr::new(100, 64, 0, 159)])))),
        Arc::new(NoopSink),
        reconciler,
        primary,
        Duration::from_secs(1),
        Duration::from_millis(150),
    )
    .with_managed_source(|_| {
        Some(crate::dns_egress::SecondarySource {
            address: Ipv4Addr::LOCALHOST,
            interface_index: std::num::NonZeroU32::MIN,
        })
    })
    .with_managed_answer_path(|_, _, _| true)
}

fn assert_managed_servfail(response: &[u8]) {
    assert_eq!(response[3] & 0x0f, RCODE_SERVFAIL);
    assert_eq!(&response[6..8], &[0, 0], "no stale DNS records");
}

struct RotatingAnswer {
    authority: ManagedDnsAuthority,
    change_owner: bool,
    changed: Arc<AtomicBool>,
}

impl UpstreamResolver for RotatingAnswer {
    fn resolve_within(
        &self,
        _: &str,
        _: AddressFamily,
        _: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        panic!("managed rule lookup cannot use an ordinary upstream");
    }

    fn resolve_tunnel_only_within(
        &self,
        _: &str,
        family: AddressFamily,
        _: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        if self.change_owner {
            self.authority.publish_for_test(BOB, &[ALICE, BOB]);
        }
        self.changed.store(true, Ordering::SeqCst);
        Ok(match family {
            AddressFamily::Ipv4 => resolved(&[Ipv4Addr::new(100, 64, 0, 160)]),
            AddressFamily::Ipv6 => resolved6(&["2001:4860::2".parse().expect("AAAA")]),
        })
    }
}

fn check_rotation_before_recording(qtype: u16, change_owner: bool) {
    use crate::dns_egress::SecondarySource;
    use std::num::NonZeroU32;

    let authority = applied();
    let changed = Arc::new(AtomicBool::new(false));
    let link_changed = Arc::clone(&changed);
    let called = Arc::new(AtomicBool::new(false));
    let cache = Arc::new(RecordingSink::default());
    let mut listener = managed_listener(
        ManagedOracle {
            authority: authority.clone(),
            users: &[ALICE, BOB],
            rule_host: true,
            replace_on_classification: false,
        },
        Arc::new(ManagedReconcile {
            replacement: None,
            called: Arc::clone(&called),
        }),
        "192.0.2.1:53".parse().expect("unused primary"),
    )
    .with_ipv6_disposition(Arc::new(|| {
        Some(crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes)
    }))
    .with_managed_source(move |_| {
        Some(SecondarySource {
            address: Ipv4Addr::LOCALHOST,
            interface_index: if !change_owner && link_changed.load(Ordering::SeqCst) {
                NonZeroU32::new(2).expect("replacement link")
            } else {
                NonZeroU32::MIN
            },
        })
    });
    listener.upstream = Arc::new(RotatingAnswer {
        authority,
        change_owner,
        changed: Arc::clone(&changed),
    });
    listener.sink = cache.clone();
    let request = query("managed-rotation.example", qtype);
    let response = listener
        .answer_bytes(&request, Transport::Udp)
        .expect("DNS response");
    assert!(changed.load(Ordering::SeqCst), "upstream answered");
    assert_eq!(&response[6..8], &[0, 0], "no address from an old path");
    assert!(
        cache.0.lock().expect("cache").is_empty(),
        "old answer was recorded"
    );
    assert!(
        !called.load(Ordering::SeqCst),
        "old answer triggered enforcement"
    );

    listener.upstream = Arc::new(Upstream(Ok(if qtype == QTYPE_A {
        resolved(&[Ipv4Addr::new(100, 64, 0, 161)])
    } else {
        resolved6(&["2001:4860::3".parse().expect("new AAAA")])
    })));
    let retry = listener
        .answer_bytes(&request, Transport::Tcp)
        .expect("current answer");
    assert_eq!(&retry[6..8], &[0, 1], "the fresh request can proceed");
    assert_eq!(cache.0.lock().expect("cache").len(), 1);
    assert!(called.load(Ordering::SeqCst));
}

#[test]
fn managed_rotation_a_owner_changed_before_cache() {
    check_rotation_before_recording(QTYPE_A, true);
}

#[test]
fn managed_rotation_aaaa_owner_changed_before_cache() {
    check_rotation_before_recording(QTYPE_AAAA, true);
}

#[test]
fn managed_rotation_a_secondary_changed_before_cache() {
    check_rotation_before_recording(QTYPE_A, false);
}

#[test]
fn managed_rotation_aaaa_secondary_changed_before_cache() {
    check_rotation_before_recording(QTYPE_AAAA, false);
}

#[test]
fn managed_rotation_owner_changed_while_reading_cached_candidates() {
    struct SwitchingCache(ManagedDnsAuthority, RecordingSink);
    impl FactSink for SwitchingCache {
        fn cached_routable_ips(&self, _: &str) -> Vec<Ipv4Addr> {
            self.0.publish_for_test(BOB, &[ALICE, BOB]);
            Vec::new()
        }

        fn record(&self, hostname: &str, resolved: &ResolvedAddresses) {
            self.1.record(hostname, resolved);
        }
    }

    let authority = applied();
    let called = Arc::new(AtomicBool::new(false));
    let cache = Arc::new(SwitchingCache(authority.clone(), RecordingSink::default()));
    let mut listener = managed_listener(
        ManagedOracle {
            authority,
            users: &[ALICE, BOB],
            rule_host: true,
            replace_on_classification: false,
        },
        Arc::new(ManagedReconcile {
            replacement: None,
            called: Arc::clone(&called),
        }),
        "192.0.2.1:53".parse().expect("unused primary"),
    );
    listener.sink = cache.clone();
    let response = listener
        .answer_bytes(&query("managed-rotation.example", QTYPE_A), Transport::Udp)
        .expect("DNS response");
    assert_managed_servfail(&response);
    assert!(
        cache.1 .0.lock().expect("cache").is_empty(),
        "old answer was recorded after the cache lookup"
    );
    assert!(!called.load(Ordering::SeqCst));
}

#[test]
fn managed_listener_never_returns_an_unparseable_positive_a() {
    let listener = managed_listener(
        ManagedOracle {
            authority: applied(),
            users: &[ALICE, BOB],
            rule_host: true,
            replace_on_classification: false,
        },
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().expect("unused primary"),
    );
    let ManagedDnsScope::Shared(grant) = listener.oracle.managed_dns_scope() else {
        panic!("expected a shared grant");
    };
    let request = query("managed-malformed-answer.example", QTYPE_A);
    let q = question(&request);
    let source = (listener.managed_source)(&grant).expect("source");
    let positive =
        build_a_response(&request, &[Ipv4Addr::new(100, 64, 0, 159)], 60).expect("A answer");
    let mut truncated = positive.clone();
    truncated[2] |= 0x02;
    let mut wrong_id = positive.clone();
    wrong_id[0] ^= 0x10;
    let mut incomplete = positive;
    incomplete.pop();
    for reply in [truncated, wrong_id, incomplete] {
        let action = listener.verify_managed_answer(
            &request,
            &q,
            &grant,
            source,
            ListenerAction::Respond(reply),
        );
        let ListenerAction::Respond(reply) = action else {
            panic!("expected local SERVFAIL");
        };
        assert_managed_servfail(&reply);
    }
    for rcode in [RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL] {
        let reply = build_error_response(&request, rcode).expect("empty response");
        let action = listener.verify_managed_answer(
            &request,
            &q,
            &grant,
            source,
            ListenerAction::Respond(reply),
        );
        let ListenerAction::Respond(reply) = action else {
            panic!("expected a negative DNS response");
        };
        assert_eq!(reply[3] & 0x0f, rcode);
        assert_eq!(&reply[6..8], &[0, 0]);
    }
}

struct PermitOnly;

impl crate::dns_resolver::EnforcedAddressView for PermitOnly {
    fn is_enforced(&self, _address: Ipv4Addr) -> bool {
        true
    }
}

#[test]
fn managed_listener_a_rejects_reconcile_ack_and_permit_only_readback() {
    for permit_only in [false, true] {
        let called = Arc::new(AtomicBool::new(false));
        let listener = managed_listener(
            ManagedOracle {
                authority: applied(),
                users: &[ALICE, BOB],
                rule_host: true,
                replace_on_classification: false,
            },
            Arc::new(ManagedReconcile {
                replacement: None,
                called: Arc::clone(&called),
            }),
            "192.0.2.1:53".parse().expect("unused primary"),
        );
        let listener = listener.with_managed_answer_path(|_, _, _| false);
        let listener = if permit_only {
            listener.with_enforced_view(Arc::new(PermitOnly))
        } else {
            listener
        };
        let response = listener
            .answer_bytes(
                &query("managed-no-readback.example", QTYPE_A),
                Transport::Udp,
            )
            .expect("DNS response");
        assert!(
            called.load(Ordering::SeqCst),
            "the reconcile acknowledged the call"
        );
        assert_managed_servfail(&response);
    }
}

#[test]
fn managed_listener_a_uses_complete_path_readback_after_reconcile() {
    let called = Arc::new(AtomicBool::new(false));
    let published = Arc::clone(&called);
    let listener = managed_listener(
        ManagedOracle {
            authority: applied(),
            users: &[ALICE, BOB],
            rule_host: true,
            replace_on_classification: false,
        },
        Arc::new(ManagedReconcile {
            replacement: None,
            called,
        }),
        "192.0.2.1:53".parse().expect("unused primary"),
    )
    .with_managed_answer_path(move |binding, addresses, _source| {
        assert_eq!(binding.users, [ALICE, BOB]);
        assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(100, 64, 0, 159))]);
        published.load(Ordering::SeqCst)
    });
    let response = listener
        .answer_bytes(
            &query("managed-after-readback.example", QTYPE_A),
            Transport::Udp,
        )
        .expect("DNS response");
    assert_eq!(response[3] & 0x0f, RCODE_NOERROR);
    assert_eq!(&response[6..8], &[0, 1]);
}

#[test]
fn managed_listener_aaaa_without_path_evidence_returns_nodata() {
    let mut listener = managed_listener(
        ManagedOracle {
            authority: applied(),
            users: &[ALICE, BOB],
            rule_host: true,
            replace_on_classification: false,
        },
        Arc::new(OkReconciler),
        "192.0.2.1:53".parse().expect("unused primary"),
    )
    .with_ipv6_disposition(Arc::new(|| {
        Some(crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes)
    }))
    .with_managed_answer_path(|_, _, _| false);
    listener.upstream = Arc::new(Upstream(Ok(resolved6(&["2001:4860::1"
        .parse()
        .expect("IPv6 destination")]))));
    let response = listener
        .answer_bytes(
            &query("managed-no-v6-readback.example", QTYPE_AAAA),
            Transport::Udp,
        )
        .expect("DNS response");
    assert_eq!(response[3] & 0x0f, RCODE_NOERROR);
    assert_eq!(
        &response[6..8],
        &[0, 0],
        "prefer A until IPv6 is established"
    );
}

#[test]
fn managed_listener_rechecks_the_common_secondary_after_reconcile() {
    use crate::dns_egress::SecondarySource;
    use std::num::NonZeroU32;
    let first = SecondarySource {
        address: Ipv4Addr::LOCALHOST,
        interface_index: NonZeroU32::MIN,
    };
    for next in [
        Some(first),
        None,
        Some(SecondarySource {
            interface_index: NonZeroU32::new(4).expect("other interface"),
            ..first
        }),
        Some(SecondarySource {
            address: Ipv4Addr::new(127, 0, 0, 2),
            ..first
        }),
    ] {
        let called = Arc::new(AtomicBool::new(false));
        let after = Arc::clone(&called);
        let listener = managed_listener(
            ManagedOracle {
                authority: applied(),
                users: &[ALICE, BOB],
                rule_host: true,
                replace_on_classification: false,
            },
            Arc::new(ManagedReconcile {
                replacement: None,
                called: Arc::clone(&called),
            }),
            "192.0.2.1:53".parse().expect("unused primary"),
        )
        .with_managed_source(move |binding| {
            assert_eq!(binding.users, [ALICE, BOB]);
            if after.load(Ordering::SeqCst) {
                next
            } else {
                Some(first)
            }
        });
        let response = listener
            .answer_bytes(&query("managed-link.example", QTYPE_A), Transport::Tcp)
            .expect("DNS response");
        assert!(called.load(Ordering::SeqCst));
        if next == Some(first) {
            assert_eq!(&response[6..8], &[0, 1], "the unchanged link must work");
        } else {
            assert_managed_servfail(&response);
        }
    }
}

#[test]
fn managed_listener_discards_a_when_reconcile_replaces_the_grant() {
    for replace in [false, true] {
        let authority = applied();
        let called = Arc::new(AtomicBool::new(false));
        let listener = managed_listener(
            ManagedOracle {
                authority: authority.clone(),
                users: &[ALICE, BOB],
                rule_host: true,
                replace_on_classification: false,
            },
            Arc::new(ManagedReconcile {
                replacement: replace.then_some(authority),
                called: Arc::clone(&called),
            }),
            "192.0.2.1:53".parse().expect("unused primary"),
        );
        let response = listener
            .answer_bytes(&query("managed-reconcile.example", QTYPE_A), Transport::Udp)
            .expect("DNS response");
        assert!(called.load(Ordering::SeqCst), "reconcile must have run");
        if replace {
            assert_managed_servfail(&response);
        } else {
            assert_eq!(response[3] & 0x0f, RCODE_NOERROR);
            assert_eq!(&response[6..8], &[0, 1], "one live A answer");
        }
    }
}

#[test]
fn managed_listener_does_not_send_primary_on_unavailable_or_replaced_grant() {
    for unavailable_at_entry in [false, true] {
        let primary = UdpSocket::bind("127.0.0.1:0").expect("primary socket");
        let listener = managed_listener(
            ManagedOracle {
                authority: applied(),
                users: if unavailable_at_entry {
                    &[ALICE, "S-1-5-21-100-9999"]
                } else {
                    &[ALICE, BOB]
                },
                rule_host: false,
                replace_on_classification: !unavailable_at_entry,
            },
            Arc::new(OkReconciler),
            primary.local_addr().expect("primary address"),
        );
        let response = listener
            .answer_bytes(
                &query("ordinary-then-managed.example", QTYPE_A),
                Transport::Udp,
            )
            .expect("DNS response");
        primary.set_nonblocking(true).expect("socket mode");
        assert_eq!(
            primary
                .recv_from(&mut [0; 512])
                .expect_err("sent to Primary")
                .kind(),
            std::io::ErrorKind::WouldBlock,
        );
        assert_managed_servfail(&response);
    }
}

#[test]
fn managed_listener_discards_primary_answer_after_grant_changes_in_flight() {
    let authority = applied();
    let primary = UdpSocket::bind("127.0.0.1:0").expect("primary socket");
    let addr = primary.local_addr().expect("primary address");
    primary
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("bounded fake primary");
    let listener = managed_listener(
        ManagedOracle {
            authority: authority.clone(),
            users: &[ALICE, BOB],
            rule_host: false,
            replace_on_classification: false,
        },
        Arc::new(OkReconciler),
        addr,
    );
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut datagram = [0; 512];
            let (len, from) = primary.recv_from(&mut datagram).expect("ordinary query");
            authority.publish_for_test(ALICE, &[ALICE, BOB]);
            let reply = build_a_response(&datagram[..len], &[Ipv4Addr::new(192, 0, 2, 2)], 60)
                .expect("fake A answer");
            primary.send_to(&reply, from).expect("send fake A answer");
        });
        let response = listener
            .answer_bytes(
                &query("ordinary-in-flight.example", QTYPE_A),
                Transport::Udp,
            )
            .expect("DNS response");
        assert_managed_servfail(&response);
    });
}
