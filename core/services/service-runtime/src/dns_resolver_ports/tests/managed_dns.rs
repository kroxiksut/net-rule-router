use super::*;
use crate::dns_egress::{PrincipalSecondarySource, SecondaryPreferredEgress, SecondarySource};
use crate::managed_policy_transition::ManagedDnsAuthority;

const THIRD: &str = "S-1-5-21-100-1003";
const INCOMPLETE_HOST: &str = "managed-incomplete.example";

fn incomplete_managed_book() -> (Arc<ActiveRuleHostOracle>, ResolverPrincipalsFn) {
    let authority = ManagedDnsAuthority::default();
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    let served: ResolverPrincipalsFn = Arc::new(|| vec![ALICE.into(), BOB.into()]);
    let oracle = ActiveRuleHostOracle::new(
        Arc::new(PerUserRules(vec![(
            ALICE,
            secondary_book(vec![exact_rule("a", INCOMPLETE_HOST)]),
        )])),
        Arc::new(|| Some(ALICE.into())),
    )
    .with_books_stamp(Arc::new(|| 1))
    .with_served(Arc::clone(&served))
    .with_managed_dns(authority);
    (Arc::new(oracle), served)
}

#[test]
fn managed_dns_guard_keeps_armed_subject_when_its_book_is_missing() {
    use crate::dns_resolver::LeakGuardPosture;

    let (oracle, served) = incomplete_managed_book();
    let guard = HostOwnersLeakGuard::new(oracle, served, Arc::new(|sid| sid == BOB));
    assert!(guard.blocking(), "the shared user Bob has an armed guard");
    assert!(
        guard.blocking_for_host(INCOMPLETE_HOST),
        "Bob's missing book must not reduce the managed guard to Alice's posture"
    );
}

#[test]
fn managed_dns_enforced_view_cannot_fall_back_to_one_grant_subject() {
    use crate::dns_resolver::EnforcedAddressView;

    let (oracle, _) = incomplete_managed_book();
    let view = ActiveSidEnforcedAddresses {
        active_sid: Arc::new(|| Some(ALICE.into())),
        register: Arc::new(crate::enforced_addresses::EnforcedAddressRegister::default()),
        owners: Some(oracle),
    };
    let address = ip(203, 0, 113, 15);
    view.register.publish(ALICE, [address]);
    assert_eq!(
        view.unenforced_for_host(INCOMPLETE_HOST, &[address]),
        vec![address],
        "an active-SID permit cannot cover Bob or establish his route"
    );
}

#[test]
fn managed_dns_listener_must_not_forward_an_unreadable_or_uncovered_book_as_primary() {
    let authority = ManagedDnsAuthority::default();
    let served = Arc::new(Mutex::new(vec![ALICE.to_owned(), BOB.to_owned()]));
    let sessions = Arc::clone(&served);
    let oracle = ActiveRuleHostOracle::new(
        Arc::new(PerUserRules(vec![(ALICE, secondary_book(vec![]))])),
        Arc::new(|| Some(ALICE.into())),
    )
    .with_books_stamp(Arc::new(|| 1))
    .with_served(Arc::new(move || sessions.lock().expect("users").clone()))
    .with_managed_dns(authority.clone());
    assert!(!oracle.is_rule_host("ordinary.example"));
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    assert!(
        oracle.is_rule_host("ordinary.example"),
        "the listener may not offer direct forwarding with a missing managed book"
    );
    *served.lock().expect("users") = vec![ALICE.into()];
    assert!(!oracle.is_rule_host("ordinary.example"));
    *served.lock().expect("users") = vec![THIRD.into()];
    assert!(
        oracle.is_rule_host("ordinary.example"),
        "an uncovered session must not inherit independent DNS"
    );
}

fn managed_resolver(
    authority: ManagedDnsAuthority,
    rules: impl RulesProvider + 'static,
    primary: std::net::SocketAddr,
    secondary: std::net::SocketAddr,
) -> DirectUdpUpstreamResolver {
    let oracle = ActiveRuleHostOracle::new(Arc::new(rules), Arc::new(|| Some(BOB.into())))
        .with_books_stamp(Arc::new(|| 1))
        .with_served(Arc::new(|| vec![ALICE.into(), BOB.into()]))
        .with_managed_dns(authority);
    let source = PrincipalSecondarySource::new(
        Arc::new(|| Some(BOB.into())),
        Arc::new(|_| {
            Some(SecondarySource {
                address: Ipv4Addr::LOCALHOST,
                interface_index: NonZeroU32::MIN,
            })
        }),
    );
    let policy = SecondaryPreferredEgress::new(Arc::new(false.into()), Arc::new(source))
        .with_rule_hosts(Arc::new(oracle))
        .with_rule_host_server(secondary);
    let mut resolver = DirectUdpUpstreamResolver::new(primary, Duration::from_secs(2), 2)
        .with_egress(Arc::new(policy));
    resolver.pin_interface = |_, _, _| Ok(());
    resolver
}

#[test]
fn managed_dns_listener_and_sender_must_share_one_applied_generation() {
    use crate::managed_policy_transition::ManagedDnsScope;
    let authority = ManagedDnsAuthority::default();
    let local = Arc::new(ActiveRuleHostOracle::new(
        Arc::new(PerUserRules(vec![])),
        Arc::new(|| Some(BOB.into())),
    ));
    let (primary, primary_addr) = listening_dns();
    let (secondary, secondary_addr) = listening_dns();
    let rules = PerUserRules(
        [ALICE, BOB]
            .map(|sid| {
                (
                    sid,
                    secondary_book(vec![exact_rule("a", "managed.example")]),
                )
            })
            .to_vec(),
    );
    let resolver = managed_resolver(authority.clone(), rules, primary_addr, secondary_addr);
    let listener = crate::dns_stack::listener_rule_hosts(local, resolver.egress.as_deref());
    assert!(matches!(
        listener.managed_dns_scope(),
        ManagedDnsScope::Independent
    ));
    assert!(resolver.select_egress(Some("managed.example"), 0).is_none());
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    let ManagedDnsScope::Shared(applied) = listener.managed_dns_scope() else {
        panic!("the resolver was built before activation and never saw the managed grant");
    };
    assert!(listener.is_rule_host("managed.example"));
    let bound = resolver
        .select_egress(Some("managed.example"), 0)
        .expect("common DNS");
    assert!(bound.via_secondary && bound.owner.is_none());
    assert!(applied.matches(bound.managed.as_ref().expect("managed route")));
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    assert!(resolver.check_binding(&bound).is_err());
    assert!(!heard_a_query(&primary) && !heard_a_query(&secondary));
}

// The two personal books deliberately disagree. Only the owner's stored
// revision names the protected domain. The production provider must supply
// that revision to both subjects without copying it into the other book.
fn owner_rule_state() -> Arc<Mutex<rusqlite::Connection>> {
    use crate::production_rules_provider::tests::{insert_active_revision_for, make_state_conn};
    use nrr_domain::{managed_policy::ManagedPolicyConfiguration, user_principal::UserPrincipal};
    use nrr_shared::rules_json::{
        to_canonical_string, AddressMatchDto, CanonicalRulesJsonV1, RuleAction, RuleDto,
        RULES_JSON_SCHEMA_VERSION,
    };
    use nrr_storage::managed_policy::ManagedPolicyRepository;

    let conn = make_state_conn();
    for (user, name) in [(ALICE, "managed.example"), (BOB, "personal.example")] {
        let book = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![],
            secondary: vec![RuleDto {
                id: "route".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::ExactFqdn { value: name.into() }),
                app_match: None,
                comment: String::new(),
                action: RuleAction::Route,
                origin: None,
            }],
        };
        insert_active_revision_for(&conn, user, &to_canonical_string(&book).expect("book"));
    }
    {
        let db = conn.lock().expect("memory DB");
        let repo = ManagedPolicyRepository::new(&db);
        let owner = UserPrincipal::from_stored(ALICE).expect("owner");
        let managed = ManagedPolicyConfiguration::new(true, Some(owner)).expect("mode");
        assert!(repo
            .compare_and_set(&repo.get().expect("initial"), &managed, 1)
            .expect("in-memory setting"));
    }
    conn
}

fn owner_dns_readback(
    rules: Arc<dyn RulesProvider>,
    authority: ManagedDnsAuthority,
    address: Ipv4Addr,
    link: NonZeroU64,
) -> ActiveSidEnforcedAddresses {
    use crate::enforced_addresses::{EnforcedAddressRegister, ReadbackBook};

    let register = Arc::new(EnforcedAddressRegister::default());
    for sid in [ALICE, BOB] {
        let RulesRead::Rules(current) = rules.rules_read_with_source_for(sid) else {
            panic!("expected a stored book for {sid}");
        };
        let book = ReadbackBook::new(&current.source, current.decode_generation)
            .expect("tracked owner book");
        let ticket = register.begin_readback_for_book(sid, Some(&book));
        assert!(register.complete_managed_readback(
            ticket,
            [address],
            [(IpAddr::V4(address), link)].into_iter().collect(),
        ));
    }
    let oracle = ActiveRuleHostOracle::new(rules, Arc::new(|| Some(BOB.into())))
        .with_books_stamp(Arc::new(|| 1))
        .with_served(Arc::new(|| vec![ALICE.into(), BOB.into()]))
        .with_managed_dns(authority);
    ActiveSidEnforcedAddresses {
        active_sid: Arc::new(|| Some(BOB.into())),
        register,
        owners: Some(Arc::new(oracle)),
    }
}

#[test]
fn managed_dns_readback_rejects_books_for_different_grant_owner() {
    use crate::production_rules_provider::ProductionRulesProvider;

    let authority = ManagedDnsAuthority::default();
    let address = ip(100, 64, 1, 4);
    let link = NonZeroU64::MIN;
    let view = owner_dns_readback(
        Arc::new(ProductionRulesProvider::new(owner_rule_state())),
        authority.clone(),
        address,
        link,
    );
    let alice_book_matches = |owner| {
        authority.publish_for_test(owner, &[ALICE, BOB]);
        let ManagedDnsScope::Shared(grant) =
            view.owners.as_ref().expect("oracle").managed_dns_scope()
        else {
            panic!("expected a published grant");
        };
        view.managed_paths_match(&grant, &[IpAddr::V4(address)], link)
    };
    assert!(alice_book_matches(ALICE));
    assert!(!alice_book_matches(BOB));
}

#[test]
fn managed_dns_listener_answers_two_clients_without_contacting_primary_after_activation() {
    use crate::dns_listener::DnsInterceptListener;
    use crate::production_rules_provider::ProductionRulesProvider;
    use std::sync::atomic::AtomicBool;

    struct Installed;
    impl FactSink for Installed {
        fn record(&self, _: &str, _: &ResolvedAddresses) {}
    }
    impl SyncReconciler for Installed {
        fn reconcile_now(&self, _: Duration) -> ReconcileOutcome {
            ReconcileOutcome::Installed
        }
    }

    let authority = ManagedDnsAuthority::default();
    let state = owner_rule_state();
    let expected = ip(100, 64, 1, 4);
    let link = NonZeroU64::MIN;
    let verified = owner_dns_readback(
        Arc::new(ProductionRulesProvider::new(Arc::clone(&state))),
        authority.clone(),
        expected,
        link,
    );
    let (primary, primary_addr) = listening_dns();
    let socket = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("local UDP");
    let secondary = socket();
    secondary
        .set_read_timeout(Some(Duration::from_secs(4)))
        .expect("timeout");
    let upstream = managed_resolver(
        authority.clone(),
        ProductionRulesProvider::new(state),
        primary_addr,
        secondary.local_addr().expect("secondary"),
    );
    let local = Arc::new(ActiveRuleHostOracle::new(
        Arc::new(PerUserRules(vec![])),
        Arc::new(|| Some(BOB.into())),
    ));
    let policy = upstream.egress.clone().expect("shared egress");
    let listener = DnsInterceptListener::new(
        crate::dns_stack::listener_rule_hosts(local, upstream.egress.as_deref()),
        Arc::new(upstream),
        Arc::new(Installed),
        Arc::new(Installed),
        primary_addr,
        Duration::from_secs(1),
        Duration::from_millis(150),
    )
    .with_managed_source(move |grant| policy.managed_source(grant))
    .with_managed_answer_path(move |grant, addresses, source| {
        assert_eq!(source.interface_index, NonZeroU32::MIN);
        verified.managed_paths_match(grant, addresses, link)
    });
    let incoming = socket();
    let endpoint = incoming.local_addr().expect("listener");
    let stop = AtomicBool::new(false);
    // Both clients use the same OS-facing resolver. These are sockets, not
    // authenticated user identities. The applied subjects come from the grant.
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| listener.serve_udp(&incoming, &stop));
        let server = scope.spawn(|| {
            let mut query = [0; 512];
            for _ in 0..2 {
                let Ok((size, client)) = secondary.recv_from(&mut query) else {
                    return false;
                };
                let answer = build_a_response(&query[..size], &[expected], 60).expect("A");
                secondary.send_to(&answer, client).expect("serve A");
            }
            true
        });
        let answers = [0, 1].map(|_| {
            DirectUdpUpstreamResolver::new(endpoint, Duration::from_secs(2), 1)
                .resolve("managed.example", AddressFamily::Ipv4)
        });
        stop.store(true, Ordering::SeqCst);
        worker.join().expect("listener worker").expect("listener");
        assert!(!heard_a_query(&primary), "managed query reached Primary");
        assert!(server.join().expect("secondary worker"));
        for answer in answers {
            assert_eq!(answer.expect("managed response").addresses, vec![expected]);
        }
    });
}

#[test]
fn managed_dns_missing_book_must_not_turn_a_protected_query_into_primary() {
    let authority = ManagedDnsAuthority::default();
    authority.publish_for_test(ALICE, &[ALICE, BOB]);
    let (primary, primary_addr) = listening_dns();
    let (secondary, secondary_addr) = listening_dns();
    let resolver = managed_resolver(
        authority,
        PerUserRules(vec![(BOB, secondary_book(vec![]))]),
        primary_addr,
        secondary_addr,
    );
    assert!(
        resolver.select_egress(Some("managed.example"), 0).is_none(),
        "cannot prove both effective rules allow Primary"
    );
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        assert!(resolver.resolve("managed.example", family).is_err());
    }
    assert!(!heard_a_query(&primary) && !heard_a_query(&secondary));
}

#[test]
fn managed_dns_rejects_late_udp_answer_after_republication_for_same_users() {
    for replace in [false, true] {
        let authority = ManagedDnsAuthority::default();
        authority.publish_for_test(ALICE, &[ALICE, BOB]);
        let next = authority.clone();
        let (primary, primary_addr) = listening_dns();
        let secondary = spawn_fake_dns(move |query| {
            if replace {
                next.publish_for_test(ALICE, &[ALICE, BOB]);
            }
            vec![build_a_response(query, &[ip(203, 0, 113, 2)], 60).expect("response")]
        });
        let rules = PerUserRules(
            [ALICE, BOB]
                .map(|sid| {
                    (
                        sid,
                        secondary_book(vec![exact_rule("a", "managed.example")]),
                    )
                })
                .to_vec(),
        );
        let resolver = managed_resolver(authority, rules, primary_addr, secondary);
        assert!(
            !resolver
                .select_egress(Some("ordinary.example"), 0)
                .expect("ordinary query")
                .via_secondary
        );
        let result = resolver.resolve("managed.example", AddressFamily::Ipv4);
        if replace {
            assert!(
                matches!(result, Err(ResolveError::Unavailable(reason)) if reason == SECONDARY_BINDING_CHANGED)
            );
        } else {
            assert_eq!(
                result.expect("original binding").addresses,
                vec![ip(203, 0, 113, 2)]
            );
        }
        assert!(!heard_a_query(&primary));
    }
}

#[test]
fn managed_dns_requires_the_same_live_secondary_for_every_served_user() {
    let people = [ALICE, BOB, THIRD];
    let served = Arc::new(Mutex::new(people.map(str::to_owned).to_vec()));
    let authority = ManagedDnsAuthority::default();
    let rules = Arc::new(PerUserRules(
        people
            .iter()
            .map(|&sid| {
                (
                    sid,
                    secondary_book(vec![exact_rule("a", "managed.example")]),
                )
            })
            .collect(),
    ));
    let paused = Arc::new(crate::routing_pause::PausedPrincipals::default());
    let users = Arc::clone(&served);
    let oracle = ActiveRuleHostOracle::new(rules, Arc::new(|| Some(BOB.into())))
        .with_books_stamp(Arc::new(|| 1))
        .with_served(Arc::new(move || users.lock().expect("users").clone()))
        .with_paused(Arc::clone(&paused))
        .with_managed_dns(authority.clone());
    let link = SecondarySource {
        address: ip(10, 1, 1, 5),
        interface_index: NonZeroU32::MIN,
    };
    let third = Arc::new(Mutex::new(Some(link)));
    let last = Arc::clone(&third);
    let source = PrincipalSecondarySource::new(
        Arc::new(|| Some(BOB.into())),
        Arc::new(move |sid| match sid {
            ALICE | BOB => Some(link),
            THIRD => *last.lock().expect("third"),
            _ => None,
        }),
    );
    let policy = SecondaryPreferredEgress::new(Arc::new(false.into()), Arc::new(source))
        .with_rule_hosts(Arc::new(oracle));
    let resolver = DirectUdpUpstreamResolver::new(
        "127.0.0.1:53".parse().expect("addr"),
        Duration::from_millis(10),
        1,
    )
    .with_egress(Arc::new(policy));
    let choose = || resolver.select_egress(Some("managed.example"), 0);
    assert!(
        choose().is_none(),
        "shared rules do not prove a common policy"
    );
    authority.publish_for_test(ALICE, &people);
    let bound = choose().expect("verified managed users with a common VPN must have DNS");
    assert!(bound.via_secondary);
    assert_eq!(bound.bind, Some(IpAddr::V4(link.address)));
    assert_eq!(bound.interface_index, Some(link.interface_index));
    assert!(
        bound.owner.is_none(),
        "the original requester remains unknown"
    );
    resolver.check_binding(&bound).expect("current grant");
    for alternative in [
        None,
        Some(SecondarySource {
            interface_index: NonZeroU32::new(3).expect("index"),
            ..link
        }),
        Some(SecondarySource {
            address: ip(10, 1, 1, 9),
            ..link
        }),
    ] {
        *third.lock().expect("third") = alternative;
        assert!(choose().is_none(), "never borrow the other users' VPN");
        assert!(resolver.check_binding(&bound).is_err());
    }
    *third.lock().expect("third") = Some(link);
    crate::routing_pause::PausedPrincipals::set_for_test(&paused, THIRD, true);
    assert!(choose().is_none());
    assert!(resolver.check_binding(&bound).is_err());
    crate::routing_pause::PausedPrincipals::set_for_test(&paused, THIRD, false);
    served.lock().expect("users").reverse();
    resolver.check_binding(&bound).expect("order-independent");
    served.lock().expect("users").pop();
    assert!(
        resolver.check_binding(&bound).is_err(),
        "session set changed"
    );
    let pair = choose().expect("policy owner need not be signed in");
    served
        .lock()
        .expect("users")
        .push("S-1-5-21-100-9999".into());
    assert!(choose().is_none(), "new user has no applied policy yet");
    assert!(resolver.check_binding(&pair).is_err());
    *served.lock().expect("users") = people.map(str::to_owned).to_vec();
    authority.publish_for_test(ALICE, &people);
    assert!(
        resolver.check_binding(&bound).is_err(),
        "same SID after republish is a different grant"
    );
    assert!(choose().is_some());
}
