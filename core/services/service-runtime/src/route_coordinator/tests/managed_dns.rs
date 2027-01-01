use super::*;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU32, Ordering};

struct ObservedRoutes {
    inner: MockWindowsApi,
    selected: AtomicU32,
    v6_index: AtomicU32,
    v6_owner: AtomicU32,
}

impl RouteTablePort for ObservedRoutes {
    fn get_ip_forward_table(&self) -> Result<Vec<RouteEntry>, PlatformError> {
        self.inner.get_ip_forward_table()
    }
    fn create_ip_forward_entry(&self, entry: &RouteEntry) -> Result<(), PlatformError> {
        self.inner.create_ip_forward_entry(entry)
    }
    fn delete_ip_forward_entry(&self, entry: &RouteEntry) -> Result<(), PlatformError> {
        self.inner.delete_ip_forward_entry(entry)
    }
    fn get_adapter_infos(&self) -> Result<Vec<AdapterInfo>, PlatformError> {
        self.inner.get_adapter_infos()
    }
    fn ipv6_index_for_ipv4_link(
        &self,
        ipv4_index: std::num::NonZeroU32,
    ) -> Result<std::num::NonZeroU32, PlatformError> {
        if ipv4_index.get() == 9 {
            return Ok(std::num::NonZeroU32::new(92).expect("LAN index"));
        }
        std::num::NonZeroU32::new(self.v6_index.load(Ordering::SeqCst))
            .filter(|_| ipv4_index.get() == 78)
            .ok_or(PlatformError::NotSupported {
                reason: "test IPv6 index missing",
            })
    }
    fn interface_luid_for_index(&self, index: u32) -> Result<u64, PlatformError> {
        if index != 78 && index == self.v6_index.load(Ordering::SeqCst) {
            return self
                .inner
                .interface_luid_for_index(self.v6_owner.load(Ordering::SeqCst));
        }
        if index == 92 {
            return self.inner.interface_luid_for_index(9);
        }
        self.inner.interface_luid_for_index(index)
    }
    fn observe_unbound_egress(&self, _: IpAddr) -> Result<NonZeroU64, PlatformError> {
        let index = self.selected.load(Ordering::SeqCst);
        let id = self.interface_luid_for_index(index)?;
        Ok(NonZeroU64::new(id).expect("mock interface"))
    }
}

struct ManagedRoutes {
    api: Arc<ObservedRoutes>,
    policy: Arc<FakePolicy>,
    coord: SecondaryRouteCoordinator,
    users: [String; 2],
    source: crate::dns_egress::SecondarySource,
    routes: [RouteEntry; 2],
}

fn managed_fixture() -> ManagedRoutes {
    let api = Arc::new(ObservedRoutes {
        inner: MockWindowsApi::new(),
        selected: AtomicU32::new(78),
        v6_index: AtomicU32::new(78),
        v6_owner: AtomicU32::new(78),
    });
    let vpn = adapter("vpn", 78, true, true, Some([10, 0, 0, 1]));
    let source = crate::dns_egress::SecondarySource::from_adapter(&vpn).expect("source");
    let binding = vpn.stable_id();
    api.inner.set_adapter_infos(vec![vpn]);
    let policy = Arc::new(FakePolicy::new());
    let users = [
        "S-1-5-21-99-98-97-1001".to_owned(),
        "S-1-5-21-99-98-97-1002".to_owned(),
    ];
    for user in &users {
        policy.bind_secondary(user, &binding);
    }
    let coord = SecondaryRouteCoordinator::new(
        api.clone(),
        Arc::new(FakeRules::new()),
        policy.clone(),
        Arc::new(MockFqdnCacheLookup::new()),
        Arc::new(|| false),
    );
    let v4 = "203.0.113.7".parse::<IpAddr>().expect("address");
    let v6 = "2001:db8::8".parse::<IpAddr>().expect("address");
    let routes = [v4, v6].map(|destination| RouteEntry {
        destination,
        prefix_length: if destination.is_ipv4() { 32 } else { 128 },
        interface_index: 78,
        next_hop: if destination.is_ipv4() {
            "10.0.0.1".parse().expect("next hop")
        } else {
            "fe80::1".parse().expect("next hop")
        },
        metric: 7,
        is_ours: true,
        table: nrr_platform_api::RouteTableRef::Main,
    });
    ManagedRoutes {
        api,
        policy,
        coord,
        users,
        source,
        routes,
    }
}

fn unplanned_ipv6() -> (ManagedRoutes, Arc<MockFqdnCacheLookup>) {
    let mut setup = managed_fixture();
    setup.api.v6_index.store(91, Ordering::SeqCst);
    let mut gateway = setup.routes[1].clone();
    gateway.destination = "::".parse().expect("default");
    gateway.prefix_length = 0;
    gateway.interface_index = 91;
    gateway.is_ours = false;
    setup.api.inner.set_route_table(vec![gateway]);
    let rules = Arc::new(FakeRules::new());
    let host = "protected.example";
    let mut rule = ip_rule("dynamic", 203, 0, 113, 7);
    rule.address_match = Some(CanonicalAddressMatch::ExactFqdn(host.into()));
    rules.set_secondary("__baseline__", CanonicalRuleSet::from_rules(vec![rule]));
    let cache = Arc::new(MockFqdnCacheLookup::new());
    setup.coord = SecondaryRouteCoordinator::new(
        setup.api.clone(),
        rules,
        setup.policy.clone(),
        cache.clone(),
        Arc::new(|| false),
    );
    (setup, cache)
}

fn planned_ipv6() -> (ManagedRoutes, Arc<MockFqdnCacheLookup>) {
    let (setup, cache) = unplanned_ipv6();
    cache.set_addresses("protected.example", vec![setup.routes[1].destination]);
    setup
        .coord
        .recompute_active(&setup.users)
        .expect("merged plan");
    (setup, cache)
}

#[test]
fn managed_dns_ipv6_secondary_recovers_without_an_ipv4_gateway() {
    let (
        ManagedRoutes {
            api,
            users,
            coord,
            routes,
            ..
        },
        cache,
    ) = unplanned_ipv6();
    // Remove the gateway before the first pass so no cached IPv4 peer can help.
    let mut adapters = api.get_adapter_infos().expect("adapters");
    adapters[0].gateways.clear();
    api.inner.set_adapter_infos(adapters);
    let gateway = api.get_ip_forward_table().expect("IPv6 default")[0].clone();
    let host = "protected.example";
    let v4 = routes[0].destination;
    let first = routes[1].destination;
    let fresh = "2001:db8::9".parse::<IpAddr>().expect("new AAAA");
    let check = |address: IpAddr, reachable: bool| {
        let rows = api.get_ip_forward_table().expect("routes");
        assert!(
            !rows.iter().any(|r| r.destination == v4),
            "an IPv6 peer cannot authorize an IPv4 host route"
        );
        if !reachable {
            assert!(!rows.iter().any(|r| r.destination == address));
            return;
        }
        assert!(
            rows.iter().any(|r| r.destination == address
                && r.prefix_length == 128
                && r.interface_index == 91
                && r.next_hop == gateway.next_hop),
            "IPv6 host route for {address} must follow the independent IPv6 gateway"
        );
    };
    cache.set_addresses(host, vec![v4, first]);
    coord.recompute_active(&users).expect("cold start");
    check(first, true);

    let mut rows = api.get_ip_forward_table().expect("installed");
    rows.retain(|r| r.destination == first);
    api.inner.set_route_table(rows);
    cache.set_addresses(host, vec![v4, first, fresh]);
    coord.recompute_active(&users).expect("IPv6 path lost");
    check(fresh, false);

    let mut rows = api.get_ip_forward_table().expect("remaining routes");
    rows.push(gateway.clone());
    api.inner.set_route_table(rows);
    coord.recompute_active(&users).expect("IPv6 path restored");
    check(first, true);
    check(fresh, true);
}

#[test]
fn managed_dns_planner_keeps_an_attached_ipv6_lan_on_its_own_link() {
    let (
        ManagedRoutes {
            api,
            users,
            coord,
            routes,
            ..
        },
        cache,
    ) = planned_ipv6();
    let mut lan = adapter("lan", 9, true, true, Some([192, 168, 1, 1]));
    lan.ipv6_addresses
        .push("fd23:45::1".parse().expect("local"));
    let mut adapters = api.get_adapter_infos().expect("adapters");
    adapters.push(lan);
    api.inner.set_adapter_infos(adapters);
    let mut local = routes[1].clone();
    local.destination = "fd23:45::".parse().expect("LAN");
    local.prefix_length = 64;
    local.interface_index = 92;
    local.next_hop = "::".parse().expect("on link");
    local.is_ours = false;
    let mut rows = api.get_ip_forward_table().expect("routes");
    rows.push(local);
    api.inner.set_route_table(rows);
    let inside = "fd23:45::4".parse().expect("attached host");
    cache.set_addresses("protected.example", vec![routes[1].destination, inside]);
    coord.recompute_active(&users).expect("LAN changed");
    assert!(
        !api.get_ip_forward_table()
            .expect("routes")
            .iter()
            .any(|r| r.destination == inside),
        "DNS must not attract a directly connected LAN host"
    );
    // A separate read for the explain screen can replace the published
    // segments without changing the route plan in force.
    crate::kept_direct::forget(&users[1]);
    assert_eq!(coord.route_first_contact(&users[1], &[inside]), 0);
}

#[test]
fn managed_dns_planner_does_not_send_new_hosts_to_a_lost_gateway_on_the_same_link() {
    let (
        ManagedRoutes {
            api,
            users,
            coord,
            routes,
            ..
        },
        cache,
    ) = planned_ipv6();
    let old = routes[1].destination;
    let new = "2001:db8::b".parse().expect("new AAAA");
    let mut rows = api.get_ip_forward_table().expect("installed");
    rows.retain(|r| r.destination == old);
    assert_eq!(rows.len(), 1, "only our old /128 remains");
    rows[0].is_ours = false;
    api.inner.set_route_table(rows);
    cache.set_addresses("protected.example", vec![old, new]);
    assert_eq!(
        coord.route_first_contact(&users[1], &[new]),
        0,
        "the old /128 cannot prove a way out"
    );
    coord.recompute_active(&users).expect("refresh");
    assert!(!api
        .get_ip_forward_table()
        .expect("routes")
        .iter()
        .any(|r| r.destination == new));
}

#[test]
fn managed_dns_planner_and_first_contact_use_the_ipv6_link_seen_by_both_users() {
    let (
        ManagedRoutes {
            api,
            users,
            source,
            coord,
            routes,
            ..
        },
        cache,
    ) = planned_ipv6();
    let host = "protected.example";
    let first = routes[1].destination;
    let fresh = "2001:db8::9".parse::<IpAddr>().expect("new AAAA");
    let verified = |ip| {
        let rows = api.get_ip_forward_table().expect("routes");
        assert!(
            rows.iter().any(|r| r.destination == ip
                && r.prefix_length == 128
                && r.interface_index == 91
                && r.next_hop == routes[1].next_hop),
            "expected /128 through the IPv6 next hop for {ip}"
        );
        assert!(coord
            .managed_answer_routes_match(&users, &[ip], source, |_| true)
            .is_some());
    };
    verified(first);
    let block = nrr_shared::ip_block::IpBlock::new(first, 128).expect("IPv6 host");
    for user in &users {
        assert!(
            !coord.routed_for_another_user(user, block),
            "same IPv6 route claimed as foreign"
        );
    }
    cache.set_addresses(host, vec![first, fresh]);
    assert_eq!(coord.route_first_contact(&users[1], &[fresh]), 1);
    verified(fresh);
    api.v6_owner.store(9, Ordering::SeqCst);
    let later = "2001:db8::a".parse::<IpAddr>().expect("later AAAA");
    cache.set_addresses(host, vec![first, fresh, later]);
    assert_eq!(
        coord.route_first_contact(&users[1], &[later]),
        0,
        "link was reassigned"
    );
    assert!(!api
        .get_ip_forward_table()
        .expect("routes")
        .iter()
        .any(|r| r.destination == later));
}

#[test]
fn managed_dns_two_users_require_the_ipv6_index_of_the_same_secondary_link() {
    let ManagedRoutes {
        api,
        policy,
        coord,
        users,
        source,
        mut routes,
    } = managed_fixture();
    api.v6_index.store(91, Ordering::SeqCst);
    routes[1].interface_index = 91;
    coord.reconciler.reconcile(&routes).expect("A and AAAA");
    let addresses = routes.each_ref().map(|route| route.destination);
    let expected = NonZeroU64::new(api.interface_luid_for_index(78).expect("LUID"));
    let read =
        || coord.managed_answer_routes_match(&users, &addresses, source, |id| Some(id) == expected);
    assert_eq!(read(), expected, "one Secondary, distinct family indices");
    assert_eq!(
        coord.managed_answer_routes_match(&users, &addresses, source, |_| false),
        None
    );
    api.v6_owner.store(9, Ordering::SeqCst);
    assert_eq!(read(), None, "IPv6 index now belongs to another link");
    api.v6_owner.store(78, Ordering::SeqCst);
    assert_eq!(
        coord.managed_answer_routes_match(&users, &addresses, source, |_| {
            api.v6_index.store(92, Ordering::SeqCst);
            true
        }),
        None,
        "IPv6 index changed during filter verification"
    );
    api.v6_index.store(91, Ordering::SeqCst);
    assert_eq!(read(), expected);
    policy.unbind(&users[1]);
    assert_eq!(read(), None, "second user lost Secondary");
}

#[test]
fn managed_dns_missing_ipv6_index_never_borrows_the_ipv4_dns_index() {
    let ManagedRoutes {
        api,
        coord,
        users,
        source,
        routes,
        ..
    } = managed_fixture();
    coord
        .reconciler
        .reconcile(&routes)
        .expect("previous host routes");
    let addresses = routes.each_ref().map(|route| route.destination);
    let read = |ips: &[IpAddr]| coord.managed_answer_routes_match(&users, ips, source, |_| true);
    api.v6_index.store(0, Ordering::SeqCst);
    assert!(read(&addresses[..1]).is_some(), "A still has its own path");
    assert_eq!(read(&addresses[1..]), None, "no confirmed IPv6 interface");
    assert_eq!(read(&addresses), None, "no partial certification");
}

#[test]
fn managed_dns_loses_route_evidence_when_egress_changes_or_one_subject_disconnects() {
    let ManagedRoutes {
        api,
        policy,
        coord,
        users,
        source,
        routes,
    } = managed_fixture();
    let addresses = routes.each_ref().map(|route| route.destination);
    let read = || coord.managed_answer_routes_match(&users, &addresses, source, |_| true);
    coord.reconciler.reconcile(&routes[..1]).expect("only A");
    assert_eq!(read(), None);
    coord.reconciler.reconcile(&routes).expect("A and AAAA");
    let expected = NonZeroU64::new(api.interface_luid_for_index(78).expect("LUID"));
    assert_eq!(read(), expected);
    api.selected.store(9, Ordering::SeqCst);
    assert_eq!(read(), None);
    api.selected.store(78, Ordering::SeqCst);
    policy.unbind(&users[1]);
    assert_eq!(read(), None);
}

#[test]
fn managed_dns_must_not_certify_old_routes_during_owner_cutover() {
    let ManagedRoutes {
        coord,
        users,
        source,
        routes,
        ..
    } = managed_fixture();
    let addresses = routes.each_ref().map(|route| route.destination);
    let read = || coord.managed_answer_routes_match(&users, &addresses, source, |_| true);
    coord.reconciler.reconcile(&routes).expect("A and AAAA");
    assert!(read().is_some());
    let batch = coord.enforcement_writes.try_managed().expect("cutover");
    std::thread::scope(|scope| {
        assert_eq!(scope.spawn(read).join().expect("DNS worker"), None);
    });
    batch.complete(true, false);
    assert!(read().is_some());
}

#[test]
fn managed_dns_requires_recovery_before_reusing_matching_routes() {
    let ManagedRoutes {
        coord,
        users,
        source,
        routes,
        ..
    } = managed_fixture();
    let addresses = routes.each_ref().map(|route| route.destination);
    let read = || coord.managed_answer_routes_match(&users, &addresses, source, |_| true);
    coord.reconciler.reconcile(&routes).expect("A and AAAA");
    assert!(read().is_some());
    coord
        .enforcement_writes
        .try_managed()
        .expect("cutover")
        .complete(false, true);
    assert_eq!(read(), None);
    coord
        .enforcement_writes
        .try_managed()
        .expect("recovery")
        .complete(true, true);
    assert!(read().is_some());
}
