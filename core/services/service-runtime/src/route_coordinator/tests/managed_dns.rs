use super::*;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU32, Ordering};

struct ObservedRoutes {
    inner: MockWindowsApi,
    selected: AtomicU32,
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
    fn interface_luid_for_index(&self, index: u32) -> Result<u64, PlatformError> {
        self.inner.interface_luid_for_index(index)
    }
    fn observe_unbound_egress(&self, _: IpAddr) -> Result<NonZeroU64, PlatformError> {
        let index = self.selected.load(Ordering::SeqCst);
        let id = self.interface_luid_for_index(index)?;
        Ok(NonZeroU64::new(id).expect("mock interface"))
    }
}

#[test]
fn managed_dns_loses_route_evidence_when_egress_changes_or_one_subject_disconnects() {
    let api = Arc::new(ObservedRoutes {
        inner: MockWindowsApi::new(),
        selected: AtomicU32::new(78),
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
    let read = || coord.managed_answer_routes_match(&users, &[v4, v6], source);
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
