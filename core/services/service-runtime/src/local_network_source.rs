//! Where the "Local networks" list and the kill-switch exemptions get their
//! facts, independent of the OS.
//!
//! The decisions (which segment is exemptible, how a stored answer turns into
//! an exemption, when a public IPv6 prefix may open) are the pure functions
//! below; the Windows route coordinator and the planner of every other
//! platform both call them, so the two cannot drift apart. Only the reading of
//! the machine differs, and that sits behind [`LocalNetworkSource`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use nrr_domain::ipv4_network::Ipv4Network;
use nrr_platform_api::adapters::{preferred_display_name, AdapterEventSource, AdapterInfo};
use nrr_platform_api::route_table::RouteTablePort;
use nrr_platform_api::RouteEntry;
use nrr_shared::ip_block::IpBlock;

use crate::catch_all_exemptions::{bound_adapter, CatchAllExemptions};
use crate::fqdn_cache_lookup::FqdnCacheLookup;
use crate::per_sid_orchestrator::{
    PerSidBinding, PerSidPolicySnapshot, RoutePolicySource, RulesProvider,
};
use crate::route_coordinator::{
    LocalNetworkCandidates, LocalNetworkPolicy, LocalNetworkPolicyFn, PublicV6Network,
    SecondaryRouteCoordinator,
};
use crate::route_reconciler::exemptible_local_subnets;

/// The two readings the "Local networks" list is built from.
pub trait LocalNetworkSource: Send + Sync {
    /// The main link's connected private subnets and the host side of
    /// hypervisor adapters, each with its adapter's name and whether it is the
    /// main link's.
    fn discovered_local_networks(&self, sid: &str) -> Vec<(Ipv4Network, String, bool)>;

    /// The public IPv6 prefixes and too-wide segments the list shows beyond
    /// the discovered ones.
    fn local_network_candidates(&self, sid: &str) -> LocalNetworkCandidates;
}

impl LocalNetworkSource for SecondaryRouteCoordinator {
    fn discovered_local_networks(&self, sid: &str) -> Vec<(Ipv4Network, String, bool)> {
        SecondaryRouteCoordinator::discovered_local_networks(self, sid)
    }

    fn local_network_candidates(&self, sid: &str) -> LocalNetworkCandidates {
        SecondaryRouteCoordinator::local_network_candidates(self, sid)
    }
}

/// A host that can see no network: the list is empty.
pub struct NoLocalNetworks;

impl LocalNetworkSource for NoLocalNetworks {
    fn discovered_local_networks(&self, _sid: &str) -> Vec<(Ipv4Network, String, bool)> {
        Vec::new()
    }

    fn local_network_candidates(&self, _sid: &str) -> LocalNetworkCandidates {
        LocalNetworkCandidates::default()
    }
}

/// The links a reading is about, by interface index.
#[derive(Clone, Copy, Debug, Default)]
pub struct BoundLinks {
    pub primary: Option<u32>,
    pub secondary: Option<u32>,
}

/// The list's discovered half; see [`LocalNetworkSource::discovered_local_networks`].
pub fn discovered(
    routes: &[RouteEntry],
    adapters: &[AdapterInfo],
    links: BoundLinks,
) -> Vec<(Ipv4Network, String, bool)> {
    let name_of = |ifindex: u32| {
        adapters
            .iter()
            .find(|info| info.index == ifindex)
            .map(|info| preferred_display_name(info).to_string())
            .unwrap_or_default()
    };
    // The exemptible part only: a segment the enforcement refuses must not be
    // offered as something to keep reachable.
    let mut out: Vec<(Ipv4Network, String, bool)> = Vec::new();
    if let Some(primary) = links.primary {
        for (net, prefix) in exemptible_local_subnets(routes, primary).v4 {
            if let Some(network) = Ipv4Network::new(net, prefix) {
                out.push((network, name_of(primary), true));
            }
        }
    }
    for info in adapters
        .iter()
        .filter(|info| Some(info.index) != links.secondary)
        .filter(|info| nrr_platform_api::adapters::is_virtual_machine_adapter(info))
    {
        for (net, prefix) in exemptible_local_subnets(routes, info.index).v4 {
            let Some(network) = Ipv4Network::new(net, prefix) else {
                continue;
            };
            if out.iter().any(|(found, _, _)| *found == network) {
                continue;
            }
            out.push((network, preferred_display_name(info).to_string(), false));
        }
    }
    out
}

/// What the list shows beyond the private segments: the prefixes in
/// `public_v6`, the segments too wide to be local, and the main link's name.
pub fn candidates(
    routes: &[RouteEntry],
    adapters: &[AdapterInfo],
    primary: u32,
    public_v6: Vec<PublicV6Network>,
) -> LocalNetworkCandidates {
    LocalNetworkCandidates {
        public_v6,
        too_wide: exemptible_local_subnets(routes, primary).too_wide,
        adapter: adapters
            .iter()
            .find(|info| info.index == primary)
            .map(|info| preferred_display_name(info).to_string())
            .unwrap_or_default(),
    }
}

/// The main link's public IPv6 prefixes with what is decided about each.
/// Exempt only on the user's "yes", or on auto-accept outside the blanket
/// block (there it always asks), and never while a rule names something
/// inside. `names_rule` resolves the rule book, so it runs only for a prefix
/// that would otherwise open, or for every prefix when `for_display`.
pub fn public_v6_networks(
    routes: &[RouteEntry],
    primary: u32,
    answers: &[(IpBlock, bool)],
    auto_accept: bool,
    for_display: bool,
    names_rule: impl Fn(IpBlock) -> bool,
) -> Vec<PublicV6Network> {
    exemptible_local_subnets(routes, primary)
        .public_v6
        .into_iter()
        .filter_map(|(net, prefix)| IpBlock::new(IpAddr::V6(net), prefix))
        .map(|block| {
            let answer = answers.iter().find(|(b, _)| *b == block).map(|(_, a)| *a);
            let wanted = answer.unwrap_or(auto_accept);
            let names_rule = (wanted || for_display) && names_rule(block);
            PublicV6Network {
                block,
                allowed: wanted && !names_rule,
                decided: answer.is_some() || auto_accept,
                names_rule,
            }
        })
        .collect()
}

/// Evaluate public IPv6 prefixes against the supplied book and its scoped
/// DNS answers. No live policy or DNS provider is consulted.
#[must_use]
pub fn public_v6_for_rules(
    routes: &[RouteEntry],
    primary: u32,
    answers: &[(IpBlock, bool)],
    auto_accept: bool,
    for_display: bool,
    rules: &crate::per_sid_orchestrator::ActiveRulesSnapshot,
    cache: &crate::fqdn_cache_lookup::FqdnCacheSnapshot,
) -> Vec<PublicV6Network> {
    public_v6_networks(
        routes,
        primary,
        answers,
        auto_accept,
        for_display,
        names_rule_from(|| {
            Some(crate::address_ownership::AddressOwnership::resolve(
                &rules.rule_book,
                cache,
            ))
        }),
    )
}

/// Resolve ownership once, and only if a prefix needs a rule check.
fn names_rule_from(
    load: impl Fn() -> Option<crate::address_ownership::AddressOwnership>,
) -> impl Fn(IpBlock) -> bool {
    let ownership = std::cell::OnceCell::new();
    move |block| {
        ownership
            .get_or_init(&load)
            .as_ref()
            .is_some_and(|o| o.names_inside(block))
    }
}

/// The opened prefixes as exemption pairs.
pub fn opened_pairs(networks: &[PublicV6Network]) -> Vec<(Ipv6Addr, u8)> {
    networks
        .iter()
        .filter(|n| n.allowed)
        .filter_map(|n| match n.block.network() {
            IpAddr::V6(net) => Some((net, n.block.prefix_len())),
            IpAddr::V4(_) => None,
        })
        .collect()
}

/// Lay the user's stored answers over `out`: networks they named are added,
/// networks they refused are removed, whether discovered or typed. An answer
/// given about an adapter carries over to whatever segment it holds now; a
/// refusal outranks a confirmation, the direction that never reopens what the
/// user closed.
pub fn apply_stored_answers(
    policy: &LocalNetworkPolicy,
    routes: &[RouteEntry],
    adapters: &[AdapterInfo],
    out: &mut Vec<(Ipv4Addr, u8)>,
) {
    let mut allowed = policy.allowed.clone();
    let mut refused = policy.refused.clone();
    for (adapter, allow) in &policy.adapter_answers {
        for info in adapters
            .iter()
            .filter(|info| preferred_display_name(info) == adapter)
        {
            // A "yes" about an adapter never reopens what the enforcement
            // refuses: the answer carries over to the exemptible part only.
            for (net, prefix) in exemptible_local_subnets(routes, info.index).v4 {
                let Some(network) = Ipv4Network::new(net, prefix) else {
                    continue;
                };
                if *allow {
                    allowed.push(network);
                } else {
                    refused.push(network);
                }
            }
        }
    }
    for network in &allowed {
        let pair = (network.network(), network.prefix_len());
        out.push(pair);
    }
    // A refused /24 must remove its addresses from an allowed /16 without
    // losing the neighboring LAN. Merge overlapping answers before subtraction
    // so duplicate or nested confirmations cannot multiply live filters. The
    // u64 upper bound represents 2^32 safely for 0.0.0.0/0.
    let allowed = union_intervals(
        std::mem::take(out)
            .into_iter()
            .filter_map(|(net, prefix)| Ipv4Network::new(net, prefix))
            .map(ipv4_interval)
            .collect(),
    );
    let refused = union_intervals(refused.into_iter().map(ipv4_interval).collect());
    let mut hole_at = 0;
    for (start, end) in allowed {
        let mut cursor = start;
        while hole_at < refused.len() && refused[hole_at].1 <= cursor {
            hole_at += 1;
        }
        let mut scan = hole_at;
        while scan < refused.len() && refused[scan].0 < end {
            let (hole_start, hole_end) = refused[scan];
            if cursor < hole_start {
                append_interval_as_cidrs(cursor, hole_start.min(end), out);
            }
            cursor = cursor.max(hole_end.min(end));
            if cursor == end {
                break;
            }
            scan += 1;
        }
        if cursor < end {
            append_interval_as_cidrs(cursor, end, out);
        }
        hole_at = scan;
    }
}

/// Half-open address interval. The endpoint 2^32 represents the end of IPv4.
fn ipv4_interval(network: Ipv4Network) -> (u64, u64) {
    let start = u64::from(u32::from(network.network()));
    (start, start + (1u64 << (32 - network.prefix_len())))
}

fn union_intervals(mut intervals: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    intervals.sort_unstable();
    let mut union: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = union.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        union.push((start, end));
    }
    union
}

fn append_interval_as_cidrs(mut start: u64, end: u64, out: &mut Vec<(Ipv4Addr, u8)>) {
    while start < end {
        let alignment_bits = if start == 0 {
            32
        } else {
            (start as u32).trailing_zeros()
        };
        let remaining_bits = 63 - (end - start).leading_zeros();
        let host_bits = alignment_bits.min(remaining_bits);
        out.push((Ipv4Addr::from(start as u32), (32 - host_bits) as u8));
        start += 1u64 << host_bits;
    }
}

/// The source for a platform without a route coordinator: it reads the route
/// table and links itself and resolves the user's bound links by name, the
/// way the planner does.
pub struct PolicyLocalNetworkSource {
    routes: Arc<dyn RouteTablePort>,
    adapters: Arc<dyn AdapterEventSource>,
    policy: Arc<dyn RoutePolicySource>,
    rules: Arc<dyn RulesProvider>,
    fqdn_cache: Arc<dyn FqdnCacheLookup>,
    answers: LocalNetworkPolicyFn,
}

impl PolicyLocalNetworkSource {
    /// Read the planner's configured answers without changing them. The
    /// caller must separately check the backing store for read failures.
    pub(crate) fn managed_answers(&self, sid: &str) -> LocalNetworkPolicy {
        (self.answers)(sid)
    }

    pub fn new(
        routes: Arc<dyn RouteTablePort>,
        adapters: Arc<dyn AdapterEventSource>,
        policy: Arc<dyn RoutePolicySource>,
        rules: Arc<dyn RulesProvider>,
        fqdn_cache: Arc<dyn FqdnCacheLookup>,
        answers: LocalNetworkPolicyFn,
    ) -> Self {
        Self {
            routes,
            adapters,
            policy,
            rules,
            fqdn_cache,
            answers,
        }
    }

    fn read(&self) -> Option<(Vec<RouteEntry>, Vec<AdapterInfo>)> {
        let routes = self.routes.get_ip_forward_table().ok()?;
        let adapters = self.adapters.enumerate_all().ok()?;
        Some((routes, adapters))
    }

    fn links(adapters: &[AdapterInfo], policy: &PerSidPolicySnapshot) -> BoundLinks {
        let index_of = |binding: &Option<PerSidBinding>| {
            bound_adapter(adapters, binding.as_ref().map(|b| b.display_name.as_str()))
                .map(|a| a.index)
        };
        BoundLinks {
            primary: index_of(&policy.primary),
            secondary: index_of(&policy.secondary),
        }
    }

    /// Whether a rule of `sid` names an address inside a block. The book is
    /// resolved once, on the first block asked about.
    fn names_rule<'a>(&'a self, sid: &'a str) -> impl Fn(IpBlock) -> bool + 'a {
        names_rule_from(move || {
            let rules = self.rules.active_rules_for(sid)?;
            let snapshot = self.fqdn_cache.snapshot_for_compute();
            let cache = crate::fqdn_cache_lookup::snapshot_or_live(
                snapshot.as_deref(),
                self.fqdn_cache.as_ref(),
            );
            Some(crate::address_ownership::AddressOwnership::resolve(
                &rules.rule_book,
                cache,
            ))
        })
    }

    fn public_v6(
        &self,
        sid: &str,
        policy: &PerSidPolicySnapshot,
        routes: &[RouteEntry],
        primary: u32,
        for_display: bool,
    ) -> Vec<PublicV6Network> {
        let answers = (self.answers)(sid).answers_v6;
        // Under `everything` a silent answer would be a silent exemption.
        let auto_accept = policy.local_networks_auto_accept
            && !crate::per_sid_orchestrator::protects_everything(policy);
        public_v6_networks(
            routes,
            primary,
            &answers,
            auto_accept,
            for_display,
            self.names_rule(sid),
        )
    }

    /// Lay the stored answers over the exemptions a pass derived from its own
    /// reading of the machine.
    pub fn apply_to_exemptions(
        &self,
        sid: &str,
        policy: &PerSidPolicySnapshot,
        routes: &[RouteEntry],
        adapters: &[AdapterInfo],
        exemptions: &mut CatchAllExemptions,
    ) {
        apply_stored_answers(
            &(self.answers)(sid),
            routes,
            adapters,
            &mut exemptions.local_subnets,
        );
        let Some(primary) = Self::links(adapters, policy).primary else {
            return;
        };
        let opened = self.public_v6(sid, policy, routes, primary, false);
        for pair in opened_pairs(&opened) {
            if !exemptions.local_subnets_v6.contains(&pair) {
                exemptions.local_subnets_v6.push(pair);
            }
        }
    }
}

impl LocalNetworkSource for PolicyLocalNetworkSource {
    fn discovered_local_networks(&self, sid: &str) -> Vec<(Ipv4Network, String, bool)> {
        let (Some(policy), Some((routes, adapters))) = (self.policy.load_for_sid(sid), self.read())
        else {
            return Vec::new();
        };
        discovered(&routes, &adapters, Self::links(&adapters, &policy))
    }

    fn local_network_candidates(&self, sid: &str) -> LocalNetworkCandidates {
        let (Some(policy), Some((routes, adapters))) = (self.policy.load_for_sid(sid), self.read())
        else {
            return LocalNetworkCandidates::default();
        };
        let Some(primary) = Self::links(&adapters, &policy).primary else {
            return LocalNetworkCandidates::default();
        };
        let public_v6 = self.public_v6(sid, &policy, &routes, primary, true);
        candidates(&routes, &adapters, primary, public_v6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::adapters::{IfOperStatus, InterfaceType};
    use nrr_platform_api::RouteTableRef;

    const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0, 0, 0, 0, 0);

    fn connected(destination: IpAddr, prefix: u8, ifindex: u32) -> RouteEntry {
        RouteEntry {
            destination,
            prefix_length: prefix,
            next_hop: match destination {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            },
            interface_index: ifindex,
            metric: 0,
            is_ours: false,
            table: RouteTableRef::Main,
        }
    }

    fn link(index: u32, name: &str) -> AdapterInfo {
        AdapterInfo {
            index,
            adapter_name: name.to_owned(),
            description: String::new(),
            friendly_name: name.to_owned(),
            mac: None,
            interface_type: InterfaceType::Ethernet,
            oper_status: IfOperStatus::Up,
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            gateways: Vec::new(),
        }
    }

    fn home_routes() -> Vec<RouteEntry> {
        vec![
            connected(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24, 2),
            connected(IpAddr::V6(PUBLIC_V6), 64, 2),
            connected(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 0)), 24, 5),
        ]
    }

    #[test]
    fn the_main_links_connected_subnet_is_listed_and_the_tunnels_is_not() {
        let adapters = [link(2, "eth0"), link(5, "tun0")];
        let found = discovered(
            &home_routes(),
            &adapters,
            BoundLinks {
                primary: Some(2),
                secondary: Some(5),
            },
        );
        assert_eq!(
            found,
            vec![(
                Ipv4Network::parse("192.168.1.0/24").expect("net"),
                "eth0".to_owned(),
                true
            )]
        );
    }

    #[test]
    fn a_public_v6_prefix_is_a_candidate_that_opens_only_on_a_yes() {
        let routes = home_routes();
        let block = IpBlock::new(IpAddr::V6(PUBLIC_V6), 64).expect("block");

        let asked = public_v6_networks(&routes, 2, &[], false, true, |_| false);
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].block, block);
        assert!(!asked[0].allowed && !asked[0].decided);
        assert!(opened_pairs(&asked).is_empty());

        let yes = public_v6_networks(&routes, 2, &[(block, true)], false, false, |_| false);
        assert_eq!(opened_pairs(&yes), vec![(PUBLIC_V6, 64)]);

        let no = public_v6_networks(&routes, 2, &[(block, false)], true, false, |_| false);
        assert!(opened_pairs(&no).is_empty(), "a refusal beats auto-accept");
    }

    #[test]
    fn a_prefix_holding_a_rule_address_never_opens() {
        let block = IpBlock::new(IpAddr::V6(PUBLIC_V6), 64).expect("block");
        let listed = public_v6_networks(&home_routes(), 2, &[(block, true)], false, true, |_| true);
        assert!(listed[0].names_rule && !listed[0].allowed);
        assert!(opened_pairs(&listed).is_empty());
    }

    #[test]
    fn explicit_book_uses_only_its_scoped_dns_to_decide_ipv6_exemptions() {
        use crate::fqdn_cache_lookup::{
            FqdnCacheLookup, MockFqdnCacheLookup, SqliteFqdnCacheLookup,
        };
        use crate::per_sid_orchestrator::{ActiveRulesSnapshot, RoutePolicySource, RulesProvider};
        use nrr_domain::canonical::{
            CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
        };
        use nrr_domain::decision_lookup::FreshnessThresholds;
        use nrr_domain::{RuleAction, RuleId};
        use nrr_storage::dto::ResolutionEntry;
        use nrr_storage::migration::SqliteMigrationRunner;
        use nrr_storage::repository::{CacheRepository, MigrationRunner};
        use nrr_storage::resolution_source::StorageResolutionSource;
        use nrr_storage::store::SqliteCacheStore;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        use std::time::SystemTime;

        let runner = SqliteMigrationRunner::for_cache_db(
            rusqlite::Connection::open_in_memory().expect("cache"),
        );
        runner.run_pending_migrations().expect("migrate");
        let thresholds = FreshnessThresholds::default_production();
        let store = SqliteCacheStore::new(runner.into_connection(), thresholds.clone());
        for (sid, address) in [
            (
                "S-1-5-21-1",
                IpAddr::V6(Ipv6Addr::from(u128::from(PUBLIC_V6) + 1)),
            ),
            ("S-1-5-21-2", "2001:db8:2::1".parse().expect("address")),
        ] {
            store
                .upsert_resolution_for(
                    sid,
                    ResolutionEntry {
                        canonical_hostname: "same.example".into(),
                        raw_hostname_sample: None,
                        resolved_ips: vec![address],
                        ttl_seconds: Some(300),
                        source: StorageResolutionSource::Dns,
                        resolved_at: SystemTime::now(),
                        active_revision_id: None,
                    },
                )
                .expect("store");
        }
        let cache: Arc<Mutex<dyn CacheRepository + Send>> = Arc::new(Mutex::new(store));
        let lookup = SqliteFqdnCacheLookup::new(cache, thresholds).with_principal_cache();
        let rules = ActiveRulesSnapshot {
            rule_book: CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(vec![]),
                secondary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                    id: RuleId("host".into()),
                    enabled: true,
                    address_match: Some(CanonicalAddressMatch::ExactFqdn("same.example".into())),
                    app_match: None,
                    comment: String::new(),
                    action: RuleAction::Route,
                    origin: None,
                }]),
            },
        };
        struct LiveRules {
            calls: Arc<AtomicUsize>,
            rules: ActiveRulesSnapshot,
        }
        impl RulesProvider for LiveRules {
            fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Some(self.rules.clone())
            }
        }
        struct NoPolicy;
        impl RoutePolicySource for NoPolicy {
            fn load_for_sid(&self, _: &str) -> Option<PerSidPolicySnapshot> {
                None
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let live_dns = MockFqdnCacheLookup::new();
        live_dns.set_addresses(
            "same.example",
            vec!["2001:db8:2::1".parse().expect("address")],
        );
        let live = PolicyLocalNetworkSource::new(
            Arc::new(nrr_platform_api::MockWindowsApi::new()),
            Arc::new(nrr_platform_api::adapters::MockAdapterEventSource::new()),
            Arc::new(NoPolicy),
            Arc::new(LiveRules {
                calls: Arc::clone(&calls),
                rules: rules.clone(),
            }),
            Arc::new(live_dns),
            Arc::new(|_| Default::default()),
        );
        let block = IpBlock::new(IpAddr::V6(PUBLIC_V6), 64).expect("block");
        for (sid, names_rule) in [("S-1-5-21-1", true), ("S-1-5-21-2", false)] {
            let snapshot = lookup
                .snapshot_for_principal(sid)
                .expect("read")
                .expect("scoped");
            let result = public_v6_for_rules(
                &home_routes(),
                2,
                &[(block, true)],
                false,
                false,
                &rules,
                &snapshot,
            );
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].names_rule, names_rule);
            assert_eq!(result[0].allowed, !names_rule);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "explicit reads stay isolated"
        );
        assert!(!live.names_rule("S-1-5-21-1")(block), "live DNS differs");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn candidates_name_the_main_link() {
        let adapters = [link(2, "eth0")];
        let listed = candidates(&home_routes(), &adapters, 2, Vec::new());
        assert_eq!(listed.adapter, "eth0");
    }

    #[test]
    fn stored_answers_add_what_was_typed_and_remove_what_was_refused() {
        let adapters = [link(2, "eth0")];
        let mut out = vec![(Ipv4Addr::new(192, 168, 1, 0), 24)];
        let policy = LocalNetworkPolicy {
            allowed: vec![Ipv4Network::parse("10.9.0.0/16").expect("net")],
            refused: vec![Ipv4Network::parse("192.168.1.0/24").expect("net")],
            ..Default::default()
        };
        apply_stored_answers(&policy, &home_routes(), &adapters, &mut out);
        assert_eq!(out, vec![(Ipv4Addr::new(10, 9, 0, 0), 16)]);
    }

    #[test]
    fn a_refused_prefix_removes_only_its_addresses_from_a_broader_permit() {
        let mut out = vec![(Ipv4Addr::new(192, 168, 0, 0), 16)];
        let policy = LocalNetworkPolicy {
            refused: vec![Ipv4Network::parse("192.168.1.0/24").expect("refusal")],
            ..Default::default()
        };
        apply_stored_answers(&policy, &[], &[], &mut out);
        let covers = |ip| {
            out.iter().any(|&(net, prefix)| {
                Ipv4Network::new(net, prefix).is_some_and(|network| network.contains(ip))
            })
        };
        assert!(!covers(Ipv4Addr::new(192, 168, 1, 55)));
        assert!(covers(Ipv4Addr::new(192, 168, 0, 55)));
        assert!(covers(Ipv4Addr::new(192, 168, 2, 55)));
        assert!(covers(Ipv4Addr::new(192, 168, 255, 55)));
    }

    #[test]
    fn a_broad_refusal_closes_a_narrower_confirmation() {
        let mut out = vec![(Ipv4Addr::new(192, 168, 1, 0), 24)];
        let policy = LocalNetworkPolicy {
            allowed: vec![Ipv4Network::parse("192.168.2.0/24").expect("confirmation")],
            refused: vec![Ipv4Network::parse("192.168.0.0/16").expect("refusal")],
            ..Default::default()
        };
        apply_stored_answers(&policy, &[], &[], &mut out);
        assert!(
            out.is_empty(),
            "a narrow permit cannot reopen a broad refusal"
        );
    }

    #[test]
    fn duplicate_and_nested_answers_produce_one_minimal_network_cover() {
        let broad = (Ipv4Addr::new(10, 0, 0, 0), 8);
        let mut out = vec![broad, (Ipv4Addr::new(10, 0, 0, 0), 9), broad];
        let policy = LocalNetworkPolicy {
            allowed: vec![Ipv4Network::parse("10.0.0.0/8").expect("confirmation")],
            refused: vec![
                Ipv4Network::parse("10.1.0.0/16").expect("refusal"),
                Ipv4Network::parse("10.1.1.0/24").expect("nested refusal"),
                Ipv4Network::parse("10.1.0.0/16").expect("duplicate refusal"),
            ],
            ..Default::default()
        };
        apply_stored_answers(&policy, &[], &[], &mut out);
        assert_eq!(
            out,
            vec![
                (Ipv4Addr::new(10, 0, 0, 0), 16),
                (Ipv4Addr::new(10, 2, 0, 0), 15),
                (Ipv4Addr::new(10, 4, 0, 0), 14),
                (Ipv4Addr::new(10, 8, 0, 0), 13),
                (Ipv4Addr::new(10, 16, 0, 0), 12),
                (Ipv4Addr::new(10, 32, 0, 0), 11),
                (Ipv4Addr::new(10, 64, 0, 0), 10),
                (Ipv4Addr::new(10, 128, 0, 0), 9),
            ],
            "duplicate permits must not multiply WFP filters"
        );
    }

    #[test]
    fn all_ipv4_minus_boundary_hosts_keeps_both_neighbors_without_overflow() {
        let mut out = vec![(Ipv4Addr::UNSPECIFIED, 0)];
        let policy = LocalNetworkPolicy {
            refused: vec![
                Ipv4Network::parse("0.0.0.0/32").expect("first host"),
                Ipv4Network::parse("255.255.255.255/32").expect("last host"),
            ],
            ..Default::default()
        };
        apply_stored_answers(&policy, &[], &[], &mut out);
        let covers = |ip| {
            out.iter().any(|&(net, prefix)| {
                Ipv4Network::new(net, prefix).is_some_and(|network| network.contains(ip))
            })
        };
        assert!(!covers(Ipv4Addr::UNSPECIFIED));
        assert!(covers(Ipv4Addr::new(0, 0, 0, 1)));
        assert!(covers(Ipv4Addr::new(255, 255, 255, 254)));
        assert!(!covers(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn many_host_refusals_keep_adjacent_hosts_once() {
        let broad = (Ipv4Addr::new(10, 1, 0, 0), 16);
        let mut out = vec![broad, broad];
        let policy = LocalNetworkPolicy {
            refused: (0..=255)
                .map(|third| {
                    Ipv4Network::new(Ipv4Addr::new(10, 1, third, 1), 32).expect("host refusal")
                })
                .collect(),
            ..Default::default()
        };
        apply_stored_answers(&policy, &[], &[], &mut out);
        for third in 0..=255 {
            let refused = Ipv4Addr::new(10, 1, third, 1);
            let neighbor = Ipv4Addr::new(10, 1, third, 2);
            let count = |ip| {
                out.iter()
                    .filter(|&&(net, prefix)| {
                        Ipv4Network::new(net, prefix).is_some_and(|network| network.contains(ip))
                    })
                    .count()
            };
            assert_eq!(count(refused), 0, "refused host {refused} reopened");
            assert_eq!(count(neighbor), 1, "neighbor {neighbor} lost or duplicated");
        }
    }

    #[test]
    fn an_answer_about_an_adapter_follows_the_segment_it_holds_now() {
        let adapters = [link(2, "eth0")];
        let mut out = Vec::new();
        let policy = LocalNetworkPolicy {
            adapter_answers: vec![("eth0".to_owned(), true)],
            ..Default::default()
        };
        apply_stored_answers(&policy, &home_routes(), &adapters, &mut out);
        assert_eq!(out, vec![(Ipv4Addr::new(192, 168, 1, 0), 24)]);
    }
}
