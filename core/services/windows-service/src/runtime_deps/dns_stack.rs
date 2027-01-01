//! DNS factories capture the current upstream when the resolver re-arms.

use super::*;

/// Missing inputs keep the resolver unarmed rather than relaxing enforcement.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_dns_resolver_factory(
    settings_conn: Option<&Arc<Mutex<Connection>>>,
    cache_store: Option<&Arc<Mutex<dyn nrr_storage::repository::CacheRepository + Send>>>,
    active_routing_sid: Option<&nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn>,
    route_recompute_hook: Option<&nrr_service_runtime::supervised_runtime::RouteRecomputeHook>,
    forced_recompute_hook: Option<&nrr_service_runtime::supervised_runtime::RouteRecomputeHook>,
    fail_closed_armed: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    fail_closed_armed_for: Option<nrr_service_runtime::dns_stack::PrincipalFlag>,
    served_sids: Option<nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn>,
    fake_assembly: Option<Arc<nrr_service_runtime::fake_ip::FakeIpAssembly>>,
    fake_ip_running: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    fake_ip_secondary_ready: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    egress: Option<Arc<dyn nrr_service_runtime::dns_egress::DnsEgressPolicy>>,
    auto_rules: Option<Arc<nrr_service_runtime::auto_rules::AutoRulesEngine>>,
    signed_in: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    route_coordinator: Option<
        Arc<nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator>,
    >,
    outage_blocks: Option<Arc<nrr_service_runtime::outage_blocks::OutageBlocks>>,
    liveness: Arc<TaskLiveness>,
    paused: Option<Arc<nrr_service_runtime::routing_pause::PausedPrincipals>>,
    dns_compatibility: Option<
        std::sync::Weak<nrr_service_runtime::dns_compatibility::DnsCompatibilityCenter>,
    >,
) -> Option<nrr_service_runtime::dns_resolver_service::DnsResolverFactory> {
    use nrr_platform_windows::dns_redirect::{
        NrptDnsRedirect, PowerShellRunner, TransactedNrptStore, WindowsSearchList,
    };
    use nrr_service_runtime::dns_stack::{DnsStackInputs, DnsStackPlatform};

    let inputs = DnsStackInputs {
        dns_compatibility,
        settings_conn: Arc::clone(settings_conn?),
        cache: Arc::clone(cache_store?),
        active_sid: Arc::clone(active_routing_sid?),
        resolve_fake_ip_by_owner: route_coordinator.is_some()
            && served_sids.is_some()
            && fake_ip_secondary_ready.is_some()
            && fail_closed_armed_for.is_some(),
        served_sids,
        recompute_hook: route_recompute_hook?.clone(),
        forced_recompute_hook: forced_recompute_hook.cloned(),
        fail_closed_armed,
        fail_closed_armed_for,
        fake_assembly,
        fake_ip_running,
        fake_ip_secondary_ready,
        egress,
        auto_rules,
        signed_in,
        route_coordinator,
        first_contact: None,
        first_contact_v6: None,
        outage_blocks,
        liveness: Some(liveness),
        paused,
    };
    let platform = DnsStackPlatform {
        system_dns: cached_system_dns(),
        upstream_pool: upstream_dns_pool(),
        redirect: Arc::new(
            NrptDnsRedirect::new(PowerShellRunner, TransactedNrptStore)
                .with_search_list(Arc::new(WindowsSearchList)),
        ),
        retain_protected_redirect: true,
        listen_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 53)),
        claimed_namespaces: Arc::new(claimed_namespaces),
        network_changes: Arc::new(
            nrr_platform_windows::network_change::WindowsNetworkChangeObserver,
        ),
        // A DHCP lease or a VPN client writes its domain without a link event.
        dns_config_changes: Arc::new(
            nrr_platform_windows::dns_config_change::WindowsDnsConfigChangeObserver,
        ),
    };
    Some(nrr_service_runtime::dns_stack::build_dns_resolver_factory(
        inputs, platform,
    ))
}

/// The Wintun-backed stack factory the
/// [`FakeIpController`] calls to (re)build the TUN + relay on each start.
///
/// It shares `assembly`'s allocator with the DNS answerer (so a fake address
/// resolves back to the hostname that was handed it) and reads real upstream
/// addresses / routes from the SAME FQDN cache + rule book the WFP path uses —
/// no second copy of that policy to drift. Returns `None` if a required input is
/// missing. The closure itself returns `None` when the Wintun driver is
/// unavailable or the adapter fails to open, so an absent/failed driver leaves
/// the feature off (fail-open) rather than erroring.
///
/// [`FakeIpController`]: nrr_service_runtime::fake_ip::FakeIpController
/// Live source-address policy for the fake-IP relay dialer, backed by the SAME
/// route resolution the enforcement layer uses. The relay runs as SYSTEM and is
/// outside the per-user kill-switch scope, so an unbound dial follows the OS
/// default route wherever it points; binding to the role's adapter address (or
/// refusing when the secondary is unresolved) keeps a relayed flow on the link
/// its policy chose. Resolution is cached briefly — it enumerates adapters and
/// logs its findings, and every new flow dials.
pub(super) struct CoordinatorRelaySourceAddrs {
    pub(super) coordinator: Arc<nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator>,
    pub(super) active_sid: nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn,
    pub(super) cache: RelaySourceAddrCache,
    /// The same resolution for the other served users whose flows the relay
    /// carries, by SID.
    pub(super) owner_cache: OwnerSourceAddrCache,
}

type ResolvedSourceIps = (Option<std::net::Ipv4Addr>, Option<std::net::Ipv4Addr>);
type RelaySourceAddrCache = Mutex<Option<(std::time::Instant, ResolvedSourceIps)>>;
pub(super) type OwnerSourceAddrCache =
    Mutex<std::collections::HashMap<String, (std::time::Instant, ResolvedSourceIps)>>;

/// How long one adapter-source resolution serves relay dials before a fresh
/// look at the live adapters. Short enough to track a VPN reconnect promptly,
/// long enough that a burst of new flows costs one resolution.
const RELAY_SOURCE_ADDR_TTL: std::time::Duration = std::time::Duration::from_secs(3);

impl CoordinatorRelaySourceAddrs {
    pub(super) fn current(&self) -> ResolvedSourceIps {
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((resolved_at, ips)) = cache.as_ref() {
            if resolved_at.elapsed() < RELAY_SOURCE_ADDR_TTL {
                return *ips;
            }
        }
        let ips = match (self.active_sid)() {
            Some(sid) => self.coordinator.resolve_egress_source_ips(&sid),
            None => (None, None),
        };
        *cache = Some((std::time::Instant::now(), ips));
        ips
    }

    /// [`Self::current`] for another served user's own links.
    fn current_for(&self, sid: &str) -> ResolvedSourceIps {
        let mut cache = self.owner_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((resolved_at, ips)) = cache.get(sid) {
            if resolved_at.elapsed() < RELAY_SOURCE_ADDR_TTL {
                return *ips;
            }
        }
        // Users sign out; an entry nobody refreshed is dropped, not kept.
        cache.retain(|_, (resolved_at, _)| resolved_at.elapsed() < RELAY_SOURCE_ADDR_TTL);
        let ips = self.coordinator.resolve_egress_source_ips(sid);
        cache.insert(sid.to_owned(), (std::time::Instant::now(), ips));
        ips
    }
}

/// Build the live DNS-egress policy: public resolvers over the secondary link
/// while the toggle is on and the tunnel has a source address, the caller's own
/// captured upstream otherwise; with the toggle off, the additional link's
/// rule hosts (`rule_hosts`) still go through the tunnel. Reads the SAME
/// process flag the route coordinator uses to install the resolver `/32` routes.
pub(super) fn build_dns_egress_policy(
    coordinator: &Arc<nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator>,
    active_sid: nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn,
    rule_hosts: Option<Arc<dyn nrr_service_runtime::dns_resolver::RuleHostOracle>>,
) -> Arc<dyn nrr_service_runtime::dns_egress::DnsEgressPolicy> {
    let coordinator = Arc::clone(coordinator);
    let source = Arc::new(
        nrr_service_runtime::dns_egress::PrincipalSecondarySource::new(
            active_sid,
            Arc::new(move |sid| coordinator.resolve_secondary_dns_source(sid)),
        ),
    );
    let mut policy = nrr_service_runtime::dns_egress::SecondaryPreferredEgress::new(
        nrr_service_runtime::dns_egress::global_dns_via_secondary(),
        source,
    );
    if let Some(oracle) = rule_hosts {
        policy = policy.with_rule_hosts(oracle);
    }
    Arc::new(policy)
}

impl nrr_service_runtime::fake_ip::RelaySourceAddrs for CoordinatorRelaySourceAddrs {
    fn decide(
        &self,
        route: nrr_shared::RouteRole,
        remote: &std::net::SocketAddr,
    ) -> nrr_service_runtime::fake_ip::SourceBindDecision {
        nrr_service_runtime::fake_ip::RelaySourceAddrs::decide_for(self, None, route, remote)
    }

    fn decide_for(
        &self,
        owner: Option<&str>,
        route: nrr_shared::RouteRole,
        remote: &std::net::SocketAddr,
    ) -> nrr_service_runtime::fake_ip::SourceBindDecision {
        use nrr_service_runtime::fake_ip::SourceBindDecision;
        use nrr_shared::RouteRole;
        // Route resolution is IPv4-only today. An IPv6 dial cannot be steered:
        // the primary may ride the default route (that IS the primary's
        // semantics), the secondary must not silently do so.
        if !remote.is_ipv4() {
            return match route {
                RouteRole::Primary => SourceBindDecision::Unbound,
                RouteRole::Secondary => SourceBindDecision::Refuse {
                    reason: "secondary source binding is IPv4-only; an IPv6 dial cannot be steered",
                },
            };
        }
        let (primary, secondary) = match owner {
            Some(sid) => self.current_for(sid),
            None => self.current(),
        };
        match route {
            RouteRole::Primary => primary.map_or(SourceBindDecision::Unbound, |ip| {
                SourceBindDecision::Bind(ip.into())
            }),
            RouteRole::Secondary => secondary.map_or(
                SourceBindDecision::Refuse {
                    reason:
                        "secondary adapter unresolved — dialing would leak via the primary link",
                },
                |ip| SourceBindDecision::Bind(ip.into()),
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_fake_ip_stack_factory(
    assembly: Arc<nrr_service_runtime::fake_ip::FakeIpAssembly>,
    api: &Arc<dyn nrr_platform_api::windows_api::WindowsApiPort>,
    cache_store: Option<&Arc<Mutex<dyn nrr_storage::repository::CacheRepository + Send>>>,
    settings_conn: Option<&Arc<Mutex<Connection>>>,
    active_routing_sid: Option<&nrr_service_runtime::supervised_runtime::ActiveRoutingSidFn>,
    route_coordinator: Option<
        &Arc<nrr_service_runtime::route_coordinator::SecondaryRouteCoordinator>,
    >,
    auto_rules_engine: Option<&Arc<nrr_service_runtime::auto_rules::AutoRulesEngine>>,
    served_principals: nrr_service_runtime::fake_ip::ServedPrincipalsFn,
    liveness: Arc<TaskLiveness>,
    paused: Option<Arc<nrr_service_runtime::routing_pause::PausedPrincipals>>,
    dns_compatibility: Arc<nrr_service_runtime::dns_compatibility::DnsCompatibilityCenter>,
) -> Option<nrr_service_runtime::fake_ip::FakeIpStackFactory> {
    use nrr_platform_api::fake_ip::tun::{TunAdapterConfig, TunAdapterPort};
    use nrr_platform_windows::fake_ip::WintunTunAdapter;
    use nrr_service_runtime::fake_ip::{
        CacheUpstreamResolver, RuleBookRouteSelector, StackWaker, SystemRelayDialer,
    };

    let cache = Arc::clone(cache_store?);
    let api = Arc::clone(api);
    let settings_conn = Arc::clone(settings_conn?);
    let active_sid = Arc::clone(active_routing_sid?);
    let route_coordinator = route_coordinator.map(Arc::clone);
    let auto_rules_engine = auto_rules_engine.map(Arc::clone);
    let factory: nrr_service_runtime::fake_ip::FakeIpStackFactory = Arc::new(move || {
        match fake_ip_pool_preflight(assembly.pool(), api.as_ref()) {
            Ok(()) => {}
            Err(FakeIpPoolPreflightError::Inspect(error)) => {
                tracing::warn!(
                    target: "nrr::fake-ip",
                    msg_key = "svc-dns-fakeip-pool-inspect-failed",
                    error = %error,
                    "fake-IP could not verify that its address pool is free; feature stays off",
                );
                return Err(nrr_service_runtime::fake_ip::FakeIpBuildFailure::PoolInspectFailed);
            }
            Err(FakeIpPoolPreflightError::Collision(collision)) => {
                tracing::warn!(
                    target: "nrr::fake-ip",
                    msg_key = "svc-dns-fakeip-pool-collision",
                    destination = %collision.local.network,
                    prefix_len = collision.local.prefix_len,
                    "fake-IP address pool overlaps a live local subnet; feature stays off",
                );
                return Err(
                    nrr_service_runtime::fake_ip::FakeIpBuildFailure::PoolCollision(collision),
                );
            }
        }
        let adapter = WintunTunAdapter::new();
        if !adapter.is_available() {
            tracing::warn!(
                target: "nrr::fake-ip",
                msg_key = "svc-dns-fakeip-wintun-unavailable",
                "fake-IP requested but the Wintun driver is unavailable; feature stays off (fail-open)",
            );
            return Err(nrr_service_runtime::fake_ip::FakeIpBuildFailure::Unavailable);
        }
        // The config is derived from the SAME pool the assembly uses
        // (`TunAdapterConfig::for_pool`), so the adapter's address range can
        // never disagree with the fake addresses the answerer hands out.
        let config = TunAdapterConfig::for_pool(
            nrr_shared::product_identity::TUN_ADAPTER_NAME,
            assembly.pool(),
        );
        let device = match adapter.open(&config) {
            Ok(device) => device,
            Err(e) => {
                tracing::warn!(
                    target: "nrr::fake-ip",
                    msg_key = "svc-dns-fakeip-tun-open-failed",
                    error = %e,
                    "fake-IP: TUN adapter open failed; asked again shortly (fail-open meanwhile)",
                );
                return Err(nrr_service_runtime::fake_ip::FakeIpBuildFailure::TunOpenFailed);
            }
        };
        // Upstream = the direct-host session map layered over the FQDN
        // cache: one resolver serves both rule-host and direct-host flows.
        let cache_lookup = Arc::new(
            nrr_service_runtime::fqdn_cache_lookup::SqliteFqdnCacheLookup::new(
                Arc::clone(&cache),
                nrr_domain::decision_lookup::FreshnessThresholds::default_production(),
            ),
        );
        let upstream = Arc::new(
            assembly.direct_aware_resolver(Arc::new(CacheUpstreamResolver::new(cache_lookup))),
        );
        let mut routes = RuleBookRouteSelector::new(
            Arc::new(ProductionRulesProvider::new(Arc::clone(&settings_conn))),
            Arc::clone(&active_sid),
        );
        if let Some(paused) = paused.as_ref() {
            routes = routes.with_paused(Arc::clone(paused));
        }
        let routes = Arc::new(routes);
        // Source-bound dialing: without it the SYSTEM relay follows the OS
        // default route (it sits outside the per-user kill-switch scope), so a
        // secondary-bound flow would leak via the primary whenever the tunnel
        // is down. No coordinator → dials stay unbound, which is only sound
        // while no secondary policy exists at all.
        let mut dialer = SystemRelayDialer::new()
            .with_icmp_echo(Arc::new(nrr_platform_windows::icmp_echo::WindowsIcmpEcho));
        match route_coordinator.as_ref() {
            Some(coordinator) => {
                dialer = dialer.with_source_addrs(Arc::new(CoordinatorRelaySourceAddrs {
                    coordinator: Arc::clone(coordinator),
                    active_sid: Arc::clone(&active_sid),
                    cache: Mutex::new(None),
                    owner_cache: Mutex::default(),
                }));
            }
            None => {
                tracing::warn!(
                    target: "nrr::fake-ip",
                    msg_key = "svc-dns-fakeip-no-route-coordinator",
                    "no route coordinator — relay dials are unbound (OS default route decides the egress link)",
                );
            }
        }
        // Dial-time resolution: a rule host whose address nothing has learned
        // yet (a filtering provider answered its DNS with a placeholder, so
        // nothing was cached) used to cost the user a reset. The name is the
        // durable fact, so the dial thread — where a lookup is affordable —
        // finds the address through the same confirmed resolver the rest of the
        // service uses, and writes it to the cache the routes read from.
        let name_policy = Arc::clone(&routes);
        let dns_coordinator = route_coordinator.clone();
        let dns_principals = Arc::clone(&served_principals);
        let hosts = nrr_platform_api::hosts_file::OsHostsFileReader::new();
        let secondary_source: Arc<nrr_service_runtime::dns_egress::PrincipalSourceLookup> =
            Arc::new(move |sid| {
                if !dns_principals()
                    .iter()
                    .any(|served| served.eq_ignore_ascii_case(sid))
                {
                    return None;
                }
                dns_coordinator.as_ref()?.resolve_secondary_dns_source(sid)
            });
        let lookup_source = Arc::clone(&secondary_source);
        let scope = assembly.answerer();
        let primary = route_coordinator.as_ref().map(|coordinator| {
            Arc::new(nrr_service_runtime::fake_ip::OwnerPrimaryDns {
                settings: Arc::clone(&settings_conn),
                routes: Arc::clone(&routes),
                served: Arc::clone(&served_principals),
                coordinator: Arc::clone(coordinator),
                servers: cached_system_dns(),
                tunnel_source: Arc::clone(&secondary_source),
                answerer: assembly.answerer(),
            })
        });
        let names = nrr_service_runtime::fake_ip::ConfirmedNameResolver::new(
            build_hosts_bypass_resolver(
                Some(Arc::clone(&settings_conn)),
                Some(Arc::clone(&served_principals)),
                route_coordinator.as_ref().map(|coord| {
                    build_dns_egress_policy(
                        coord,
                        Arc::clone(&active_sid),
                        Some(nrr_service_runtime::dns_stack::egress_rule_hosts(
                            Arc::clone(&settings_conn),
                            Arc::clone(&active_sid),
                            Some(Arc::clone(&served_principals)),
                            paused.clone(),
                        )),
                    )
                }),
            ),
            Arc::clone(&cache),
        )
        .with_scoped_secondary(
            secondary_source,
            Arc::new(move |hostname, sid| {
                nrr_service_runtime::dns_resolver_ports::resolve_secondary_for_owner(
                    hostname,
                    nrr_platform_api::dns::AddressFamily::Ipv4,
                    sid,
                    Arc::clone(&lookup_source),
                    &hosts,
                )
                .filter(|record| scope.accepts_dial_answer(hostname, &record.addresses))
            }),
        )
        .with_policy_stamp(Arc::new(move || {
            nrr_service_runtime::fake_ip::RouteSelector::policy_stamp(name_policy.as_ref())
        }));
        let names = if let Some(primary) = primary {
            names.with_scoped_primary(Arc::new(move |hostname, sid| primary.lookup(hostname, sid)))
        } else {
            names.with_scoped_primary(Arc::new(|_, _| Some(Vec::new())))
        };
        let dialer = Arc::new(dialer.with_name_resolver(Arc::new(names)));
        // VPN self-heal: notice a VPN client reaching its own server through the
        // relay (an extra hop that hides its real remote), exclude that server
        // from fake-IP, and flush DNS so the client reconnects directly. The
        // owner lookup reads the OS connection table; the exclusion set is the
        // assembly's own, so both answerers honour it.
        // Persist each newly learned exclusion so the NEXT service session
        // pre-seeds it and the VPN's first connect goes direct instead of
        // paying one failed relay round to re-learn it.
        let heal_persist: nrr_service_runtime::fake_ip::HealPersistFn = {
            let conn = Arc::clone(&settings_conn);
            Arc::new(move |hostname: &str| {
                let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                if let Err(e) =
                    nrr_storage::fake_ip_heal_exclusions::FakeIpHealExclusionsRepository::new(
                        &guard,
                    )
                    .upsert(hostname, now)
                {
                    tracing::warn!(
                        target: "nrr::fake-ip",
                        msg_key = "svc-dns-fakeip-selfheal-persist-failed",
                        error = %e,
                        "failed to persist a VPN self-heal exclusion — it will be re-learned next session",
                    );
                }
            })
        };
        let self_heal = Arc::new(nrr_service_runtime::fake_ip::VpnSelfHealObserver::new(
            Arc::new(nrr_platform_windows::flow_owner::WindowsFlowOwnerLookup::new()),
            // A client the user confirmed heals even when its file name carries
            // no VPN keyword; the keyword heuristic stays the fallback.
            nrr_service_runtime::vpn_client_registry::global_confirmed_vpn_clients(),
            assembly.runtime_exclusions(),
            Arc::new(|| {
                use nrr_platform_api::DnsCacheControlPort;
                match nrr_platform_windows::WindowsDnsCacheControl::new().flush_resolver_cache() {
                    Ok(()) => tracing::info!(
                        target: "nrr::fake-ip",
                        msg_key = "svc-dns-fakeip-selfheal-flush-ok",
                        "flushed OS DNS resolver cache after a VPN self-heal exclusion",
                    ),
                    Err(e) => tracing::warn!(
                        target: "nrr::fake-ip",
                        msg_key = "svc-dns-fakeip-selfheal-flush-failed",
                        error = %e,
                        "DNS flush after a VPN self-heal exclusion failed — the client reconnects on its own TTL",
                    ),
                }
            }),
            Some(heal_persist),
            Some(Arc::clone(&liveness)),
        ));
        let activity_observer: Arc<dyn nrr_service_runtime::fake_ip::FlowObserver> =
            match auto_rules_engine.as_ref() {
                Some(engine) => Arc::new(nrr_service_runtime::fake_ip::CompositeFlowObserver::new(
                    vec![
                        self_heal,
                        Arc::new(nrr_service_runtime::fake_ip::FlowActivityObserver::new(
                            Arc::clone(engine),
                            Arc::clone(&active_sid),
                            Some(Arc::clone(&liveness)),
                        )),
                    ],
                )),
                None => self_heal,
            };
        let flow_observer: Arc<dyn nrr_service_runtime::fake_ip::FlowObserver> = match route_coordinator.as_ref() {
            Some(coordinator) => Arc::new(nrr_service_runtime::fake_ip::CompositeFlowObserver::new(vec![
                activity_observer,
                Arc::new(nrr_service_runtime::dns_compatibility::DnsCompatibilityFlowObserver {
                    center: Arc::clone(&dns_compatibility),
                    owners: Arc::new(nrr_platform_windows::flow_owner::WindowsFlowOwnerLookup::new()),
                    routing: Arc::clone(&active_sid),
                    served: Arc::clone(&served_principals),
                    sources: Arc::clone(coordinator) as Arc<dyn nrr_service_runtime::production_auto_rule_probe::EgressSources>,
                }),
            ])),
            None => activity_observer,
        };
        tracing::info!(
            target: "nrr::fake-ip",
            msg_key = "svc-dns-fakeip-stack-up",
            "fake-IP TUN adapter is open with the pool route in place — bringing the userspace stack up",
        );
        // With two or more users served, each flow takes its own owner's rules
        // and links.
        let flow_owners = Arc::new(nrr_service_runtime::fake_ip::ServedFlowOwners::new(
            Arc::new(nrr_platform_windows::flow_owner::WindowsFlowOwnerLookup::new()),
            Arc::clone(&served_principals),
            Arc::clone(&active_sid),
        ));
        Ok(assembly
            .build_stack(device, dialer, upstream, routes, StackWaker::new())
            .with_dial_time_resolution(true)
            // Two things care about a relayed flow: self-heal (is this a
            // VPN client reaching its own server?) and companion discovery
            // (the user is ON this site right now — a fact DNS cannot
            // deliver when the browser answers from its own cache).
            .with_flow_observer(flow_observer)
            .with_flow_owners(flow_owners)
            // Fake-IP instant reset — the same process-wide flag
            // `ProductionServiceStability::set` flips live, so a rebuilt
            // stack (watchdog rebuild, restart after a toggle) always
            // starts on the CURRENT persisted value instead of the
            // constructor default.
            .with_instant_rst(nrr_service_runtime::fake_ip::global_instant_rst_enabled()))
    });
    Some(factory)
}

#[derive(Debug)]
enum FakeIpPoolPreflightError {
    Inspect(nrr_platform_api::error::PlatformError),
    Collision(nrr_platform_api::fake_ip::PoolCollision),
}

fn fake_ip_pool_preflight(
    pool: &nrr_platform_api::fake_ip::FakeIpPoolConfig,
    api: &(impl nrr_platform_api::route_table::RouteTablePort + ?Sized),
) -> Result<(), FakeIpPoolPreflightError> {
    let routes = api
        .get_ip_forward_table()
        .map_err(FakeIpPoolPreflightError::Inspect)?;
    let adapters = api
        .get_adapter_infos()
        .map_err(FakeIpPoolPreflightError::Inspect)?;
    let local = nrr_platform_api::fake_ip::pool_collision_candidates(&routes, &adapters);
    match pool.collisions(&local).into_iter().next() {
        Some(collision) => Err(FakeIpPoolPreflightError::Collision(collision)),
        None => Ok(()),
    }
}

/// Build the rule-host resolver used by the seeder and the DNS
/// refresh: the system port decorated with the hosts-bypass direct-UDP path
/// (`HostsBypassDnsResolver`). While any served user's
/// `resolve_hosts_bypass` posture is ON (the default), rule hosts resolve
/// straight against the captured upstream server over a raw socket — so a
/// hosts/adblock `127.0.0.1` pin can no
/// longer starve a rule of its routable public IP. The upstream comes from the
/// shared pool, so this path retires a dead resolver on the same evidence as
/// the others. Missing settings DB / no active user read as the DEFAULT posture
/// (bypass ON).
pub(super) fn build_hosts_bypass_resolver(
    settings_conn: Option<Arc<Mutex<Connection>>>,
    served: Option<nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn>,
    egress: Option<Arc<dyn nrr_service_runtime::dns_egress::DnsEgressPolicy>>,
) -> Arc<dyn nrr_platform_windows::dns::DnsResolverPort> {
    use std::time::Duration;

    let bypass_enabled: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        let (Some(conn), Some(served)) = (settings_conn.as_ref(), served.as_ref()) else {
            return true;
        };
        nrr_service_runtime::hosts_bypass::stored_bypass_wanted_by_any(conn, &served())
    });
    let pool = upstream_dns_pool();
    let upstream: Arc<dyn Fn() -> Option<std::net::SocketAddr> + Send + Sync> =
        Arc::new(move || pool.current_or_select());
    // `DnsQuery_W` answers when the OS is done with it; on the datapath the
    // caller cannot wait that long, so the system fallback gets a budget.
    let mut resolver = nrr_service_runtime::dns_resolver_ports::HostsBypassDnsResolver::new(
        Arc::new(nrr_platform_api::dns_budget::BudgetedDnsResolver::new(
            Arc::new(WindowsDnsResolver::new()),
        )),
        bypass_enabled,
        upstream,
        Duration::from_millis(1500),
    )
    .with_hosts(Arc::new(
        nrr_platform_api::hosts_file::OsHostsFileReader::new(),
    ));
    if let Some(policy) = egress.clone() {
        resolver = resolver.with_egress(policy);
    }
    // Same second-source confirmation the intercept path uses. These two
    // callers fill the FQDN cache the relay dials from, so a placeholder taken
    // at face value here is a rule that quietly points at nowhere — and the
    // hosts-bypass path cannot spot one, because a provider answering for names
    // it filters answers a raw socket just as readily.
    let mut confirmed =
        nrr_service_runtime::dns_resolver_ports::PoisonFallbackUpstreamResolver::new(Arc::new(
            nrr_service_runtime::dns_resolver_ports::PortUpstreamResolver::new(Arc::new(resolver)),
        ))
        .with_recent_addresses(
            nrr_service_runtime::recent_rule_addresses::global_recent_rule_addresses(),
        );
    if let Some(policy) = egress {
        confirmed = confirmed.with_egress(policy);
    }
    Arc::new(
        nrr_service_runtime::dns_resolver_ports::UpstreamResolverPort::new(Arc::new(confirmed)),
    )
}

/// The machine's DNS servers, enumerated once per network or DNS settings
/// change (a DHCP lease, a VPN client's own domain). One enumeration costs a
/// PowerShell run, so every reader — the resolver, the upstream pool — shares
/// this one list instead of asking the OS on a query's path.
pub(super) fn cached_system_dns() -> Arc<dyn nrr_platform_api::dns::SystemDnsServersPort> {
    static SERVERS: std::sync::OnceLock<Arc<dyn nrr_platform_api::dns::SystemDnsServersPort>> =
        std::sync::OnceLock::new();
    Arc::clone(SERVERS.get_or_init(|| {
        nrr_service_runtime::dns_stack::cached_system_dns(
            Arc::new(nrr_platform_windows::dns_redirect::WindowsSystemDnsServers),
            &nrr_platform_windows::network_change::WindowsNetworkChangeObserver,
            &nrr_platform_windows::dns_config_change::WindowsDnsConfigChangeObserver,
        )
    }))
}

/// The process-wide upstream-DNS choice.
///
/// One pool, not one per resolver instance: it must outlive resolver restarts
/// (a mode toggle rebuilds the resolver) and it is what the adapter hook pokes
/// on a network change, long before any resolver exists.
pub(super) fn upstream_dns_pool() -> Arc<nrr_service_runtime::dns_upstream::UpstreamDnsPool> {
    use nrr_service_runtime::dns_upstream::{UdpUpstreamProbe, UpstreamDnsPool};
    static POOL: std::sync::OnceLock<Arc<UpstreamDnsPool>> = std::sync::OnceLock::new();
    Arc::clone(POOL.get_or_init(|| {
        Arc::new(UpstreamDnsPool::new(
            cached_system_dns(),
            Arc::new(UdpUpstreamProbe::default()),
        ))
    }))
}

/// The namespaces the connections in use claim, read fresh on every call, with
/// the kind of link behind each; our own links aside, as the route coordinator
/// last named them. The neutral stack decides which ones the redirect honours.
fn claimed_namespaces() -> Vec<nrr_platform_api::dns_scope::ClaimedNamespace> {
    let ours = nrr_service_runtime::foreign_tunnels::global_foreign_tunnels().own_links();
    nrr_platform_windows::dns_scope::live_claims(&ours)
}

#[cfg(test)]
mod pool_preflight_tests {
    use super::*;
    use nrr_platform_api::adapters::{AdapterInfo, IfOperStatus, InterfaceType};
    use nrr_platform_api::enforcement::RouteTableRef;
    use nrr_platform_api::fake_ip::FakeIpPoolConfig;
    use nrr_platform_api::types::RouteEntry;
    use nrr_platform_api::windows_api::MockWindowsApi;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn an_occupied_part_of_the_fake_pool_refuses_activation() {
        let api = MockWindowsApi::new();
        api.set_adapter_infos(vec![AdapterInfo {
            index: 7,
            adapter_name: "{foreign}".to_owned(),
            description: "Corporate adapter".to_owned(),
            friendly_name: "Corporate".to_owned(),
            mac: None,
            interface_type: InterfaceType::Ethernet,
            oper_status: IfOperStatus::Up,
            ipv4_addresses: vec![Ipv4Addr::new(198, 18, 5, 1)],
            ipv6_addresses: Vec::new(),
            gateways: Vec::new(),
        }]);
        api.set_route_table(vec![RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(198, 18, 5, 0)),
            prefix_length: 24,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            interface_index: 7,
            metric: 0,
            is_ours: false,
            table: RouteTableRef::Main,
        }]);

        assert!(matches!(
            fake_ip_pool_preflight(&FakeIpPoolConfig::default(), &api),
            Err(FakeIpPoolPreflightError::Collision(collision))
                if collision.local.network == IpAddr::V4(Ipv4Addr::new(198, 18, 5, 0))
                    && collision.local.prefix_len == 24
        ));
    }
}
