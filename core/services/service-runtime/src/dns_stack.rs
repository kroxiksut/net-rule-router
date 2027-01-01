//! Assembly of the local DNS resolver: the listener, its upstream chain and the
//! gates around it, wired to whatever the OS supplies for the four things that
//! differ per platform — see [`DnsStackPlatform`].
//!
//! A factory rather than a value because the resolver re-arms: it is rebuilt on
//! every start so it captures the upstream that is current after a network
//! change.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nrr_platform_api::dns::SystemDnsServersPort;
use nrr_platform_api::dns_config_change::DnsConfigChangeObserver;
use nrr_platform_api::dns_redirect::SystemDnsRedirectPort;
use nrr_platform_api::dns_servers_cache::NetworkChangeCachedDnsServers;
use nrr_platform_api::network_change::{NetworkChangeObserver, NetworkChangeSubscription};
use rusqlite::Connection;

use crate::dns_resolver_service::{
    ArmRefusal, DnsResolverFactory, DnsResolverService, NamespaceRecheck,
    CLAIMS_SAFETY_RECHECK_INTERVAL,
};
use crate::dns_upstream::UpstreamDnsPool;
use crate::production_rules_provider::ProductionRulesProvider;

type Flag = Arc<dyn Fn() -> bool + Send + Sync>;

/// A posture read for one user (stored principal form).
pub type PrincipalFlag = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What the OS supplies. Everything else about the resolver is the same on
/// every platform.
#[derive(Clone)]
pub struct DnsStackPlatform {
    /// The machine's own resolvers, read before the redirect takes them over.
    /// Read on the answer path: pass it through [`cached_system_dns`].
    pub system_dns: Arc<dyn SystemDnsServersPort>,
    /// The shared upstream choice; outlives resolver restarts.
    pub upstream_pool: Arc<UpstreamDnsPool>,
    /// Points the OS at the listener and takes it back.
    pub redirect: Arc<dyn SystemDnsRedirectPort>,
    /// Whether this platform must keep a live redirect for protected DNS
    /// when the ordinary upstream pool goes dark.
    pub retain_protected_redirect: bool,
    /// Where the listener binds — the address the redirect points the OS at.
    pub listen_addr: SocketAddr,
    /// Namespaces other connections claim, with the kind of link that
    /// claims each, read fresh on every call. Called on the arm, on a change
    /// the two feeds below report and once per safety interval — never per
    /// query. Which of them the redirect honours is decided here, not by the
    /// OS: see [`crate::local_dns_namespaces`].
    pub claimed_namespaces: crate::local_dns_namespaces::ClaimsFn,
    /// Link and route changes.
    pub network_changes: Arc<dyn NetworkChangeObserver>,
    /// DNS settings changes that move no link or route.
    pub dns_config_changes: Arc<dyn DnsConfigChangeObserver>,
}

/// The product-side inputs. Every optional one, when absent, leaves the
/// behaviour it would add off.
#[derive(Clone)]
pub struct DnsStackInputs {
    pub dns_compatibility:
        Option<std::sync::Weak<crate::dns_compatibility::DnsCompatibilityCenter>>,
    pub settings_conn: Arc<Mutex<Connection>>,
    pub cache: Arc<Mutex<dyn nrr_storage::repository::CacheRepository + Send>>,
    pub active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
    /// Every served user, routing user first. Absent answers by the routing
    /// user's book alone.
    pub served_sids: Option<crate::dns_resolver_ports::ResolverPrincipalsFn>,
    pub recompute_hook: crate::supervised_runtime::RouteRecomputeHook,
    /// The run for a reconcile whose fact no pass input sees (a new
    /// exemption): never judged unchanged. Absent, such a request uses
    /// `recompute_hook`.
    pub forced_recompute_hook: Option<crate::supervised_runtime::RouteRecomputeHook>,
    /// "Is the guard blocking an unresolved additional link?" Absent keeps the
    /// fail-open on a missed deadline.
    pub fail_closed_armed: Option<Flag>,
    /// The same posture per user. With it a rule host is withheld only while
    /// the guard of a user whose rule names it holds.
    pub fail_closed_armed_for: Option<PrincipalFlag>,
    pub fake_assembly: Option<Arc<crate::fake_ip::FakeIpAssembly>>,
    pub fake_ip_running: Option<Flag>,
    /// "Can the relay carry a scope host right now?"
    pub fake_ip_secondary_ready: Option<Flag>,
    pub resolve_fake_ip_by_owner: bool,
    pub egress: Option<Arc<dyn crate::dns_egress::DnsEgressPolicy>>,
    pub auto_rules: Option<Arc<crate::auto_rules::AutoRulesEngine>>,
    /// "Is anyone signed in?" Absent leaves the arm ungated (test profiles).
    pub signed_in: Option<Flag>,
    /// Routes a rule host's never-seen addresses before its answer goes out.
    pub route_coordinator: Option<Arc<crate::route_coordinator::SecondaryRouteCoordinator>>,
    /// The same, for a platform without the coordinator; the coordinator wins
    /// where both are given.
    pub first_contact: Option<crate::dns_resolver_ports::FirstContactFn>,
    /// [`Self::first_contact`] for an AAAA answer.
    pub first_contact_v6: Option<crate::dns_resolver_ports::FirstContactV6Fn>,
    /// Where a rule host that got no address during an outage is listed.
    pub outage_blocks: Option<Arc<crate::outage_blocks::OutageBlocks>>,
    /// Where the resolver's threads report their liveness.
    pub liveness: Option<Arc<crate::task_liveness::TaskLiveness>>,
    /// Who paused their routing: their rule hosts resolve as ordinary names.
    pub paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
}

/// Which names an additional-link rule names, for the egress policy: the
/// remembered books, so a query costs no store read.
pub fn egress_rule_hosts(
    settings_conn: Arc<Mutex<Connection>>,
    active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
    served: Option<crate::dns_resolver_ports::ResolverPrincipalsFn>,
    paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
) -> Arc<dyn crate::dns_resolver::RuleHostOracle> {
    egress_rule_hosts_with_activation(settings_conn, active_sid, served, paused, None)
}

/// The service's system resolver can use one applied policy for all of
/// its subjects. A worker without the corresponding activation authority
/// keeps the independent-user rules.
pub fn egress_rule_hosts_with_activation(
    settings_conn: Arc<Mutex<Connection>>,
    active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
    served: Option<crate::dns_resolver_ports::ResolverPrincipalsFn>,
    paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
    activation: Option<&crate::activation_coordinator::ActivationCoordinator>,
) -> Arc<dyn crate::dns_resolver::RuleHostOracle> {
    let authority = activation.and_then(|c| c.managed_dns_for(&settings_conn));
    let mut oracle = crate::dns_resolver_ports::ActiveRuleHostOracle::new(
        Arc::new(ProductionRulesProvider::new(settings_conn)),
        active_sid,
    );
    if let Some(served) = served {
        oracle = oracle.with_served(served);
    }
    if let Some(paused) = paused {
        oracle = oracle.with_paused(paused);
    }
    if let Some(authority) = authority {
        oracle = oracle.with_managed_dns(authority);
    }
    Arc::new(oracle)
}

/// The egress policy where no route coordinator names the tunnel's address:
/// the routing user's bound additional link, from `links`.
pub fn stored_binding_egress_policy(
    settings_conn: Arc<Mutex<Connection>>,
    active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
    served: Option<crate::dns_resolver_ports::ResolverPrincipalsFn>,
    paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
    links: Arc<dyn crate::production_auto_rule_probe::EgressSources>,
) -> Arc<dyn crate::dns_egress::DnsEgressPolicy> {
    stored_binding_egress_policy_with_activation(
        settings_conn,
        active_sid,
        served,
        paused,
        links,
        None,
    )
}

/// Wire the activation authority only for the corresponding service database.
pub fn stored_binding_egress_policy_with_activation(
    settings_conn: Arc<Mutex<Connection>>,
    active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
    served: Option<crate::dns_resolver_ports::ResolverPrincipalsFn>,
    paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
    links: Arc<dyn crate::production_auto_rule_probe::EgressSources>,
    activation: Option<&crate::activation_coordinator::ActivationCoordinator>,
) -> Arc<dyn crate::dns_egress::DnsEgressPolicy> {
    let rule_hosts = egress_rule_hosts_with_activation(
        settings_conn,
        Arc::clone(&active_sid),
        served,
        paused,
        activation,
    );
    let source = crate::dns_egress::PrincipalSecondarySource::new(
        active_sid,
        Arc::new(move |sid| links.secondary_dns_source(sid)),
    );
    Arc::new(
        crate::dns_egress::SecondaryPreferredEgress::new(
            crate::dns_egress::global_dns_via_secondary(),
            Arc::new(source),
        )
        .with_rule_hosts(rule_hosts),
    )
}

/// The factory the [`DnsResolverController`] calls on each start. The
/// enforcement-mode gate lives in the controller: the factory always tries to
/// build when asked.
///
/// [`DnsResolverController`]: crate::dns_resolver_service::DnsResolverController
pub fn build_dns_resolver_factory(
    inputs: DnsStackInputs,
    platform: DnsStackPlatform,
) -> DnsResolverFactory {
    let _ = configured_dns_servers().set(Arc::clone(&platform.system_dns));
    let watch = watch_dns_changes(
        platform.network_changes.as_ref(),
        platform.dns_config_changes.as_ref(),
        namespace_recheck(),
    );
    let fed = watch.is_some();
    let sockets_closed_on_change = close_upstream_sockets_on_change(
        platform.network_changes.as_ref(),
        &platform.upstream_pool,
        inputs.dns_compatibility.clone(),
    );
    // Only a foreign tunnel's claim is honoured by itself; the main link's is
    // offered, the administrator's list is left to the main link's resolvers,
    // and a rule host under either stays with the listener.
    let namespaces = Arc::new(crate::local_dns_namespaces::NamespacePolicy::new(
        Arc::clone(&platform.claimed_namespaces),
        crate::local_dns_suffixes::global_local_dns_suffixes(),
        Arc::clone(&platform.system_dns),
        Arc::clone(&platform.redirect),
        platform.listen_addr,
        Arc::new(ProductionRulesProvider::new(Arc::clone(
            &inputs.settings_conn,
        ))),
        Arc::clone(&inputs.settings_conn),
    ));
    let exemptions: crate::dns_resolver_service::DnsNamespaceExemptionsFn =
        Arc::new(move || namespaces.exemptions());
    Arc::new(move || {
        // Subscribed for as long as a resolver can be built on it.
        let _subscribed = (&watch, &sockets_closed_on_change);
        build_dns_resolver_instance(&inputs, &platform, fed, Arc::clone(&exemptions))
    })
}

/// The machine's configured DNS servers, as the DNS stack reads them. Filled
/// once the stack is built; the enforcement pass reads it rather than
/// enumerating the machine a second time.
pub fn configured_dns_servers() -> &'static std::sync::OnceLock<Arc<dyn SystemDnsServersPort>> {
    static SERVERS: std::sync::OnceLock<Arc<dyn SystemDnsServersPort>> = std::sync::OnceLock::new();
    &SERVERS
}

/// The configured DNS servers, both families, if the list is at hand within a
/// few milliseconds; empty otherwise — the enforcement pass never waits on the
/// OS. A network whose only resolvers are IPv6 needs them here as much as an
/// IPv4 one needs its own.
pub fn configured_dns_servers_now() -> Vec<std::net::IpAddr> {
    const BUDGET: Duration = Duration::from_millis(20);
    configured_dns_servers()
        .get()
        .map(|servers| {
            let mut all: Vec<std::net::IpAddr> = servers
                .upstream_candidates_v4_within(BUDGET)
                .into_iter()
                .map(|candidate| std::net::IpAddr::V4(candidate.server))
                .collect();
            all.extend(
                servers
                    .upstream_candidates_v6_within(BUDGET)
                    .into_iter()
                    .map(|candidate| candidate.server),
            );
            all
        })
        .unwrap_or_default()
}

/// One process-wide fact — "what the DNS guard reads may have changed" —
/// shared by the change feeds, the settings writer and the guard that acts on
/// it. A static because they are built on paths that never meet.
pub fn namespace_recheck() -> &'static NamespaceRecheck {
    static FLAG: std::sync::OnceLock<NamespaceRecheck> = std::sync::OnceLock::new();
    FLAG.get_or_init(|| Arc::new(std::sync::atomic::AtomicBool::new(false)))
}

/// The subscriptions that raise the recheck flag; dropping it ends them.
pub(crate) struct DnsChangeWatch {
    _network: NetworkChangeSubscription,
    _dns_config: NetworkChangeSubscription,
}

/// Raise `flag` on every link, route or DNS settings change. `None` when
/// either feed cannot be subscribed: the guard then reads on every tick, as it
/// must with nothing to say what changed.
pub(crate) fn watch_dns_changes(
    network: &dyn NetworkChangeObserver,
    dns_config: &dyn DnsConfigChangeObserver,
    flag: &NamespaceRecheck,
) -> Option<DnsChangeWatch> {
    let raise =
        |flag: &NamespaceRecheck| -> nrr_platform_api::network_change::NetworkChangeCallback {
            let flag = Arc::clone(flag);
            Arc::new(move || flag.store(true, std::sync::atomic::Ordering::SeqCst))
        };
    let subscribed = network
        .subscribe(raise(flag))
        .and_then(|net| Ok((net, dns_config.subscribe(raise(flag))?)));
    match subscribed {
        Ok((network, dns_config)) => Some(DnsChangeWatch {
            _network: network,
            _dns_config: dns_config,
        }),
        Err(e) => {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-stack-changes-unwatched",
                error = %e,
                "network or DNS settings changes cannot be watched; the local resolver re-reads the connections' DNS domains on every check",
            );
            None
        }
    }
}

/// Foreign topology changes revoke sockets and proofs tied to the old network.
/// A missing feed is reported by [`watch_dns_changes`]; sockets still retire by age.
pub(crate) fn close_upstream_sockets_on_change(
    network: &dyn NetworkChangeObserver,
    pool: &Arc<UpstreamDnsPool>,
    compatibility: Option<std::sync::Weak<crate::dns_compatibility::DnsCompatibilityCenter>>,
) -> Option<NetworkChangeSubscription> {
    let pool = Arc::clone(pool);
    let registration_center = compatibility.clone();
    let close: nrr_platform_api::network_change::NetworkChangeCallback = Arc::new(move || {
        pool.close_idle_sockets();
        if let Some(center) = compatibility.as_ref().and_then(std::sync::Weak::upgrade) {
            center.invalidate_network();
        }
    });
    match network.subscribe_foreign(close) {
        Ok(subscription) => {
            if let Some(center) = registration_center
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
            {
                center.set_network_watch_available(true);
            }
            Some(subscription)
        }
        Err(error) => {
            if let Some(center) = registration_center
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
            {
                center.set_network_watch_available(false);
            }
            tracing::warn!(
                target: "nrr::dns-compatibility",
                error = %error,
                "Network changes cannot be watched; DNS compatibility remains unchecked",
            );
            None
        }
    }
}

/// Adapts the auto-rules engine to the resolver's companion-candidate port.
struct PendingCompanionCandidates(Arc<crate::auto_rules::AutoRulesEngine>);

impl crate::dns_resolver::CompanionCandidateLookup for PendingCompanionCandidates {
    fn is_pending_secondary_companion(&self, hostname: &str) -> bool {
        self.0.covers_pending_secondary_host(hostname)
    }
}

/// Reports a collateral host to the engine under its own name.
struct RescuedCompanions {
    engine: Arc<crate::auto_rules::AutoRulesEngine>,
    active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
}

impl crate::dns_resolver::CompanionRescueObserver for RescuedCompanions {
    fn note_rescued_companion(&self, hostname: &str) {
        let Some(sid) = (self.active_sid)() else {
            return;
        };
        self.engine
            .note_candidate_in_use(&sid, hostname, std::time::SystemTime::now());
    }
}

pub(crate) fn listener_rule_hosts(
    local: Arc<dyn crate::dns_resolver::RuleHostOracle>,
    egress: Option<&dyn crate::dns_egress::DnsEgressPolicy>,
) -> Arc<dyn crate::dns_resolver::RuleHostOracle> {
    egress
        .and_then(|policy| policy.listener_oracle())
        .unwrap_or(local)
}

fn listener_ipv6_plan(
    scope: crate::managed_policy_transition::ManagedDnsScope,
    current: impl FnOnce() -> Option<String>,
    plans: &crate::ipv6_disposition::Ipv6Dispositions,
) -> Option<crate::enforcement_planner::Ipv6Guard> {
    use crate::enforcement_planner::Ipv6Guard;
    use crate::managed_policy_transition::ManagedDnsScope;
    match scope {
        ManagedDnsScope::Independent => {
            current().map_or(Some(Ipv6Guard::Off), |sid| plans.of(&sid))
        }
        ManagedDnsScope::Unavailable => None,
        ManagedDnsScope::Shared(binding) => plans.common_disposition(&binding.users),
    }
}

/// Build ONE resolver instance. `None` when nobody is signed in or no upstream
/// answers a probe: redirecting the OS to a resolver that cannot forward would
/// black-hole every name.
fn build_dns_resolver_instance(
    inputs: &DnsStackInputs,
    platform: &DnsStackPlatform,
    fed: bool,
    exemptions: crate::dns_resolver_service::DnsNamespaceExemptionsFn,
) -> Result<DnsResolverService, ArmRefusal> {
    use crate::dns_listener::DnsInterceptListener;
    use crate::dns_resolver_ports::{
        ActiveRuleHostOracle, CacheFactSink, DirectUdpUpstreamResolver, HookSyncReconciler,
    };

    let active_sid = &inputs.active_sid;
    // With nobody signed in there are no rules to apply, and rewriting
    // machine-wide resolution inside the logon phase costs a frozen screen.
    // The question is "is anyone signed in", not "who do we route for": the
    // latter can be `None` while a user is right there.
    if let Some(signed_in) = inputs.signed_in.as_ref() {
        if !signed_in() {
            tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "dns-stack-modeb-no-signed-in-user",
                "Mode B: no signed-in user yet — staying reactive until sign-in",
            );
            return Err(ArmRefusal::AwaitingSignIn);
        }
    }

    // Settle the upstream BEFORE redirecting: once the OS points at the
    // listener, an upstream that does not answer takes every name with it.
    // The pool refuses a server that is merely configured.
    let upstream_pool = &platform.upstream_pool;
    // The pool limits repeated empty sweeps while allowing recovery on an
    // unchanged network. Never redirect to a server that did not answer.
    let Some(upstream_dns) = upstream_pool.reprobe() else {
        return Err(ArmRefusal::NoUpstream);
    };

    let rules = || {
        Arc::new(ProductionRulesProvider::new(Arc::clone(
            &inputs.settings_conn,
        )))
    };
    let principals = inputs.served_sids.clone().unwrap_or_else(|| {
        crate::dns_resolver_ports::principals_of_routing_user(Arc::clone(active_sid))
    });
    let mut oracle = ActiveRuleHostOracle::new(rules(), Arc::clone(active_sid))
        .with_served(Arc::clone(&principals));
    if let Some(paused) = inputs.paused.as_ref() {
        oracle = oracle.with_paused(Arc::clone(paused));
    }
    if let Some(reader) = inputs
        .egress
        .as_ref()
        .and_then(|policy| policy.listener_oracle())
    {
        oracle = oracle.with_managed_scope_from(reader);
    }
    let oracle = Arc::new(oracle);
    // Rule hosts go straight to the upstream over a raw socket: the system
    // resolver would honour the very redirect installed here and loop back.
    let mut direct_upstream =
        DirectUdpUpstreamResolver::new(upstream_dns, Duration::from_millis(1500), 2)
            .with_upstream_pool(Arc::clone(upstream_pool));
    if let Some(policy) = inputs.egress.clone() {
        direct_upstream = direct_upstream.with_egress(policy);
    }
    // A filtering provider answers rule hosts with a placeholder; an unusable
    // answer is re-asked of the public resolvers.
    let mut poison_fallback =
        crate::dns_resolver_ports::PoisonFallbackUpstreamResolver::new(Arc::new(direct_upstream))
            .with_recent_addresses(crate::recent_rule_addresses::global_recent_rule_addresses());
    if let Some(policy) = inputs.egress.clone() {
        poison_fallback = poison_fallback.with_egress(policy);
    }
    // Last stop before "no such name": the machine's own private resolvers,
    // the only ones that can hold a namespace the internet never heard of.
    let upstream = Arc::new(
        crate::local_namespace_fallback::LocalNamespaceFallbackResolver::new(
            Arc::new(poison_fallback),
            Arc::clone(&platform.system_dns),
            Duration::from_millis(700),
        )
        .already_asked(match upstream_dns.ip() {
            std::net::IpAddr::V4(v4) => vec![v4],
            std::net::IpAddr::V6(_) => Vec::new(),
        }),
    );
    let sink = Arc::new(CacheFactSink::new(Arc::clone(&inputs.cache)));
    let mut reconciler = HookSyncReconciler::new(inputs.recompute_hook.clone())
        .with_liveness(inputs.liveness.clone());
    if let Some(forced) = inputs.forced_recompute_hook.clone() {
        reconciler = reconciler.with_forced_hook(forced);
    }
    let first_contact: Option<crate::dns_resolver_ports::FirstContactFn> =
        match inputs.route_coordinator.clone() {
            Some(coordinator) => {
                let served = Arc::clone(&principals);
                Some(Arc::new(move |addresses: &[std::net::Ipv4Addr]| {
                    let addresses: Vec<std::net::IpAddr> = addresses
                        .iter()
                        .copied()
                        .map(std::net::IpAddr::V4)
                        .collect();
                    route_first_contact_for_each(&coordinator, &served(), &addresses)
                }))
            }
            None => inputs.first_contact.clone(),
        };
    let first_contact_v6: Option<crate::dns_resolver_ports::FirstContactV6Fn> =
        match inputs.route_coordinator.clone() {
            Some(coordinator) => {
                let served = Arc::clone(&principals);
                Some(Arc::new(move |addresses: &[std::net::Ipv6Addr]| {
                    let addresses: Vec<std::net::IpAddr> = addresses
                        .iter()
                        .copied()
                        .map(std::net::IpAddr::V6)
                        .collect();
                    route_first_contact_for_each(&coordinator, &served(), &addresses)
                }))
            }
            None => inputs.first_contact_v6.clone(),
        };
    if let Some(route) = first_contact {
        reconciler = reconciler.with_first_contact(route);
    }
    if let Some(route) = first_contact_v6 {
        reconciler = reconciler.with_first_contact_v6(route);
    }
    let reconciler = Arc::new(reconciler);
    // Replies for non-rule hosts are filtered against the secondary-pinned set,
    // so a shared-CDN host gets addresses that stay on the primary path.
    let secondary_owned = Arc::new(
        crate::dns_resolver_ports::ActiveSecondaryOwnedIps::new(
            rules(),
            Arc::clone(active_sid),
            Arc::new(crate::fqdn_cache_lookup::SqliteFqdnCacheLookup::new(
                Arc::clone(&inputs.cache),
                nrr_domain::decision_lookup::FreshnessThresholds::default_production(),
            )),
        )
        .with_served(Arc::clone(&principals)),
    );
    secondary_owned.prime();

    let private_resolvers = private_resolvers_from(Arc::clone(&platform.system_dns));
    let reader = listener_rule_hosts(oracle.clone(), inputs.egress.as_deref());
    let enforced_view = Arc::new(
        crate::dns_resolver_ports::ActiveSidEnforcedAddresses::new(Arc::clone(active_sid))
            .with_host_owners(Arc::clone(&oracle)),
    );
    let mut listener = DnsInterceptListener::new(
        Arc::clone(&reader),
        upstream,
        sink,
        Arc::clone(&reconciler) as Arc<dyn crate::dns_resolver::SyncReconciler>,
        upstream_dns,
        // Rule-host reconcile budget; it stalls only the querying host's answer.
        Duration::from_millis(900),
        Duration::from_millis(2000),
    )
    .with_system_dns_probe(inputs.dns_compatibility.clone())
    .with_upstream_pool(Arc::clone(upstream_pool))
    .with_direct_answer_steering(secondary_owned)
    // What the machine actually enforces, so the answer gate stops reading the
    // FQDN cache as proof that an address is carried.
    .with_enforced_view(enforced_view.clone());
    listener = listener.with_private_resolvers(private_resolvers);
    if let Some(policy) = inputs.egress.clone() {
        listener = listener.with_managed_source(move |grant| policy.managed_source(grant));
    }
    if let Some(coordinator) = inputs.route_coordinator.clone() {
        listener = listener.with_managed_answer_path(move |grant, addresses, source| {
            coordinator
                .managed_answer_routes_match(&grant.users, addresses, source, |link| {
                    enforced_view.managed_paths_match(grant, addresses, link)
                })
                .is_some()
        });
    }
    let suffixes = crate::short_name_suffixes::global_user_short_name_suffixes();
    {
        let conn = inputs
            .settings_conn
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Err(e) = suffixes.reload(&conn) {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-stack-short-name-suffixes-unread",
                error = %e,
                "the short-name domains could not be read; the ones read before stay in use",
            );
        }
        if let Err(e) = crate::local_dns_suffixes::global_local_dns_suffixes().reload(&conn) {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-stack-local-suffixes-unread",
                error = %e,
                "the home-network suffix list could not be read; the one read before stays in use",
            );
        }
    }
    let user_suffix = short_name_suffix(suffixes, Arc::clone(&principals));
    listener = listener.with_short_name_suffix(Arc::clone(&user_suffix));
    listener = listener.with_ipv6_disposition({
        let sid = Arc::clone(active_sid);
        Arc::new(move || {
            listener_ipv6_plan(
                reader.managed_dns_scope(),
                || sid(),
                &crate::ipv6_disposition::global_ipv6_dispositions(),
            )
        })
    });
    if let Some(coordinator) = inputs.route_coordinator.clone() {
        let oracle = Arc::clone(&oracle);
        listener = listener.with_secondary_ipv4_ready(move |hostname| {
            let owners = oracle.owners_of(hostname);
            !owners.is_empty()
                && owners
                    .iter()
                    .all(|sid| coordinator.resolve_secondary_dns_source(sid).is_some())
        });
    } else if let Some(egress) = inputs.egress.clone() {
        // Linux uses the stored binding policy instead of the route coordinator.
        listener = listener.with_secondary_ipv4_ready(move |hostname| {
            matches!(
                egress.decide_for(hostname, 0),
                crate::dns_egress::NamedDnsEgress::Secondary(egress)
                    if egress.bind.is_some_and(|address| address.is_ipv4())
                        && egress.interface_index.is_some()
            )
        });
    }
    // Withhold a rule-host answer whose enforcement missed its deadline while
    // the guard blocks an unresolved link — handing it over is the leak.
    if let Some(armed_for) = inputs.fail_closed_armed_for.clone() {
        listener = listener.with_leak_guard_posture(Arc::new(
            crate::dns_resolver_ports::HostOwnersLeakGuard::new(
                Arc::clone(&oracle),
                Arc::clone(&principals),
                armed_for,
            ),
        ));
    } else if let Some(armed) = inputs.fail_closed_armed.clone() {
        listener = listener.with_leak_guard_posture(Arc::new(move || armed()));
    }
    // A site that failed before any connection still belongs in the outage
    // list; filed under the principal this resolver answers for.
    if let Some(outages) = inputs.outage_blocks.as_ref() {
        listener = listener.with_unresolved_observer(Arc::new(
            crate::outage_blocks::OutageUnresolvedNames::new(
                Arc::clone(outages),
                Arc::clone(active_sid),
            )
            .with_host_owners({
                let oracle = Arc::clone(&oracle);
                Arc::new(move |hostname: &str| oracle.owners_of(hostname))
            }),
        ));
    }
    // Fake-IP is wired regardless of its toggle: the live `running` gate, not a
    // resolver rebuild, turns it on and off.
    if let Some(assembly) = inputs.fake_assembly.as_ref() {
        let running = inputs
            .fake_ip_running
            .clone()
            .unwrap_or_else(|| Arc::new(|| false) as Flag);
        let scope_gate: Flag = match inputs.fake_ip_secondary_ready.clone() {
            Some(ready) => {
                let running_for_scope = Arc::clone(&running);
                Arc::new(move || running_for_scope() && ready())
            }
            None => Arc::clone(&running),
        };
        let answerer: Arc<dyn crate::dns_resolver::FakeIpAnswerer> =
            Arc::new(crate::dns_resolver::GatedFakeIpAnswerer::new(
                Arc::new(assembly.answerer()),
                scope_gate,
            ));
        listener = listener.with_fake_ip(answerer);
        if inputs.resolve_fake_ip_by_owner {
            listener = listener.with_owner_resolved_fake_ip(Arc::new(
                crate::dns_resolver::GatedFakeIpAnswerer::new(
                    Arc::new(assembly.answerer()),
                    Arc::clone(&running),
                ),
            ));
        }
        // Under "everything" a host no rule names belongs to the tunnel, and
        // waits with it: no virtual address carries it out the main link.
        // Collateral rescue is live whenever the stack is: the collateral
        // egresses the wrong link in every posture.
        listener = listener
            .with_collateral_fake_ip(Arc::new(assembly.direct_answerer(Arc::clone(&running))));
    }
    // …but never for a host parked as a suggestion for the additional route:
    // the rescue would push it onto the primary and break the page.
    if let Some(engine) = inputs.auto_rules.as_ref() {
        listener = listener
            .with_companion_candidates(Arc::new(PendingCompanionCandidates(Arc::clone(engine))));
        listener = listener.with_companion_rescue_observer(Arc::new(RescuedCompanions {
            engine: Arc::clone(engine),
            active_sid: Arc::clone(active_sid),
        }));
    }
    tracing::info!(
        target: "nrr::dns-resolver",
        msg_key = "dns-stack-modeb-armed",
        upstream = %upstream_dns,
        listener = %platform.listen_addr,
        "Mode B armed: the local DNS resolver forwards non-rule queries to an upstream that answered a probe",
    );
    let active_sid = Arc::clone(&inputs.active_sid);
    let served_sids = inputs.served_sids.clone();
    let service = DnsResolverService::new(
        listener,
        Arc::clone(&platform.redirect),
        platform.listen_addr,
    )
    .with_liveness(inputs.liveness.clone())
    .with_local_https_principal(Arc::new(move || {
        let active = active_sid()?;
        let served = served_sids.as_ref()?();
        (served.as_slice() == [active.as_str()]).then_some(active)
    }))
    // A corporate VPN announces its domain and servers; the product stays out
    // of names it has no business answering.
    .with_namespace_exemptions(exemptions)
    // The OS completes a short name before it asks anyone, and the redirect
    // can cost it the suffixes to complete with.
    .with_short_name_suffixes(Arc::new(move || user_suffix().into_iter().collect()));
    let service = if platform.retain_protected_redirect {
        service.with_protected_dns(Arc::new(move || oracle.protected_dns_may_exist()))
    } else {
        service
    };
    // A VPN connecting mid-session claims its namespace the moment its link
    // appears, and a quiet machine costs the guard no read at all.
    Ok(if fed {
        service.with_change_feed(
            Arc::clone(namespace_recheck()),
            CLAIMS_SAFETY_RECHECK_INTERVAL,
        )
    } else {
        service
    })
}

/// First-contact routes for each served user: each installs only the
/// addresses its own book routes, so a host one user names reaches only that
/// user's link. Asked per rule-host answer that brings an unrouted address.
fn route_first_contact_for_each(
    coordinator: &crate::route_coordinator::SecondaryRouteCoordinator,
    served: &[String],
    addresses: &[std::net::IpAddr],
) -> usize {
    served
        .iter()
        .map(|sid| coordinator.route_first_contact(sid, addresses))
        .sum()
}

/// The short-name domain of the first served user who named one (a query
/// carries no owner), from the snapshot the settings writer publishes: asked on
/// every unanswered bare label and, on a platform that writes it into the OS
/// search list, whenever the guard reads the claims.
fn short_name_suffix(
    suffixes: &'static crate::short_name_suffixes::UserShortNameSuffixes,
    served: crate::dns_resolver_ports::ResolverPrincipalsFn,
) -> crate::dns_listener::ShortNameSuffixFn {
    Arc::new(move || served().iter().find_map(|sid| suffixes.of(sid)))
}

/// A name one server calls non-existent is re-asked of the machine's private
/// resolvers: a corporate host and a LAN machine stopped resolving once the
/// whole system pointed at us. Asked per NXDOMAIN, so `system_dns` must not
/// enumerate per call — see [`cached_system_dns`].
pub(crate) fn private_resolvers_from(
    system_dns: Arc<dyn SystemDnsServersPort>,
) -> crate::dns_listener::PrivateResolversFn {
    Arc::new(move |budget| {
        system_dns
            .upstream_candidates_v4_within(budget)
            .into_iter()
            .map(|c| c.server)
            .filter(|s| crate::local_namespace_fallback::is_private_resolver(*s))
            .collect()
    })
}

/// `servers`, enumerated once per network change or DNS-configuration change,
/// for [`DnsStackPlatform::system_dns`]. The answer path reads it on every
/// NXDOMAIN and one enumeration can be a child process, so either feed
/// re-reads it in the background and an answer waits for that read only
/// within its own budget. A DHCP-pushed domain or a VPN client's own
/// namespace moves no link or route, which is why the DNS-config feed sits
/// beside the network-change one rather than replacing it. Without the
/// network-change feed a cached list could never refresh, so the port is then
/// used as is; a DNS-config feed that cannot be watched just leaves the
/// network-change-only cache in place.
pub fn cached_system_dns(
    servers: Arc<dyn SystemDnsServersPort>,
    network: &dyn NetworkChangeObserver,
    dns_config: &dyn DnsConfigChangeObserver,
) -> Arc<dyn SystemDnsServersPort> {
    match NetworkChangeCachedDnsServers::new(Arc::clone(&servers), network) {
        Ok(cached) => Arc::new(cached.also_reading_on_dns_config_change(dns_config)),
        Err(e) => {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-stack-servers-uncached",
                error = %e,
                "network changes cannot be watched; every unanswered name re-reads the machine's DNS servers",
            );
            servers
        }
    }
}

/// The persisted enforcement mode. The default on a lock or read failure, like
/// every other boot-time setting read.
pub fn read_enforcement_mode(
    conn: &Arc<Mutex<Connection>>,
) -> nrr_domain::enforcement_mode::EnforcementMode {
    use nrr_storage::service_stability_config::ServiceStabilityConfigRepository;
    let Ok(guard) = conn.lock() else {
        return nrr_domain::enforcement_mode::EnforcementMode::default();
    };
    ServiceStabilityConfigRepository::new(&guard)
        .get_or_default()
        .map(|record| record.enforcement_mode)
        .unwrap_or_default()
}

/// [`read_enforcement_mode`] at call time, so a later reader sees what the
/// settings writer stored since boot. No database: the default, as at boot.
pub fn persisted_enforcement_mode(
    conn: Option<Arc<Mutex<Connection>>>,
) -> crate::supervised_runtime::EnforcementModeSource {
    Arc::new(move || conn.as_ref().map(read_enforcement_mode).unwrap_or_default())
}

/// How long one answer about who is signed in serves DNS queries. A query
/// carries no user, and asking the session manager per query would put a
/// process spawn on every name.
const ROUTING_PRINCIPAL_TTL: Duration = Duration::from_secs(3);

/// Whose rules the resolver applies: the first principal `source` reports.
/// A query reaches the listener with no trace of the user who asked, so on a
/// machine with several users signed in only one rule book can speak for DNS.
pub fn routing_principal_from(
    source: Arc<dyn nrr_platform_api::active_principals::ActivePrincipalSource>,
) -> crate::supervised_runtime::ActiveRoutingSidFn {
    type Cached = Option<(std::time::Instant, Option<String>)>;
    let cache: Arc<Mutex<Cached>> = Arc::new(Mutex::new(None));
    Arc::new(move || {
        let mut cached = cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, principal)) = cached.as_ref() {
            if at.elapsed() < ROUTING_PRINCIPAL_TTL {
                return principal.clone();
            }
        }
        let principal = source
            .active_principals()
            .ok()
            .and_then(|all| all.into_iter().next())
            .map(|p| p.as_stored().to_string());
        *cached = Some((std::time::Instant::now(), principal.clone()));
        principal
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::short_name_suffixes::UserShortNameSuffixes;
    use nrr_storage::migration::{open_connection, SqliteMigrationRunner};
    use nrr_storage::repository::MigrationRunner;
    use nrr_storage::route_bindings::{BindingSource, RouteBindingsRepository, RoutePolicyRecord};

    const SID: &str = "S-1-5-21-0-0-0-1001";

    #[test]
    fn managed_dns_listener_cannot_use_only_the_active_users_ipv6_route() {
        use crate::enforcement_planner::Ipv6Guard::{FiltersAndRoutes, FiltersOnly, Off};
        use crate::managed_policy_transition::{ManagedDnsAuthority, ManagedDnsScope};
        const OTHER: &str = "S-1-5-21-0-0-0-1002";
        let authority = ManagedDnsAuthority::default();
        authority.publish_for_test(SID, &[SID, OTHER]);
        let plans = crate::ipv6_disposition::Ipv6Dispositions::default();
        plans.expect_plans();
        plans.set(SID, FiltersAndRoutes);
        let current = || Some(SID.to_owned());
        let shared = || authority.scope(|| Some(vec![SID.to_owned(), OTHER.to_owned()]));
        assert_eq!(
            listener_ipv6_plan(ManagedDnsScope::Independent, current, &plans),
            Some(FiltersAndRoutes)
        );
        assert_eq!(listener_ipv6_plan(shared(), current, &plans), None);
        for guard in [Off, FiltersOnly] {
            plans.set(OTHER, guard);
            assert_ne!(
                listener_ipv6_plan(shared(), current, &plans),
                Some(FiltersAndRoutes)
            );
        }
        plans.set(OTHER, FiltersAndRoutes);
        assert_eq!(
            listener_ipv6_plan(shared(), || None, &plans),
            Some(FiltersAndRoutes)
        );
        assert_eq!(
            listener_ipv6_plan(ManagedDnsScope::Unavailable, current, &plans),
            None
        );
    }

    fn settings_with(
        completion: bool,
        suffix: &str,
    ) -> (tempfile::TempDir, Arc<Mutex<Connection>>) {
        let dir = tempfile::tempdir().expect("temp dir");
        let runner = SqliteMigrationRunner::for_state_db(
            open_connection(&dir.path().join("state.db")).expect("open"),
        );
        runner.run_pending_migrations().expect("migrate");
        let conn = runner.into_connection();
        let mut policy = RoutePolicyRecord::empty(BindingSource::UserAssigned);
        policy.short_name_completion = completion;
        policy.short_name_suffix = suffix.to_string();
        RouteBindingsRepository::new(&conn)
            .update_for_sid(SID, &policy, 0)
            .expect("write policy");
        (dir, Arc::new(Mutex::new(conn)))
    }

    /// A snapshot of its own, so no other test's writes reach it.
    fn loaded_from(conn: &Arc<Mutex<Connection>>) -> &'static UserShortNameSuffixes {
        let suffixes: &'static UserShortNameSuffixes = Box::leak(Box::default());
        suffixes
            .reload(&conn.lock().expect("settings"))
            .expect("reload");
        suffixes
    }

    fn suffix_for(
        suffixes: &'static UserShortNameSuffixes,
        sid: Option<&'static str>,
    ) -> Option<String> {
        short_name_suffix(
            suffixes,
            Arc::new(move || sid.into_iter().map(str::to_string).collect()),
        )()
    }

    #[test]
    fn a_second_users_short_name_domain_is_used_when_the_first_named_none() {
        let (_dir, conn) = settings_with(true, "corp.example");
        let suffixes = loaded_from(&conn);
        let served = Arc::new(|| vec!["S-OTHER".to_string(), SID.to_string()]);
        assert_eq!(
            short_name_suffix(suffixes, served)().as_deref(),
            Some("corp.example")
        );
    }

    #[test]
    fn the_listener_reads_the_routing_users_short_name_domain() {
        let (_dir, conn) = settings_with(true, "corp.example");
        let suffixes = loaded_from(&conn);
        assert_eq!(
            suffix_for(suffixes, Some(SID)).as_deref(),
            Some("corp.example")
        );
        assert_eq!(
            suffix_for(suffixes, None),
            None,
            "nobody routed, nothing named"
        );

        let (_dir, off) = settings_with(false, "corp.example");
        assert_eq!(
            suffix_for(loaded_from(&off), Some(SID)),
            None,
            "the switch is off"
        );
    }

    #[test]
    fn nothing_published_means_no_short_name_domain() {
        let (_dir, _conn) = settings_with(true, "corp.example");
        let unpublished: &'static UserShortNameSuffixes = Box::leak(Box::default());

        assert_eq!(suffix_for(unpublished, Some(SID)), None);
    }

    /// The answer path never touches the settings database: a row changed
    /// behind the snapshot's back is invisible to any number of answers.
    #[test]
    fn short_name_answers_read_no_settings() {
        let (_dir, conn) = settings_with(true, "corp.example");
        let suffixes = loaded_from(&conn);
        let mut policy = RoutePolicyRecord::empty(BindingSource::UserAssigned);
        policy.short_name_completion = true;
        policy.short_name_suffix = "other.example".to_string();
        RouteBindingsRepository::new(&conn.lock().expect("settings"))
            .update_for_sid(SID, &policy, 1)
            .expect("write behind the snapshot");

        for _ in 0..100 {
            assert_eq!(
                suffix_for(suffixes, Some(SID)).as_deref(),
                Some("corp.example")
            );
        }
    }

    /// Positive control for the one above: the service's own settings write
    /// reaches the very next answer.
    #[test]
    fn a_settings_write_reaches_the_next_short_name_answer() {
        use crate::ipc_handlers::providers::RoutePolicyWriter;
        const WRITER_SID: &str = "S-1-5-21-0-0-0-1077";
        let (_dir, conn) = settings_with(false, "");
        let writer =
            crate::production_handlers_misc::ProductionRoutePolicyWriter::new(Arc::clone(&conn));
        let suffixes = crate::short_name_suffixes::global_user_short_name_suffixes();
        let request = |completion: bool, suffix: &str| {
            serde_json::from_value::<crate::ipc_handlers::payloads::RoutePolicyUpdateRequest>(
                serde_json::json!({
                    "mode": "prefer-primary",
                    "leak-protection": "sites",
                    "doh-lockdown-enabled": false,
                    "kill-switch-strict-shared-ips": false,
                    "binding-source": "user-assigned",
                    "short-name-completion": completion,
                    "short-name-suffix": suffix,
                }),
            )
            .expect("request")
        };
        assert_eq!(suffix_for(suffixes, Some(WRITER_SID)), None);

        writer
            .update_for_sid(WRITER_SID, &request(true, "corp.example"))
            .expect("write");
        assert_eq!(
            suffix_for(suffixes, Some(WRITER_SID)).as_deref(),
            Some("corp.example")
        );

        writer
            .update_for_sid(WRITER_SID, &request(false, "corp.example"))
            .expect("write");
        assert_eq!(suffix_for(suffixes, Some(WRITER_SID)), None);
    }

    struct CountingServers {
        calls: std::sync::atomic::AtomicUsize,
        answer: Vec<nrr_platform_api::dns::UpstreamDnsCandidate>,
    }

    impl CountingServers {
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl SystemDnsServersPort for CountingServers {
        fn upstream_candidates_v4(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsCandidate> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.answer.clone()
        }
    }

    /// Hands the test the callback the OS would call.
    #[derive(Default)]
    struct ManualObserver(Mutex<Option<nrr_platform_api::network_change::NetworkChangeCallback>>);

    impl ManualObserver {
        fn fire(&self) {
            let callback = self.0.lock().expect("observer").clone();
            if let Some(callback) = callback {
                callback();
            }
        }
    }

    impl NetworkChangeObserver for ManualObserver {
        fn subscribe(
            &self,
            on_change: nrr_platform_api::network_change::NetworkChangeCallback,
        ) -> Result<
            nrr_platform_api::network_change::NetworkChangeSubscription,
            nrr_platform_api::error::PlatformError,
        > {
            *self.0.lock().expect("observer") = Some(on_change);
            Ok(nrr_platform_api::network_change::NetworkChangeSubscription::inert())
        }
    }

    impl DnsConfigChangeObserver for ManualObserver {
        fn subscribe(
            &self,
            on_change: nrr_platform_api::network_change::NetworkChangeCallback,
        ) -> Result<
            nrr_platform_api::network_change::NetworkChangeSubscription,
            nrr_platform_api::error::PlatformError,
        > {
            NetworkChangeObserver::subscribe(self, on_change)
        }
    }

    struct Refusing;

    impl DnsConfigChangeObserver for Refusing {
        fn subscribe(
            &self,
            _on_change: nrr_platform_api::network_change::NetworkChangeCallback,
        ) -> Result<
            nrr_platform_api::network_change::NetworkChangeSubscription,
            nrr_platform_api::error::PlatformError,
        > {
            Err(nrr_platform_api::error::PlatformError::NotSupported {
                reason: "no DNS settings notification",
            })
        }
    }

    /// A link change and a DNS settings change each tell the guard to read.
    #[test]
    fn either_feed_raises_the_recheck() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let flag: NamespaceRecheck = Arc::new(AtomicBool::new(false));
        let (network, dns_config) = (ManualObserver::default(), ManualObserver::default());
        let watch = watch_dns_changes(&network, &dns_config, &flag);
        assert!(watch.is_some());
        assert!(!flag.load(Ordering::SeqCst), "nothing happened yet");

        network.fire();
        assert!(flag.swap(false, Ordering::SeqCst), "a link change");
        dns_config.fire();
        assert!(flag.swap(false, Ordering::SeqCst), "a DNS settings change");
    }

    /// A link or route change closes the upstream sockets kept for reuse the
    /// moment the OS reports it. No other caller tells the pool on every OS,
    /// and a socket from the old network costs its query a full timeout.
    #[test]
    fn a_network_change_event_closes_the_idle_upstream_sockets() {
        use crate::dns_upstream_sockets::{UpstreamKey, UpstreamSockets};
        let sockets: &'static UpstreamSockets = Box::leak(Box::new(UpstreamSockets::new()));
        let server: SocketAddr = "127.0.0.1:53".parse().expect("addr");
        let pool = Arc::new(UpstreamDnsPool::fixed(server).with_sockets(sockets));
        let network = ManualObserver::default();
        let watch = close_upstream_sockets_on_change(&network, &pool, None);
        assert!(watch.is_some());
        sockets
            .checkout(UpstreamKey { bind: None, server }, || {
                std::net::UdpSocket::bind("127.0.0.1:0")
            })
            .expect("open")
            .release();
        assert_eq!(sockets.idle_count(), 1);

        network.fire();
        assert_eq!(
            sockets.idle_count(),
            0,
            "a socket from the old network was kept"
        );
    }

    /// With either feed missing nothing could say what changed, so the
    /// resolver is built without a feed and its guard reads on every tick.
    #[test]
    fn a_feed_that_cannot_be_watched_means_no_feed() {
        use std::sync::atomic::AtomicBool;
        let flag: NamespaceRecheck = Arc::new(AtomicBool::new(false));
        assert!(watch_dns_changes(&ManualObserver::default(), &Refusing, &flag).is_none());
    }

    struct NoSuchName;

    impl crate::dns_resolver::UpstreamResolver for NoSuchName {
        fn resolve_within(
            &self,
            _hostname: &str,
            _family: nrr_platform_api::dns::AddressFamily,
            _budget: Duration,
        ) -> Result<crate::dns_resolver::ResolvedAddresses, crate::dns_resolver::ResolveError>
        {
            Err(crate::dns_resolver::ResolveError::NoRecords)
        }
    }

    /// Both answer-path readers of the machine's resolvers — the listener's
    /// private-resolver list and the rule-host fallback — share one
    /// enumeration per network change.
    #[test]
    fn nxdomain_answers_enumerate_the_resolvers_once_per_network_change() {
        let inner = Arc::new(CountingServers {
            calls: Default::default(),
            // Public only: nothing to ask, so the loop measures the reads alone.
            answer: vec![nrr_platform_api::dns::UpstreamDnsCandidate::new(
                Some(2),
                std::net::Ipv4Addr::new(192, 0, 2, 53),
            )],
        });
        let observer = ManualObserver::default();
        let servers = cached_system_dns(Arc::clone(&inner) as _, &observer, &observer);
        let private = private_resolvers_from(Arc::clone(&servers));
        let fallback = crate::local_namespace_fallback::LocalNamespaceFallbackResolver::new(
            Arc::new(NoSuchName),
            servers,
            Duration::from_millis(50),
        );
        let answer_many = || {
            for _ in 0..100 {
                assert!(private(Duration::from_millis(50)).is_empty());
                let nx = crate::dns_resolver::UpstreamResolver::resolve_within(
                    &fallback,
                    "host.corp.example",
                    nrr_platform_api::dns::AddressFamily::Ipv4,
                    Duration::from_millis(50),
                );
                assert!(matches!(
                    nx,
                    Err(crate::dns_resolver::ResolveError::NoRecords)
                ));
            }
        };

        answer_many();
        assert_eq!(inner.calls(), 1, "one warm-up enumeration");

        observer.fire();
        answer_many();
        assert_eq!(inner.calls(), 2, "one more after the network changed");
    }

    /// The same cache also answers to a DNS-configuration change on its own
    /// feed — a DHCP-pushed domain or a VPN client's namespace reaches the
    /// same warm-up worker without a link or route event, and a burst that
    /// touches both feeds together still costs one enumeration.
    #[test]
    fn nxdomain_answers_enumerate_once_per_dns_config_change_and_once_per_burst() {
        let inner = Arc::new(CountingServers {
            calls: Default::default(),
            answer: vec![nrr_platform_api::dns::UpstreamDnsCandidate::new(
                Some(2),
                std::net::Ipv4Addr::new(192, 0, 2, 53),
            )],
        });
        let network = ManualObserver::default();
        let dns_config = ManualObserver::default();
        let servers = cached_system_dns(Arc::clone(&inner) as _, &network, &dns_config);
        let private = private_resolvers_from(Arc::clone(&servers));
        assert!(private(Duration::from_millis(50)).is_empty());
        assert_eq!(inner.calls(), 1, "one warm-up enumeration");

        dns_config.fire();
        assert!(private(Duration::from_secs(2)).is_empty());
        assert_eq!(inner.calls(), 2, "the DNS-config feed alone re-read it");

        for _ in 0..5 {
            network.fire();
            dns_config.fire();
        }
        assert!(private(Duration::from_secs(2)).is_empty());
        assert_eq!(inner.calls(), 3, "a burst on both feeds is one more read");
    }

    /// Counts both families, as the two PowerShell scripts do.
    struct BothFamilies {
        v4: std::sync::atomic::AtomicUsize,
        v6: std::sync::atomic::AtomicUsize,
    }

    impl SystemDnsServersPort for BothFamilies {
        fn upstream_candidates_v4(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsCandidate> {
            self.v4.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            vec![nrr_platform_api::dns::UpstreamDnsCandidate::new(
                Some(2),
                std::net::Ipv4Addr::new(192, 0, 2, 53),
            )]
        }

        fn upstream_candidates_v6(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsServer> {
            self.v6.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Vec::new()
        }
    }

    struct Silent;

    impl crate::dns_upstream::UpstreamProbe for Silent {
        fn responds(&self, _server: std::net::SocketAddr) -> bool {
            false
        }
    }

    /// The upstream pool on the shared cached list: a run of failed forwards,
    /// each of which re-selects, and the network-change refresh read the
    /// machine's servers once between them, never once per failure.
    #[test]
    fn the_upstream_pool_on_the_cached_list_enumerates_once() {
        use std::sync::atomic::Ordering::SeqCst;
        let inner = Arc::new(BothFamilies {
            v4: Default::default(),
            v6: Default::default(),
        });
        let observer = ManualObserver::default();
        let servers = cached_system_dns(Arc::clone(&inner) as _, &observer, &observer);
        let pool = crate::dns_upstream::UpstreamDnsPool::new(servers, Arc::new(Silent));
        for _ in 0..30 {
            pool.note_failure();
            pool.reprobe();
        }
        let _ = pool.note_network_change();
        assert_eq!(inner.v4.load(SeqCst), 1, "IPv4 enumerated per failure");
        assert_eq!(inner.v6.load(SeqCst), 1, "IPv6 enumerated per failure");
    }

    /// Enumerates as slowly as a PowerShell run.
    struct SlowServers {
        calls: std::sync::atomic::AtomicUsize,
        took: Duration,
    }

    impl SystemDnsServersPort for SlowServers {
        fn upstream_candidates_v4(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsCandidate> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.took);
            vec![nrr_platform_api::dns::UpstreamDnsCandidate::new(
                Some(2),
                std::net::Ipv4Addr::new(10, 0, 0, 53),
            )]
        }
    }

    /// NXDOMAIN answers arriving while a change re-reads the resolvers keep to
    /// their own budget and start no enumeration of their own; the next ones
    /// find the list the change read.
    #[test]
    fn nxdomain_answers_during_a_re_read_keep_their_budget() {
        let inner = Arc::new(SlowServers {
            calls: Default::default(),
            took: Duration::from_millis(600),
        });
        let observer = ManualObserver::default();
        let servers = cached_system_dns(Arc::clone(&inner) as _, &observer, &observer);
        let private = private_resolvers_from(servers);
        let calls = || inner.calls.load(std::sync::atomic::Ordering::SeqCst);
        let wanted = vec![std::net::Ipv4Addr::new(10, 0, 0, 53)];
        assert_eq!(private(Duration::from_secs(10)), wanted);

        observer.fire();
        for _ in 0..5 {
            let started = std::time::Instant::now();
            assert!(private(Duration::from_millis(20)).is_empty());
            assert!(started.elapsed() < Duration::from_millis(400));
        }
        assert!(calls() <= 2, "the answers started no enumeration");

        assert_eq!(private(Duration::from_secs(10)), wanted);
        assert_eq!(calls(), 2);
        for _ in 0..50 {
            assert_eq!(private(Duration::ZERO), wanted);
        }
        assert_eq!(calls(), 2);
    }
}
