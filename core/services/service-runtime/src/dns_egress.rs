//! Where the service's own upstream DNS queries go out.
//!
//! By default they leave over the primary link and ask the address captured
//! from the primary connection's DHCP/adapter config — the provider's own
//! resolver. That is fine until the provider answers with a stub or a wrong
//! address for a name it dislikes: every downstream consumer (Mode-B resolver,
//! rule seeder, refresh) then caches a useless answer, and a browser that
//! resolves the name itself gets a different (real) address that no permit
//! covers.
//!
//! With the opt-in DNS-over-secondary setting the queries are instead sent to a
//! well-known public resolver, source-bound to the secondary (tunnel) adapter,
//! so the answers come back over the tunnel and the primary provider never sees
//! or shapes them.
//!
//! ## Availability when the tunnel is down
//!
//! A name assigned to the secondary link stays on that link through an outage
//! and recovery. Other names can use the caller's upstream while the tunnel
//! is down, still connecting or in cooldown.
//!
//! A retry stays in the tunnel, at the next operator: sent to the provider, it
//! let anyone who could delay one tunnel packet put the provider's answer back
//! (a stub address, pinned into the tunnel, ties the user's address to the
//! tunnel's exit). The tunnel is left only once it is judged dead: a run of
//! failed attempts opens the breaker below, and a tunnel with no address (down,
//! a VPN client still bringing it up) is never asked at all.
//!
//! ## The additional link's rule hosts, with the setting off
//!
//! The provider must not shape the answer for a name a rule sends through the
//! tunnel: a stub it hands back is pinned into the tunnel. So with the setting
//! off those names alone go through the tunnel, to [`RULE_HOST_RESOLVER`] — one
//! address ordinary programs almost never ask, so routing it into the tunnel
//! moves nobody else's lookups there. Every other name keeps the provider.
//! [`query_egress`] is the decision; the availability rules above apply to it.
//!
//! ## Selecting the outgoing interface
//!
//! Binding a socket to the tunnel's address alone lets a default route carry
//! that address over another interface. The decision carries the live interface
//! index for the socket as well. The route half — a `/32` via the
//! secondary for each of [`resolvers_via_tunnel`] — is emitted by
//! `route_codegen::dns_via_secondary_routes` and reconciled together with the
//! rule routes. This module owns only the socket-side decision.

use crate::managed_policy_transition::{ManagedDnsBinding, ManagedDnsScope};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Public resolvers used when DNS-over-secondary is on, in preference order.
///
/// Independent operators are queried over authenticated HTTPS. A TUN
/// forwarder can reissue plaintext DNS on another
/// interface even when the original socket is pinned to the correct link.
pub const PUBLIC_DNS_SERVERS: &[Ipv4Addr] = &[
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
];

/// The service authenticates the upstream before disclosing a secondary name.
pub const DNS_PORT: u16 = 443;

/// Never resolve the TLS name through the system resolver.
pub(super) fn tls_name(server: SocketAddr) -> Option<&'static str> {
    if server.port() != DNS_PORT {
        return None;
    }
    match server.ip() {
        IpAddr::V4(ip) => match ip.octets() {
            [149, 112, 112, 112] | [9, 9, 9, 9] => Some("dns.quad9.net"),
            [1, 1, 1, 1] => Some("cloudflare-dns.com"),
            [8, 8, 8, 8] => Some("dns.google"),
            _ => None,
        },
        IpAddr::V6(_) => None,
    }
}

/// Asked about the additional link's rule hosts while "DNS through the tunnel"
/// is off: Quad9's second address, which programs configured for a public
/// resolver almost never use.
pub const RULE_HOST_RESOLVER: Ipv4Addr = Ipv4Addr::new(149, 112, 112, 112);

const RULE_HOST_RESOLVERS: &[Ipv4Addr] = &[RULE_HOST_RESOLVER];

/// Which way one of the service's own queries leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryEgress {
    /// The caller's own upstream on the main link.
    CallerUpstream,
    /// [`PUBLIC_DNS_SERVERS`] through the tunnel.
    PublicResolvers,
    /// [`RULE_HOST_RESOLVER`] through the tunnel.
    RuleHostResolver,
    /// No usable tunnel for a name assigned to the additional link.
    SecondaryUnavailable,
}

/// Where a query goes: `additional_link_rule_host` is whether an enabled rule
/// for the additional link names it, `tunnel_usable` whether the tunnel has an
/// address and is not judged dead.
#[must_use]
pub fn query_egress(
    additional_link_rule_host: bool,
    setting_on: bool,
    tunnel_usable: bool,
) -> QueryEgress {
    match (tunnel_usable, setting_on, additional_link_rule_host) {
        (false, _, true) => QueryEgress::SecondaryUnavailable,
        (false, _, false) => QueryEgress::CallerUpstream,
        (true, true, _) => QueryEgress::PublicResolvers,
        (true, false, true) => QueryEgress::RuleHostResolver,
        (true, false, false) => QueryEgress::CallerUpstream,
    }
}

/// The resolvers whose `/32` rides the tunnel: exactly those [`query_egress`]
/// can send a query to, and only while one can be sent there.
#[must_use]
pub fn resolvers_via_tunnel(
    setting_on: bool,
    additional_link_names_hosts: bool,
) -> &'static [Ipv4Addr] {
    if setting_on {
        PUBLIC_DNS_SERVERS
    } else if additional_link_names_hosts {
        RULE_HOST_RESOLVERS
    } else {
        &[]
    }
}

/// Consecutive tunnel failures before the secondary is skipped for a while.
///
/// Not one: a single timeout is ordinary (a packet lost, an operator rate
/// limiting us), and tripping on it would give up the setting's whole point
/// over noise.
pub const SECONDARY_FAILURE_THRESHOLD: u32 = 3;

/// How long the secondary is skipped once the threshold is reached, before one
/// query is allowed through to see whether the tunnel came back.
///
/// The cost of being wrong in either direction is small and symmetric: too
/// short and a dead tunnel costs one extra timeout per window; too long and a
/// recovered tunnel keeps queries on the primary a little longer.
pub const SECONDARY_COOLDOWN: Duration = Duration::from_secs(15);

/// One resolved decision: which upstream to ask and which local address to
/// leave from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsEgress {
    /// Upstream server to send the query to.
    pub server: SocketAddr,
    /// Local address to bind the socket to before sending, or `None` to let
    /// the routing table pick.
    pub bind: Option<IpAddr>,
    /// Current OS interface of the selected secondary connection.
    pub interface_index: Option<NonZeroU32>,
    /// Whether this attempt requires a socket pinned to the secondary link.
    pub via_secondary: bool,
}

impl DnsEgress {
    /// The unbound, primary-link decision for `server`.
    pub fn primary(server: SocketAddr) -> Self {
        Self {
            server,
            bind: None,
            interface_index: None,
            via_secondary: false,
        }
    }
}

/// A name's routing decision, including a protected name that cannot leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedDnsEgress {
    CallerUpstream,
    Secondary(DnsEgress),
    SecondaryUnavailable,
}

/// A decision and the service principal used to select its secondary source.
/// This is not an attribution of the original system DNS request.
#[derive(Clone, Debug)]
pub struct BoundDnsDecision {
    pub decision: NamedDnsEgress,
    pub owner: Option<String>,
    pub managed: Option<ManagedDnsBinding>,
}

/// Live decision source, consulted per query so a tunnel that comes up or
/// drops mid-session is picked up on the next name — a snapshot taken at
/// resolver-build time would go stale exactly when it matters.
pub trait DnsEgressPolicy: Send + Sync {
    /// The system listener must classify a name with the same live policy
    /// that will authorize its upstream socket. A scoped resolver need not
    /// supply an oracle for machine-wide traffic.
    fn listener_oracle(&self) -> Option<Arc<dyn crate::dns_resolver::RuleHostOracle>> {
        None
    }

    /// Re-read the shared adapter without rotating DNS servers or treating a
    /// routing principal as the original owner of a system request.
    fn managed_source(&self, _grant: &ManagedDnsBinding) -> Option<SecondarySource> {
        None
    }

    /// Where the next query should go, or `None` to keep the caller's own
    /// upstream unbound (feature off, the secondary is unusable right now, or
    /// this attempt is the reserved primary-fallback retry).
    ///
    /// Returning `None` rather than a primary decision is deliberate: the
    /// captured primary upstream belongs to whoever built the resolver — some
    /// callers re-capture it periodically — so a policy carrying its own copy
    /// would answer with a stale address after a network change.
    ///
    /// `attempt` is the zero-based retry counter of ONE query.
    fn decide(&self, attempt: u32) -> Option<DnsEgress>;

    fn decide_bound(&self, hostname: Option<&str>, attempt: u32) -> BoundDnsDecision {
        BoundDnsDecision {
            managed: None,
            decision: match hostname {
                Some(hostname) => self.decide_for(hostname, attempt),
                None => self.decide_unnamed(attempt),
            },
            owner: None,
        }
    }

    /// An unnamed query can still be explicitly refused. Callers must not
    /// interpret that refusal as permission to use their primary upstream.
    fn decide_unnamed(&self, attempt: u32) -> NamedDnsEgress {
        match self.decide(attempt) {
            Some(egress) => NamedDnsEgress::Secondary(egress),
            None => NamedDnsEgress::CallerUpstream,
        }
    }

    /// [`Self::decide`] for a query about `hostname`, for a policy that tells
    /// names apart. The default does not.
    fn decide_for(&self, hostname: &str, attempt: u32) -> NamedDnsEgress {
        match self.decide(attempt) {
            Some(egress) => NamedDnsEgress::Secondary(egress),
            None if self.requires_secondary(hostname) => NamedDnsEgress::SecondaryUnavailable,
            None => NamedDnsEgress::CallerUpstream,
        }
    }

    /// Whether a name is assigned to the additional link even while it is down.
    fn requires_secondary(&self, _hostname: &str) -> bool {
        false
    }

    /// Recheck the selected binding without rotating upstreams or changing
    /// failure counters. Unknown secondary bindings must not be used.
    fn binding_is_current(&self, egress: &DnsEgress) -> bool {
        !egress.via_secondary
    }

    fn bound_binding_is_current(&self, egress: &DnsEgress, _owner: Option<&str>) -> bool {
        self.binding_is_current(egress)
    }

    fn managed_binding_is_current(&self, _egress: &DnsEgress, _grant: &ManagedDnsBinding) -> bool {
        false
    }

    /// Report how an attempt this policy chose actually went.
    ///
    /// Without it the policy is blind: it keeps sending the first attempt of
    /// every query into a tunnel that stopped carrying traffic, and each one
    /// costs a full timeout before the caller falls back. The default does
    /// nothing, so a policy that has no state to keep is unaffected.
    fn note_outcome(&self, _via_secondary: bool, _ok: bool) {}
}

/// Source address and interface from the same resolved secondary adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecondarySource {
    pub address: Ipv4Addr,
    pub interface_index: NonZeroU32,
}

impl SecondarySource {
    pub(crate) fn from_adapter(adapter: &nrr_platform_api::adapters::AdapterInfo) -> Option<Self> {
        if !adapter.oper_status.is_up() {
            return None;
        }
        Some(Self {
            address: adapter
                .ipv4_addresses
                .iter()
                .copied()
                .find(|ip| !ip.is_unspecified())?,
            interface_index: NonZeroU32::new(adapter.index)?,
        })
    }
}

/// Resolves the secondary link's current IPv4 source and interface, or `None` when
/// the link is down / unbound / has no usable address.
///
/// Kept as its own trait (rather than taking the route coordinator directly) so
/// the decision logic stays testable without a live adapter table, and so the
/// non-Windows composition roots can supply their own resolver.
pub trait SecondarySourceAddr: Send + Sync {
    fn current(&self) -> Option<SecondarySource>;

    /// A machine default or active user's source cannot vouch for other users.
    fn common_source(&self, _grant: &ManagedDnsBinding) -> Option<SecondarySource> {
        None
    }

    fn current_for(&self, _sid: &str) -> Option<SecondarySource> {
        self.current()
    }
}

pub type PrincipalSourceLookup = dyn Fn(&str) -> Option<SecondarySource> + Send + Sync;

/// A DNS attempt explicitly assigned to one principal. It never uses the
/// machine's active-user selection or falls back to the primary link.
pub struct ScopedSecondaryEgress {
    sid: String,
    source: Arc<PrincipalSourceLookup>,
    server: Option<SocketAddr>,
}

impl ScopedSecondaryEgress {
    pub fn new(sid: String, source: Arc<PrincipalSourceLookup>) -> Self {
        Self {
            sid,
            source,
            server: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_server(mut self, server: SocketAddr) -> Self {
        self.server = Some(server);
        self
    }

    fn current(&self) -> Option<DnsEgress> {
        if self.sid.is_empty() {
            return None;
        }
        let source = (self.source)(&self.sid)?;
        Some(DnsEgress {
            server: self.server.unwrap_or_else(|| {
                let address = if global_dns_via_secondary().load(Ordering::Relaxed) {
                    PUBLIC_DNS_SERVERS[0]
                } else {
                    RULE_HOST_RESOLVER
                };
                SocketAddr::from((address, DNS_PORT))
            }),
            bind: Some(IpAddr::V4(source.address)),
            interface_index: Some(source.interface_index),
            via_secondary: true,
        })
    }
}

impl DnsEgressPolicy for ScopedSecondaryEgress {
    fn decide(&self, _attempt: u32) -> Option<DnsEgress> {
        self.current()
    }

    fn decide_bound(&self, _hostname: Option<&str>, _attempt: u32) -> BoundDnsDecision {
        match self.current() {
            Some(egress) => BoundDnsDecision {
                managed: None,
                decision: NamedDnsEgress::Secondary(egress),
                owner: Some(self.sid.clone()),
            },
            None => BoundDnsDecision {
                managed: None,
                decision: NamedDnsEgress::SecondaryUnavailable,
                owner: None,
            },
        }
    }

    fn bound_binding_is_current(&self, egress: &DnsEgress, owner: Option<&str>) -> bool {
        owner.is_some_and(|sid| sid.eq_ignore_ascii_case(&self.sid))
            && self.current().is_some_and(|current| current == *egress)
    }
}

/// Resolves the selected principal directly, while checking the routing user
/// still agrees. The source and interface come from the same lookup.
pub struct PrincipalSecondarySource {
    active: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    resolve: Arc<PrincipalSourceLookup>,
}

impl PrincipalSecondarySource {
    pub fn new(
        active: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        resolve: Arc<PrincipalSourceLookup>,
    ) -> Self {
        Self { active, resolve }
    }
}

impl SecondarySourceAddr for PrincipalSecondarySource {
    fn common_source(&self, grant: &ManagedDnsBinding) -> Option<SecondarySource> {
        let (first, rest) = grant.users.split_first()?;
        let source = (self.resolve)(first)?;
        if source.address.is_unspecified() {
            return None;
        }
        rest.iter()
            .all(|sid| (self.resolve)(sid) == Some(source))
            .then_some(source)
    }

    fn current(&self) -> Option<SecondarySource> {
        (self.resolve)(&(self.active)()?)
    }

    fn current_for(&self, sid: &str) -> Option<SecondarySource> {
        if !(self.active)()?.eq_ignore_ascii_case(sid) {
            return None;
        }
        (self.resolve)(sid)
    }
}

impl<F> SecondarySourceAddr for F
where
    F: Fn() -> Option<SecondarySource> + Send + Sync,
{
    fn current(&self) -> Option<SecondarySource> {
        self()
    }
}

/// The production policy: public resolver over the secondary link while the
/// toggle is on AND the link has a source address; the primary upstream
/// otherwise.
pub struct SecondaryPreferredEgress {
    /// Live toggle — flipped by the settings writer, read per query.
    enabled: Arc<AtomicBool>,
    source: Arc<dyn SecondarySourceAddr>,
    servers: &'static [Ipv4Addr],
    /// Cross-query operator rotation. With only the first attempt of each
    /// query riding the tunnel, in-query rotation can't spread load across
    /// operators any more — successive QUERIES do it instead, so one operator
    /// rate-limiting us degrades every other query, not every query.
    rotation: std::sync::atomic::AtomicU32,
    /// Consecutive failures of attempts this policy sent over the tunnel.
    consecutive_failures: AtomicU32,
    /// While set and unexpired, the tunnel is skipped: `decide` answers `None`
    /// and the caller uses its own upstream immediately. The one way out of
    /// the tunnel for an address-holding link: a dead tunnel must not make
    /// every name on the machine time out.
    open_until: Mutex<Option<Instant>>,
    cooldown: Duration,
    /// Which names an additional-link rule names: the remembered books the
    /// resolver already keeps, so a query costs no store read. `None` sends
    /// every name the caller's way while the setting is off.
    rule_hosts: Option<Arc<dyn crate::dns_resolver::RuleHostOracle>>,
    rule_host_server: SocketAddr,
    /// Rate limit unavailable diagnostics across all names.
    last_unavailable_warning: Mutex<Option<Instant>>,
}

impl SecondaryPreferredEgress {
    pub fn new(enabled: Arc<AtomicBool>, source: Arc<dyn SecondarySourceAddr>) -> Self {
        Self {
            enabled,
            source,
            servers: PUBLIC_DNS_SERVERS,
            rotation: std::sync::atomic::AtomicU32::new(0),
            consecutive_failures: AtomicU32::new(0),
            open_until: Mutex::new(None),
            cooldown: SECONDARY_COOLDOWN,
            rule_hosts: None,
            rule_host_server: SocketAddr::from((RULE_HOST_RESOLVER, DNS_PORT)),
            last_unavailable_warning: Mutex::new(None),
        }
    }

    /// Ask the additional link's rule hosts through the tunnel with the
    /// setting off too.
    #[must_use]
    pub fn with_rule_hosts(mut self, oracle: Arc<dyn crate::dns_resolver::RuleHostOracle>) -> Self {
        self.rule_hosts = Some(oracle);
        self
    }

    /// Override where those rule hosts are asked (tests).
    #[must_use]
    pub fn with_rule_host_server(mut self, server: SocketAddr) -> Self {
        self.rule_host_server = server;
        self
    }

    /// Override how long the tunnel stays skipped (tests).
    #[must_use]
    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// Override the public-resolver list (tests).
    pub fn with_servers(mut self, servers: &'static [Ipv4Addr]) -> Self {
        self.servers = servers;
        self
    }
}

impl SecondaryPreferredEgress {
    fn report_secondary_unavailable(&self, reason: &'static str) {
        let mut last = self
            .last_unavailable_warning
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        if last.is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(60)) {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dnsegress-secondary-unavailable",
                reason,
                "The additional DNS connection is unavailable for this request; protected names must wait"
            );
            *last = Some(now);
        }
    }

    /// Is the tunnel currently being skipped? Clears the latch once the
    /// cooldown is up, which is what lets the next query act as the trial.
    fn skipping_tunnel(&self) -> bool {
        let mut open = self.open_until.lock().unwrap_or_else(|p| p.into_inner());
        match *open {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *open = None;
                // Leave the counter one short of the threshold so a single
                // failure re-opens immediately: a tunnel that is still dead
                // must not cost another full round of failures to notice.
                self.consecutive_failures.store(
                    SECONDARY_FAILURE_THRESHOLD.saturating_sub(1),
                    Ordering::Relaxed,
                );
                false
            }
            None => false,
        }
    }

    /// [`query_egress`] for a query about `hostname` (`None`: about no name).
    fn route(&self, hostname: Option<&str>) -> NamedDnsEgress {
        self.route_bound(hostname).decision
    }

    fn route_bound(&self, hostname: Option<&str>) -> BoundDnsDecision {
        let unbound = |decision| BoundDnsDecision {
            decision,
            owner: None,
            managed: None,
        };
        let setting_on = self.enabled.load(Ordering::Relaxed) && !self.servers.is_empty();
        // A system DNS request does not identify its original user. Never
        // borrow the active user's source when more than one user is served.
        let managed = match self
            .rule_hosts
            .as_ref()
            .map(|oracle| oracle.managed_dns_scope())
        {
            Some(ManagedDnsScope::Unavailable) => {
                self.report_secondary_unavailable("managed_policy_unavailable");
                return unbound(NamedDnsEgress::SecondaryUnavailable);
            }
            Some(ManagedDnsScope::Shared(grant)) => Some(grant),
            _ => None,
        };
        let rule_host = match (hostname, &self.rule_hosts, &managed) {
            (Some(name), Some(oracle), Some(grant)) => {
                let Some(required) = oracle.managed_requires_secondary(grant, name) else {
                    self.report_secondary_unavailable("managed_rule_unavailable");
                    return unbound(NamedDnsEgress::SecondaryUnavailable);
                };
                required
            }
            (Some(name), Some(oracle), None) => oracle.is_rule_host(name),
            _ => false,
        };
        if !setting_on && !rule_host {
            return BoundDnsDecision {
                decision: NamedDnsEgress::CallerUpstream,
                owner: None,
                managed,
            };
        }
        let owner = if managed.is_none() {
            self.rule_hosts
                .as_ref()
                .and_then(|oracle| oracle.sole_served_principal())
        } else {
            None
        };
        if owner.is_none() && managed.is_none() {
            let count = self
                .rule_hosts
                .as_ref()
                .and_then(|oracle| oracle.served_principal_count());
            self.report_secondary_unavailable(if count.is_some_and(|n| n > 1) {
                "multiple_owners"
            } else {
                "owner_unknown"
            });
            return unbound(NamedDnsEgress::SecondaryUnavailable);
        };
        // Tunnel down / no address — the query would leave over the primary
        // link anyway (defeating the point) or fail to bind.
        let cooling = self.skipping_tunnel();
        let src = if cooling {
            None
        } else if let Some(grant) = &managed {
            self.source.common_source(grant)
        } else {
            owner.as_deref().and_then(|id| self.source.current_for(id))
        };
        if managed.is_some() && src.is_none() {
            self.report_secondary_unavailable(if cooling {
                "cooldown"
            } else {
                "managed_source_unavailable"
            });
            return unbound(NamedDnsEgress::SecondaryUnavailable);
        }
        let server = match query_egress(rule_host, setting_on, src.is_some()) {
            QueryEgress::CallerUpstream => return unbound(NamedDnsEgress::CallerUpstream),
            QueryEgress::SecondaryUnavailable => {
                self.report_secondary_unavailable(if cooling {
                    "cooldown"
                } else {
                    "source_unavailable"
                });
                return unbound(NamedDnsEgress::SecondaryUnavailable);
            }
            QueryEgress::PublicResolvers => {
                let slot = self.rotation.fetch_add(1, Ordering::Relaxed);
                SocketAddr::from((self.servers[(slot as usize) % self.servers.len()], DNS_PORT))
            }
            QueryEgress::RuleHostResolver => self.rule_host_server,
        };
        let Some(source) = src else {
            return unbound(NamedDnsEgress::SecondaryUnavailable);
        };
        BoundDnsDecision {
            decision: NamedDnsEgress::Secondary(DnsEgress {
                server,
                bind: Some(IpAddr::V4(source.address)),
                interface_index: Some(source.interface_index),
                via_secondary: true,
            }),
            owner,
            managed,
        }
    }
}

impl DnsEgressPolicy for SecondaryPreferredEgress {
    fn listener_oracle(&self) -> Option<Arc<dyn crate::dns_resolver::RuleHostOracle>> {
        self.rule_hosts.clone()
    }

    fn managed_source(&self, grant: &ManagedDnsBinding) -> Option<SecondarySource> {
        self.source.common_source(grant)
    }

    fn managed_binding_is_current(&self, egress: &DnsEgress, grant: &ManagedDnsBinding) -> bool {
        let Some(oracle) = &self.rule_hosts else {
            return false;
        };
        let current = || matches!(oracle.managed_dns_scope(), ManagedDnsScope::Shared(live) if live.matches(grant));
        if !egress.via_secondary {
            return current() && !self.enabled.load(Ordering::Relaxed);
        }
        current()
            && self.source.common_source(grant).is_some_and(|s| {
                egress.bind == Some(IpAddr::V4(s.address))
                    && egress.interface_index == Some(s.interface_index)
            })
            && current()
    }

    fn decide_bound(&self, hostname: Option<&str>, _attempt: u32) -> BoundDnsDecision {
        self.route_bound(hostname)
    }

    fn bound_binding_is_current(&self, egress: &DnsEgress, owner: Option<&str>) -> bool {
        if !egress.via_secondary {
            return true;
        }
        let Some(owner) = owner else {
            return false;
        };
        self.rule_hosts
            .as_ref()
            .filter(|oracle| matches!(oracle.managed_dns_scope(), ManagedDnsScope::Independent))
            .and_then(|oracle| oracle.sole_served_principal())
            .is_some_and(|current| current.eq_ignore_ascii_case(owner))
            && self.source.current_for(owner).is_some_and(|source| {
                egress.bind == Some(IpAddr::V4(source.address))
                    && egress.interface_index == Some(source.interface_index)
            })
    }

    fn decide_unnamed(&self, _attempt: u32) -> NamedDnsEgress {
        self.route(None)
    }

    fn decide(&self, _attempt: u32) -> Option<DnsEgress> {
        match self.route(None) {
            NamedDnsEgress::Secondary(egress) => Some(egress),
            NamedDnsEgress::CallerUpstream | NamedDnsEgress::SecondaryUnavailable => None,
        }
    }

    fn decide_for(&self, hostname: &str, _attempt: u32) -> NamedDnsEgress {
        self.route(Some(hostname))
    }

    fn requires_secondary(&self, hostname: &str) -> bool {
        self.rule_hosts
            .as_ref()
            .is_some_and(|oracle| match oracle.managed_dns_scope() {
                ManagedDnsScope::Independent => oracle.is_rule_host(hostname),
                ManagedDnsScope::Unavailable => true,
                ManagedDnsScope::Shared(grant) => oracle
                    .managed_requires_secondary(&grant, hostname)
                    .unwrap_or(true),
            })
    }

    fn note_outcome(&self, via_secondary: bool, ok: bool) {
        if !via_secondary {
            return;
        }
        if ok {
            self.consecutive_failures.store(0, Ordering::Relaxed);
            *self.open_until.lock().unwrap_or_else(|p| p.into_inner()) = None;
            return;
        }
        let failures = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures < SECONDARY_FAILURE_THRESHOLD {
            return;
        }
        let mut open = self.open_until.lock().unwrap_or_else(|p| p.into_inner());
        if open.is_none() {
            tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "dnsegress-tunnel-cooldown",
                failures,
                cooldown_secs = self.cooldown.as_secs(),
                "DNS queries over the additional link are paused after repeated failures. Names assigned to that link must wait. Other names may use the regular resolver.",
            );
        }
        *open = Some(Instant::now() + self.cooldown);
    }
}

/// Process-wide DNS-over-secondary toggle.
///
/// Three independent parts of the composition root need the SAME flag — the
/// egress policy the query sockets consult, the route coordinator that installs
/// the resolver `/32` routes, and the settings writer that flips it — and they
/// are built in different scopes at different times. A process singleton (the
/// pattern the observed-app store already uses) keeps them on one value by
/// construction, instead of threading an argument through five layers where a
/// missed call site silently means "toggle does nothing".
pub fn global_dns_via_secondary() -> Arc<AtomicBool> {
    static FLAG: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
    Arc::clone(FLAG.get_or_init(|| Arc::new(AtomicBool::new(false))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_refusals_explain_missing_source_cooldown_and_ambiguous_owner() {
        use tracing_subscriber::prelude::*;

        let dir = tempfile::TempDir::new().expect("temporary log directory");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        tracing::subscriber::with_default(subscriber, || {
            let missing = rule_host_policy(false, None);
            assert_eq!(
                missing.decide_for("rule.example", 0),
                NamedDnsEgress::SecondaryUnavailable
            );
            let cooling = rule_host_policy(false, Some(Ipv4Addr::new(10, 0, 0, 2)));
            fail(&cooling, SECONDARY_FAILURE_THRESHOLD);
            assert_eq!(
                cooling.decide_for("rule.example", 0),
                NamedDnsEgress::SecondaryUnavailable
            );
            let unknown =
                SecondaryPreferredEgress::new(Arc::new(AtomicBool::new(true)), Arc::new(|| None));
            assert_eq!(unknown.decide(0), None);
        });
        let mut reasons = Vec::new();
        for entry in std::fs::read_dir(dir.path()).expect("log directory") {
            let data = std::fs::read_to_string(entry.expect("log file").path()).expect("read log");
            for line in data.lines() {
                let event: serde_json::Value = serde_json::from_str(line).expect("log event");
                if event["message_key"] == "diag.event.dnsegress-secondary-unavailable" {
                    reasons.push(
                        event["payload"]["reason"]
                            .as_str()
                            .expect("reason")
                            .to_owned(),
                    );
                    assert!(!line.contains("rule.example"));
                }
            }
        }
        assert_eq!(reasons, ["source_unavailable", "cooldown", "owner_unknown"]);
    }

    #[test]
    fn scoped_dns_uses_only_the_requested_principals_live_binding() {
        let sources = Arc::new(Mutex::new(std::collections::HashMap::from([
            (
                "alice".to_owned(),
                SecondarySource {
                    address: Ipv4Addr::new(10, 0, 0, 1),
                    interface_index: NonZeroU32::new(11).expect("index"),
                },
            ),
            (
                "bob".to_owned(),
                SecondarySource {
                    address: Ipv4Addr::new(10, 0, 0, 2),
                    interface_index: NonZeroU32::new(12).expect("index"),
                },
            ),
        ])));
        let live = Arc::clone(&sources);
        let lookup = Arc::new(move |sid: &str| {
            live.lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(sid)
                .copied()
        });
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, DNS_PORT));
        let alice =
            ScopedSecondaryEgress::new("alice".into(), lookup.clone()).with_test_server(server);
        let bob = ScopedSecondaryEgress::new("bob".into(), lookup).with_test_server(server);
        let a = alice.decide_bound(Some("example.com"), 0);
        let b = bob.decide_bound(Some("example.com"), 0);
        let NamedDnsEgress::Secondary(a_egress) = a.decision else {
            panic!("alice unavailable")
        };
        let NamedDnsEgress::Secondary(b_egress) = b.decision else {
            panic!("bob unavailable")
        };
        assert_ne!(a_egress.bind, b_egress.bind);
        assert_eq!(b.owner.as_deref(), Some("bob"));
        assert!(!bob.bound_binding_is_current(&a_egress, Some("alice")));
        assert!(bob.bound_binding_is_current(&b_egress, b.owner.as_deref()));
        sources
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove("bob");
        assert!(!bob.bound_binding_is_current(&b_egress, b.owner.as_deref()));
        assert_eq!(
            bob.decide_bound(Some("example.com"), 0).decision,
            NamedDnsEgress::SecondaryUnavailable
        );
    }

    fn source(address: Ipv4Addr) -> SecondarySource {
        SecondarySource {
            address,
            interface_index: NonZeroU32::MIN,
        }
    }

    fn policy(enabled: bool, src: Option<Ipv4Addr>) -> SecondaryPreferredEgress {
        SecondaryPreferredEgress::new(
            Arc::new(AtomicBool::new(enabled)),
            Arc::new(move || src.map(source)),
        )
        .with_rule_hosts(Arc::new(RuleHosts(&[])))
    }

    fn fail(p: &SecondaryPreferredEgress, times: u32) {
        for _ in 0..times {
            p.note_outcome(true, false);
        }
    }

    #[test]
    fn a_run_of_tunnel_failures_stops_queries_being_sent_into_it() {
        let p = policy(true, Some(Ipv4Addr::new(10, 0, 0, 2)));
        fail(&p, SECONDARY_FAILURE_THRESHOLD - 1);
        assert!(
            p.decide(0).is_some(),
            "one short of the threshold still tries"
        );
        fail(&p, 1);
        assert_eq!(p.decide(0), None, "at the threshold the tunnel is skipped");
    }

    #[test]
    fn an_answer_clears_the_run() {
        let p = policy(true, Some(Ipv4Addr::new(10, 0, 0, 2)));
        fail(&p, SECONDARY_FAILURE_THRESHOLD - 1);
        p.note_outcome(true, true);
        fail(&p, SECONDARY_FAILURE_THRESHOLD - 1);
        assert!(p.decide(0).is_some(), "the run restarted from zero");
    }

    #[test]
    fn after_the_cooldown_one_query_is_let_through_to_look() {
        let p =
            policy(true, Some(Ipv4Addr::new(10, 0, 0, 2))).with_cooldown(Duration::from_millis(5));
        fail(&p, SECONDARY_FAILURE_THRESHOLD);
        assert_eq!(p.decide(0), None);
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            p.decide(0).is_some(),
            "the cooldown expired — try the tunnel again"
        );
    }

    #[test]
    fn a_tunnel_that_is_still_dead_is_dropped_again_on_the_first_failure() {
        // The trial query must not cost another full run of failures.
        let p =
            policy(true, Some(Ipv4Addr::new(10, 0, 0, 2))).with_cooldown(Duration::from_millis(5));
        fail(&p, SECONDARY_FAILURE_THRESHOLD);
        std::thread::sleep(Duration::from_millis(20));
        assert!(p.decide(0).is_some());
        fail(&p, 1);
        assert_eq!(p.decide(0), None);
    }

    #[test]
    fn outcomes_of_attempts_that_did_not_use_the_tunnel_are_not_counted() {
        let p = policy(true, Some(Ipv4Addr::new(10, 0, 0, 2)));
        for _ in 0..(SECONDARY_FAILURE_THRESHOLD * 3) {
            p.note_outcome(false, false);
        }
        assert!(p.decide(0).is_some());
    }

    #[test]
    fn disabled_toggle_keeps_the_callers_own_upstream() {
        let p = policy(false, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(p.decide(0), None);
    }

    #[test]
    fn enabled_without_secondary_source_falls_back_to_the_caller() {
        assert_eq!(policy(true, None).decide(0), None);
    }

    #[test]
    fn enabled_with_source_binds_and_targets_a_public_resolver() {
        let src = Ipv4Addr::new(10, 91, 193, 99);
        let d = policy(true, Some(src))
            .decide(0)
            .expect("a secondary decision");
        assert_eq!(d.bind, Some(IpAddr::V4(src)));
        assert!(d.via_secondary);
        assert!(PUBLIC_DNS_SERVERS.contains(&match d.server.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => panic!("v6 upstream is not expected"),
        }));
    }

    /// A retry sent to the provider let anyone who delayed one tunnel packet
    /// put the provider's answer back. It stays in the tunnel, at another
    /// operator, until the tunnel is judged dead.
    #[test]
    fn a_retry_stays_in_the_tunnel_until_the_tunnel_is_judged_dead() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let p = policy(true, Some(src));
        let first = p.decide(0).expect("first attempt");
        let retry = p.decide(1).expect("the retry stays in the tunnel");
        assert!(first.via_secondary && retry.via_secondary);
        assert_ne!(
            first.server, retry.server,
            "the retry asks another operator"
        );
        fail(&p, SECONDARY_FAILURE_THRESHOLD);
        assert_eq!(
            p.decide(1),
            None,
            "a dead tunnel is left for the caller's upstream"
        );
        let unbound = policy(true, None);
        assert_eq!(
            unbound.decide(1),
            None,
            "a tunnel with no address is never asked"
        );
    }

    #[test]
    fn successive_queries_rotate_operators() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let p = policy(true, Some(src));
        let first = p.decide(0).expect("a secondary decision").server.ip();
        let second = p.decide(0).expect("a secondary decision").server.ip();
        assert_ne!(
            first, second,
            "consecutive queries must not all depend on one operator"
        );
        // Rotation wraps rather than running off the end of the list.
        for _ in 2..PUBLIC_DNS_SERVERS.len() {
            let _ = p.decide(0);
        }
        assert_eq!(
            p.decide(0).expect("a secondary decision").server.ip(),
            first
        );
    }

    /// The names an additional-link rule names, nothing else.
    struct RuleHosts(&'static [&'static str]);
    impl crate::dns_resolver::RuleHostOracle for RuleHosts {
        fn is_rule_host(&self, hostname: &str) -> bool {
            self.0.contains(&hostname)
        }
        fn served_principal_count(&self) -> Option<usize> {
            Some(1)
        }
        fn sole_served_principal(&self) -> Option<String> {
            Some("test-principal".into())
        }
    }

    fn rule_host_policy(enabled: bool, src: Option<Ipv4Addr>) -> SecondaryPreferredEgress {
        policy(enabled, src).with_rule_hosts(Arc::new(RuleHosts(&["rule.example"])))
    }

    /// A provider answering a rule host with a stub pins the stub into the
    /// tunnel. With the setting off only those names leave through it, and
    /// only while it can carry them.
    #[test]
    fn with_the_setting_off_only_the_additional_links_rule_hosts_use_the_tunnel() {
        use QueryEgress::*;
        assert_eq!(query_egress(true, false, true), RuleHostResolver);
        assert_eq!(query_egress(false, false, true), CallerUpstream);
        assert_eq!(query_egress(true, false, false), SecondaryUnavailable);
        assert_eq!(query_egress(true, true, false), SecondaryUnavailable);
        assert_eq!(query_egress(true, true, true), PublicResolvers);
        assert_eq!(query_egress(false, true, true), PublicResolvers);
        assert_eq!(query_egress(false, true, false), CallerUpstream);
    }

    /// A `/32` into the tunnel for a resolver nobody asks there blackholes
    /// every program that uses it; one missing strands the query bound to
    /// the tunnel.
    #[test]
    fn the_tunnel_carries_exactly_the_resolvers_queries_are_sent_to() {
        assert_eq!(resolvers_via_tunnel(false, true), &[RULE_HOST_RESOLVER]);
        assert!(resolvers_via_tunnel(false, false).is_empty());
        assert_eq!(resolvers_via_tunnel(true, true), PUBLIC_DNS_SERVERS);
        assert_eq!(resolvers_via_tunnel(true, false), PUBLIC_DNS_SERVERS);
    }

    #[test]
    fn with_the_setting_off_a_rule_host_is_asked_of_its_resolver_through_the_tunnel() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let p = rule_host_policy(false, Some(src));
        let expected = NamedDnsEgress::Secondary(DnsEgress {
            server: SocketAddr::from((RULE_HOST_RESOLVER, DNS_PORT)),
            bind: Some(IpAddr::V4(src)),
            interface_index: Some(NonZeroU32::MIN),
            via_secondary: true,
        });
        assert_eq!(p.decide_for("rule.example", 0), expected);
        assert_eq!(
            p.decide_for("rule.example", 1),
            expected,
            "the retry stays in the tunnel"
        );
        assert_eq!(
            p.decide_for("other.example", 0),
            NamedDnsEgress::CallerUpstream,
            "a name no rule names keeps the provider"
        );
        assert_eq!(p.decide(0), None, "a query with no name keeps the provider");
    }

    #[test]
    fn a_rule_host_stays_off_the_primary_while_down_and_during_cooldown() {
        for enabled in [false, true] {
            assert_eq!(
                rule_host_policy(enabled, None).decide_for("rule.example", 0),
                NamedDnsEgress::SecondaryUnavailable
            );
            let p = rule_host_policy(enabled, Some(Ipv4Addr::new(10, 0, 0, 2)));
            fail(&p, SECONDARY_FAILURE_THRESHOLD);
            assert_eq!(
                p.decide_for("rule.example", 1),
                NamedDnsEgress::SecondaryUnavailable
            );
            assert_eq!(
                p.decide_for("other.example", 1),
                NamedDnsEgress::CallerUpstream
            );
        }
    }

    #[test]
    fn live_toggle_is_observed_between_queries() {
        let flag = Arc::new(AtomicBool::new(false));
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let p =
            SecondaryPreferredEgress::new(Arc::clone(&flag), Arc::new(move || Some(source(src))))
                .with_rule_hosts(Arc::new(RuleHosts(&[])));
        assert_eq!(p.decide(0), None);
        flag.store(true, Ordering::Relaxed);
        assert!(p.decide(0).is_some_and(|d| d.via_secondary));
    }
}
