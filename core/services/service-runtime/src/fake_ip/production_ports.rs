//! Production adapters wiring the neutral relay ports to real data sources.
//!
//! The relay ([`super::relay`]) decides each flow over two injected ports:
//! [`UpstreamAddressResolver`] (where does this hostname really live?) and
//! [`RouteSelector`] (which link must its traffic leave over?). In tests those
//! are fixtures; in the running service they read the FQDN cache and the active
//! rule book — the SAME sources the WFP codegen and the DNS observer already use.
//! So a hostname answered with a fake address is relayed to exactly the real
//! addresses the cache learned, over exactly the link its rule selected, with no
//! second copy of that policy to drift out of sync.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use nrr_platform_api::dns::DnsResolverPort;
use nrr_shared::RouteRole;
use nrr_storage::repository::CacheRepository;

use crate::fqdn_cache_lookup::FqdnCacheLookup;
use crate::per_sid_orchestrator::RulesProvider;
use crate::service_tasks::ServiceTaskKind;
use crate::task_liveness::{TaskLiveness, ThreadExit, ThreadLease, Watch};

use super::dialer::RelayNameResolver;
use super::relay::{FlowOwner, FlowOwners, RouteSelector, UpstreamAddressResolver};
use nrr_platform_api::dns::AddressFamily;
use nrr_platform_api::fake_ip::{FlowOwnerLookup, FlowTransport};

/// [`UpstreamAddressResolver`] over the FQDN cache.
///
/// The relay dials the real addresses the cache already holds for the hostname.
/// They are warm by construction: the resolver records the real answer into the
/// cache immediately before handing the application the fake address (see
/// `dns_resolver::handle_a_query`), so the address is present by the time the
/// application's first packet reaches the TUN.
pub struct CacheUpstreamResolver {
    cache: Arc<dyn FqdnCacheLookup>,
}

impl CacheUpstreamResolver {
    #[must_use]
    pub fn new(cache: Arc<dyn FqdnCacheLookup>) -> Self {
        Self { cache }
    }
}

impl UpstreamAddressResolver for CacheUpstreamResolver {
    fn addresses_for(&self, hostname: &str) -> Vec<IpAddr> {
        // IPv4 only today, as is the whole resolver path; when the cache begins
        // learning AAAA a v6 arm widens this without touching the relay.
        self.cache.ips_for_hostname(hostname)
    }
}

type NameMemoEntry = (Vec<IpAddr>, Instant, Duration);
pub type ScopedSecondaryLookup =
    dyn Fn(&str, &str) -> Option<nrr_platform_api::dns::ResolvedRecord> + Send + Sync;
pub type ScopedPrimaryLookup = dyn Fn(&str, &str) -> Option<Vec<IpAddr>> + Send + Sync;

/// [`RelayNameResolver`] over the same confirmed resolver the rest of the
/// service uses, with the answer written back to the FQDN cache.
///
/// This runs on a dial thread, once per hostname the cache did not know. The
/// short memo is what keeps it that way: a page opens dozens of connections to
/// the same host within a second, and without it each one would repeat the
/// lookup while the cache write is still in flight.
pub struct ConfirmedNameResolver {
    resolver: Arc<dyn DnsResolverPort>,
    cache: Arc<Mutex<dyn CacheRepository + Send>>,
    memo: Mutex<HashMap<NameMemoKey, NameMemoEntry>>,
    policy_stamp: Arc<dyn Fn() -> u64 + Send + Sync>,
    scoped_secondary: Option<Arc<ScopedSecondaryLookup>>,
    scoped_primary: Option<Arc<ScopedPrimaryLookup>>,
    secondary_source: Option<Arc<crate::dns_egress::PrincipalSourceLookup>>,
    scoped_principal_cache: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum NameMemoKey {
    Legacy(String),
    Owner {
        sid: String,
        route: RouteRole,
        hostname: String,
        policy_stamp: u64,
        binding: Option<crate::dns_egress::SecondarySource>,
        secondary_dns_enabled: bool,
    },
}

/// How long a dial-time answer is reused before asking again. Long enough to
/// cover one page load, short enough that it is the FQDN cache — refreshed on
/// its own schedule — that owns the durable answer.
const NAME_MEMO_TTL: Duration = Duration::from_secs(30);

/// Cap on memo entries, so a scan of many names cannot grow it without bound.
const NAME_MEMO_CAP: usize = 256;

impl ConfirmedNameResolver {
    #[must_use]
    pub fn new(
        resolver: Arc<dyn DnsResolverPort>,
        cache: Arc<Mutex<dyn CacheRepository + Send>>,
    ) -> Self {
        Self {
            resolver,
            cache,
            memo: Mutex::new(HashMap::new()),
            policy_stamp: Arc::new(|| 0),
            scoped_secondary: None,
            scoped_primary: None,
            secondary_source: None,
            scoped_principal_cache: false,
        }
    }

    /// Enable only together with the service's principal-scoped DNS cache.
    #[must_use]
    pub fn with_principal_cache(mut self) -> Self {
        self.scoped_principal_cache = true;
        self
    }

    #[must_use]
    pub fn with_scoped_primary(mut self, lookup: Arc<ScopedPrimaryLookup>) -> Self {
        self.scoped_primary = Some(lookup);
        self
    }

    /// Resolve a secondary flow using its own principal's DNS binding.
    #[must_use]
    pub fn with_scoped_secondary(
        mut self,
        source: Arc<crate::dns_egress::PrincipalSourceLookup>,
        lookup: Arc<ScopedSecondaryLookup>,
    ) -> Self {
        self.secondary_source = Some(source);
        self.scoped_secondary = Some(lookup);
        self
    }

    /// Observe the same policy generation as the relay's route selector.
    #[must_use]
    pub fn with_policy_stamp(mut self, stamp: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.policy_stamp = stamp;
        self
    }

    fn remembered(&self, key: &NameMemoKey) -> Option<Vec<IpAddr>> {
        let memo = self.memo.lock().unwrap_or_else(|p| p.into_inner());
        memo.get(key)
            .filter(|(_, at, ttl)| at.elapsed() < *ttl)
            .map(|(ips, _, _)| ips.clone())
    }

    fn remember(&self, key: NameMemoKey, addresses: &[IpAddr], ttl_seconds: Option<u32>) {
        let ttl = ttl_seconds
            .map(|seconds| Duration::from_secs(u64::from(seconds)))
            .unwrap_or(NAME_MEMO_TTL)
            .min(NAME_MEMO_TTL);
        if ttl.is_zero() {
            return;
        }
        let mut memo = self.memo.lock().unwrap_or_else(|p| p.into_inner());
        if memo.len() >= NAME_MEMO_CAP {
            memo.clear();
        }
        memo.insert(key, (addresses.to_vec(), Instant::now(), ttl));
    }
}

impl RelayNameResolver for ConfirmedNameResolver {
    fn resolve_verified_primary(&self, hostname: &str, owner: &str) -> Option<Vec<IpAddr>> {
        let lookup = self.scoped_primary.as_ref()?;
        let stamp = (self.policy_stamp)();
        let hostname = nrr_platform_api::dns::canonicalize_hostname(hostname);
        let addresses = lookup(&hostname, owner)?;
        Some(if (self.policy_stamp)() == stamp {
            addresses
        } else {
            Vec::new()
        })
    }
    fn resolve(&self, hostname: &str) -> Vec<IpAddr> {
        if self.scoped_principal_cache {
            return Vec::new();
        }
        let hostname = nrr_platform_api::dns::canonicalize_hostname(hostname);
        let key = NameMemoKey::Legacy(hostname.clone());
        if let Some(known) = self.remembered(&key) {
            return known;
        }
        let Ok(record) = self.resolver.resolve(&hostname, AddressFamily::Ipv4) else {
            // Remember nothing on failure: the next connection attempt — often
            // the browser's own retry a second later — should try again.
            return Vec::new();
        };
        let addresses = record.addresses.clone();
        if addresses.is_empty() {
            return addresses;
        }
        self.remember(key, &addresses, record.ttl_seconds);
        // Write it where every other surface reads from, so the routes and
        // filters for this host stop being empty as well — the relay carrying
        // the flow is only half the job.
        if let Ok(cache) = self.cache.lock() {
            if let Err(error) = cache.upsert_resolution(nrr_storage::dto::ResolutionEntry {
                canonical_hostname: record.canonical_hostname.clone(),
                raw_hostname_sample: None,
                resolved_ips: record.addresses.clone(),
                ttl_seconds: record.ttl_seconds,
                source: nrr_storage::resolution_source::StorageResolutionSource::Dns,
                resolved_at: std::time::SystemTime::now(),
                active_revision_id: None,
            }) {
                tracing::debug!(
                    target: "nrr::fake_ip",
                    hostname = %hostname,
                    error = %error,
                    "resolved at dial time but could not cache it — the flow still goes through",
                );
            }
        }
        addresses
    }

    fn resolve_for(&self, hostname: &str, owner: Option<&str>, route: RouteRole) -> Vec<IpAddr> {
        let hostname = nrr_platform_api::dns::canonicalize_hostname(hostname);
        let Some(sid) = owner.filter(|sid| !sid.is_empty()) else {
            if self.scoped_principal_cache {
                return Vec::new();
            }
            // A secondary flow cannot choose another user's DNS or fall back
            // to the shared resolver when its owner is unknown.
            if route == RouteRole::Secondary {
                return Vec::new();
            }
            return self
                .resolver
                .resolve(&hostname, AddressFamily::Ipv4)
                .map(|record| record.addresses)
                .unwrap_or_default();
        };
        // There is no principal-bound primary resolver wired here yet.
        if self.scoped_principal_cache && route != RouteRole::Secondary {
            return Vec::new();
        }
        let stamp = (self.policy_stamp)();
        let binding = if route == RouteRole::Secondary {
            let Some(binding) = self
                .secondary_source
                .as_ref()
                .and_then(|source| source(sid))
            else {
                return Vec::new();
            };
            Some(binding)
        } else {
            None
        };
        let secondary_dns_enabled = route == RouteRole::Secondary
            && crate::dns_egress::global_dns_via_secondary().load(Ordering::Relaxed);
        let binding_is_current = || {
            binding.is_none()
                || (self
                    .secondary_source
                    .as_ref()
                    .and_then(|source| source(sid))
                    == binding
                    && crate::dns_egress::global_dns_via_secondary().load(Ordering::Relaxed)
                        == secondary_dns_enabled)
        };
        let key = NameMemoKey::Owner {
            sid: sid.to_ascii_uppercase(),
            route,
            hostname: hostname.clone(),
            policy_stamp: stamp,
            binding,
            secondary_dns_enabled,
        };
        if let Some(known) = self.remembered(&key) {
            if (self.policy_stamp)() != stamp || !binding_is_current() {
                return Vec::new();
            }
            if !self.scoped_principal_cache || route != RouteRole::Secondary {
                return known;
            }
            // A cache clear can occur while the short memo is still live.
            let persisted = self
                .cache
                .lock()
                .ok()
                .and_then(|cache| cache.resolutions_for(sid, &hostname).ok())
                .map(|rows| {
                    rows.into_iter()
                        .flat_map(|row| row.resolved_ips)
                        .collect::<Vec<_>>()
                });
            if persisted
                .as_ref()
                .is_some_and(|ips| known.iter().all(|ip| ips.contains(ip)))
            {
                return known;
            }
        }
        let record = if route == RouteRole::Secondary {
            let Some(record) = self
                .scoped_secondary
                .as_ref()
                .and_then(|lookup| lookup(&hostname, sid))
            else {
                return Vec::new();
            };
            record
        } else {
            let Ok(record) = self.resolver.resolve(&hostname, AddressFamily::Ipv4) else {
                return Vec::new();
            };
            record
        };
        // A lookup started under the previous policy must not supply a new flow.
        if (self.policy_stamp)() != stamp || !binding_is_current() {
            return Vec::new();
        }
        // Only the secondary lookup above is bound to this principal's
        // verified egress. Never adopt a shared resolver's primary answer.
        if self.scoped_principal_cache
            && route == RouteRole::Secondary
            && !record.addresses.is_empty()
        {
            let entry = nrr_storage::dto::ResolutionEntry {
                canonical_hostname: hostname.clone(),
                raw_hostname_sample: None,
                resolved_ips: record.addresses.clone(),
                ttl_seconds: record.ttl_seconds,
                source: nrr_storage::resolution_source::StorageResolutionSource::Dns,
                resolved_at: SystemTime::now(),
                active_revision_id: None,
            };
            let Ok(cache) = self.cache.lock() else {
                return Vec::new();
            };
            if let Err(error) = cache.upsert_resolution_for(sid, entry) {
                tracing::warn!(target: "nrr::fake_ip", error = %error, "could not store principal DNS answer");
                return Vec::new();
            }
        }
        if !record.addresses.is_empty()
            && record.ttl_seconds.is_some()
            && hostname.len() <= 253
            && sid.len() <= 256
        {
            let addresses: Vec<_> = record
                .addresses
                .iter()
                .copied()
                .take(super::dialer::MAX_DIAL_ADDRESSES)
                .collect();
            self.remember(key, &addresses, record.ttl_seconds);
            return addresses;
        }
        // Do not write a flow-scoped answer to the common persistent FQDN cache.
        record.addresses
    }
}

/// How many un-processed flow notices may wait before new ones are dropped.
///
/// Deep enough that an ordinary page load (dozens of hosts at once) never
/// touches it, shallow enough that a stalled worker cannot grow without bound.
const FLOW_NOTICE_QUEUE_DEPTH: usize = 256;

/// One notice held longer than this is a worker stuck behind the ledger lock.
const FLOW_NOTICE_WORK_DEADLINE: Duration = Duration::from_secs(60);

/// Feeds relayed flows to companion discovery as activity.
///
/// The learner opens a window when it is told a routed site is in use, and its
/// only source for that was DNS. A browser answering from its own cache — or
/// over DoH, where we see nothing at all — left the window shut while the user
/// was on the page, so the CDN hosts loading beside it had no anchor to attach
/// to and were never proposed. A relayed flow is the same fact, arriving from a
/// channel nothing can cache away.
///
/// **`on_flow_opened` runs on the stack's poll thread while a TCP connection is
/// being established, so it must be prompt.** SID resolution and rule-set
/// matching take the GLOBAL ledger mutex — the same mutex the discovery tick
/// holds while it qualifies up to tens of thousands of candidate pairs — so
/// that work runs on this observer's own worker thread instead. The hot path
/// only hands over the hostname and the instant; the queue is bounded and a
/// full queue DROPS the notice, because an observation is optional and a
/// connection is not.
/// A relayed flow's hostname, owner (`None` = the routing user) and time.
type FlowNotice = (String, Option<String>, SystemTime);

pub struct FlowActivityObserver {
    notices: std::sync::mpsc::SyncSender<FlowNotice>,
    dropped: Arc<std::sync::atomic::AtomicU64>,
}

/// Whose book a relayed flow teaches: its own owner's, and only an unattributed
/// flow falls back to the routing user.
fn notice_principal(
    owner: Option<String>,
    routing: &(dyn Fn() -> Option<String> + Send + Sync),
) -> Option<String> {
    owner.or_else(routing)
}

impl FlowActivityObserver {
    #[must_use]
    pub fn new(
        engine: Arc<crate::auto_rules::AutoRulesEngine>,
        active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        liveness: Option<Arc<TaskLiveness>>,
    ) -> Self {
        let (notices, inbox) = std::sync::mpsc::sync_channel::<FlowNotice>(FLOW_NOTICE_QUEUE_DEPTH);
        // The worker ends when the sender goes — i.e. when the stack drops this
        // observer during teardown. No stop token to keep in sync.
        let spawned = std::thread::Builder::new()
            .name("nrr-flow-observer".to_owned())
            .spawn(move || {
                let lease = liveness.as_ref().map(|l| {
                    l.lease(
                        ServiceTaskKind::FakeIpFlowObserver,
                        None,
                        Watch::Work(FLOW_NOTICE_WORK_DEADLINE),
                    )
                });
                while let Ok((hostname, owner, at)) = inbox.recv() {
                    let _notice = lease.as_ref().map(ThreadLease::work);
                    if let Some(sid) = notice_principal(owner, active_sid.as_ref()) {
                        engine.note_flow(&sid, &hostname, at);
                    }
                }
                if let Some(lease) = lease {
                    lease.finish(ThreadExit::Stopped);
                }
            });
        if let Err(error) = spawned {
            tracing::warn!(
                target: "nrr::fake-ip",
                msg_key = "fakeip-flow-worker-start-failed",
                %error,
                "could not start the flow-activity worker — companion discovery will not see relayed flows",
            );
        }
        Self {
            notices,
            dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }
}

impl super::stack::FlowObserver for FlowActivityObserver {
    fn on_flow_opened(
        &self,
        _client: SocketAddr,
        _fake: SocketAddr,
        hostname: &str,
        owner: Option<&str>,
    ) {
        if hostname.is_empty() {
            return;
        }
        if self
            .notices
            .try_send((
                hostname.to_owned(),
                owner.map(str::to_owned),
                SystemTime::now(),
            ))
            .is_err()
        {
            // Full, or the worker is gone. Either way the connection continues;
            // the count is logged sparsely so a persistent stall is visible
            // without a line per dropped flow.
            let n = self
                .dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if n == 1 || n.is_multiple_of(512) {
                tracing::warn!(
                    target: "nrr::fake-ip",
                    msg_key = "fakeip-flow-notices-dropped",
                    dropped = n,
                    "flow-activity notices are being dropped — companion discovery is behind",
                );
            }
        }
    }
}

/// Fans one flow notification out to several observers.
///
/// The stack holds exactly one; self-heal and companion discovery both need it,
/// and neither should have to know the other exists.
pub struct CompositeFlowObserver {
    observers: Vec<Arc<dyn super::stack::FlowObserver>>,
}

impl CompositeFlowObserver {
    #[must_use]
    pub fn new(observers: Vec<Arc<dyn super::stack::FlowObserver>>) -> Self {
        Self { observers }
    }
}

impl super::stack::FlowObserver for CompositeFlowObserver {
    fn network_generation(&self) -> Option<u64> {
        let mut generations = self
            .observers
            .iter()
            .filter_map(|observer| observer.network_generation());
        let generation = generations.next()?;
        generations
            .all(|other| other == generation)
            .then_some(generation)
    }

    fn on_upstream_connected(
        &self,
        client: SocketAddr,
        fake: SocketAddr,
        target: &super::dialer::UpstreamTarget,
        generation: Option<u64>,
        source: Option<std::net::IpAddr>,
    ) {
        for observer in &self.observers {
            observer.on_upstream_connected(client, fake, target, generation, source);
        }
    }

    fn on_flow_opened(
        &self,
        client: SocketAddr,
        fake: SocketAddr,
        hostname: &str,
        owner: Option<&str>,
    ) {
        for observer in &self.observers {
            observer.on_flow_opened(client, fake, hostname, owner);
        }
    }
}

/// [`RouteSelector`] over the active rule book.
///
/// A hostname leaves over the link the rule engine picks for it in the
/// routing-active principal's book; one no rule names takes the primary. A
/// rule enforcement skips for its shape is left out, as the filters leave it.
pub struct RuleBookRouteSelector {
    /// Read on every relayed flow, so remembered as the DNS answer's are.
    books: crate::dns_resolver_ports::RememberedBooks,
    active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    routing_user: RoutingUserStamp,
    paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
}

impl RuleBookRouteSelector {
    #[must_use]
    pub fn new(
        rules_provider: Arc<dyn RulesProvider>,
        active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        Self {
            books: crate::dns_resolver_ports::RememberedBooks::for_relay(rules_provider),
            active_sid,
            routing_user: RoutingUserStamp::new(ROUTING_USER_REREAD),
            paused: None,
        }
    }

    /// The stamp the remembered books are checked against.
    #[must_use]
    pub fn with_books_stamp(mut self, stamp: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.books.set_books_stamp(stamp);
        self
    }

    /// A paused user's flows take the primary with no rule of theirs applied,
    /// as their filters and routes do while paused.
    #[must_use]
    pub fn with_paused(mut self, paused: Arc<crate::routing_pause::PausedPrincipals>) -> Self {
        self.paused = Some(paused);
        self
    }

    fn active_book_for(
        &self,
        principal: &str,
    ) -> Option<Arc<crate::dns_resolver_ports::RememberedBook>> {
        if self.paused.as_ref().is_some_and(|p| p.contains(principal)) {
            return None;
        }
        self.books.book_of(principal)
    }

    /// A dial worker can reread the book before sending on Primary. The poll
    /// loop uses the memo so other users do not wait for storage there.
    pub(super) fn current_primary(&self, principal: &str, hostname: &str) -> bool {
        if self.paused.as_ref().is_some_and(|p| p.contains(principal)) {
            return true;
        }
        self.books
            .read_current_book(principal)
            .is_some_and(|book| route_in_book(Some(&book), hostname) == Some(RouteRole::Primary))
    }
}

/// How often the stamp re-reads who the routing user is. The read takes the
/// session registry's lock, and the stamp is asked on every poll step.
const ROUTING_USER_REREAD: Duration = Duration::from_millis(500);

/// A hash of the routing user, re-read at most once per `every`: a change of
/// routing user swaps the book `RoutingUser` flows are carried by.
struct RoutingUserStamp {
    origin: Instant,
    every_ms: u64,
    next_read_ms: AtomicU64,
    hash: AtomicU64,
}

impl RoutingUserStamp {
    fn new(every: Duration) -> Self {
        Self {
            origin: Instant::now(),
            every_ms: u64::try_from(every.as_millis()).unwrap_or(u64::MAX),
            next_read_ms: AtomicU64::new(0),
            hash: AtomicU64::new(0),
        }
    }

    fn current(&self, read: impl FnOnce() -> Option<String>) -> u64 {
        let now_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        if now_ms >= self.next_read_ms.load(Ordering::Relaxed) {
            self.next_read_ms
                .store(now_ms.saturating_add(self.every_ms), Ordering::Relaxed);
            let hash = read().map_or(0, |sid| {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                sid.hash(&mut hasher);
                hasher.finish() | 1
            });
            self.hash.store(hash, Ordering::Relaxed);
        }
        self.hash.load(Ordering::Relaxed)
    }
}

/// A rule enforcement skips for its shape steers and blocks nothing here
/// either.
fn steers(rule: &nrr_domain::canonical::CanonicalRule) -> bool {
    rule.enabled && crate::wfp_codegen::rule_shape_enforced(rule)
}

/// The route `book` gives `hostname`, `None` when it blocks it: the engine's
/// answer, so the narrower rule wins here as everywhere. One function for the
/// routing user and every other served user: the relay's dial is the
/// service's own and passes the filters of the user it carries for, so that
/// user's block is honoured here or nowhere.
fn route_in_book(
    book: Option<&nrr_domain::canonical::CanonicalRuleBook>,
    hostname: &str,
) -> Option<RouteRole> {
    use nrr_domain::canonical::{CanonicalRuleBook, CanonicalRuleSet};
    use nrr_domain::decision_matching::{RequestedRouteDecision, ZonePriorityPolicy};
    let Some(book) = book else {
        return Some(RouteRole::Primary);
    };
    // A rule enforcement skips steers nothing here either.
    let steering;
    let book = if book
        .primary
        .rules()
        .iter()
        .chain(book.secondary.rules())
        .all(steers)
    {
        book
    } else {
        let only = |set: &CanonicalRuleSet| {
            CanonicalRuleSet::from_rules(
                set.rules().iter().filter(|r| steers(r)).cloned().collect(),
            )
        };
        steering = CanonicalRuleBook {
            primary: only(&book.primary),
            secondary: only(&book.secondary),
        };
        &steering
    };
    // No process and no address: an application rule and a literal-IP veto
    // have nothing to match, as for a name the relay carries.
    match nrr_domain::decision_engine_input::match_sample(
        book,
        Some(hostname),
        None,
        None,
        ZonePriorityPolicy::default(),
        nrr_shared::RouteBehaviorMode::PreferPrimary,
    ) {
        RequestedRouteDecision::MatchedRoute { candidate }
            if candidate.action == nrr_domain::RuleAction::Block =>
        {
            None
        }
        RequestedRouteDecision::MatchedRoute { candidate } => Some(candidate.route_role),
        // A fake address is handed only to rule hosts; one no rule names now
        // takes the main link.
        _ => Some(RouteRole::Primary),
    }
}

impl RouteSelector for RuleBookRouteSelector {
    fn route_for(&self, hostname: &str) -> Option<RouteRole> {
        let snapshot = (self.active_sid)().and_then(|sid| self.active_book_for(&sid));
        route_in_book(snapshot.as_ref().map(|s| &s.rule_book), hostname)
    }

    fn route_for_principal(&self, principal: &str, hostname: &str) -> Option<RouteRole> {
        if self.paused.as_ref().is_some_and(|p| p.contains(principal)) {
            return Some(RouteRole::Primary);
        }
        route_in_book(Some(&self.books.book_of(principal)?.rule_book), hostname)
    }

    fn held_only_by_public_zone(&self, hostname: &str) -> bool {
        (self.active_sid)().is_some_and(|sid| self.held_only_by_public_zone_for(&sid, hostname))
    }

    fn held_only_by_public_zone_for(&self, principal: &str, hostname: &str) -> bool {
        self.active_book_for(principal)
            .is_some_and(|book| book.held_only_by_public_zone(hostname))
    }

    /// Every input the enforcement book is read with: an activation publishes
    /// and withdraws the applying overlay, check verdicts, confirmations and
    /// `site.*` zone twins change the book with no activation at all, a new
    /// routing user brings their own book, and a pause sets one aside. Atomic
    /// loads, plus the routing user re-read twice a second: this is read on
    /// every poll step.
    fn policy_stamp(&self) -> u64 {
        [
            crate::applying_revision_overlay::changes(),
            crate::verify_overlay::changes(),
            // A term that ran out counts before its timer fires.
            crate::override_grants::pass_generation(),
            crate::any_zone_sites::generation(),
            self.routing_user.current(|| (self.active_sid)()),
            self.paused.as_ref().map_or(0, |p| p.generation()),
        ]
        .into_iter()
        .fold(0u64, |stamp, part| {
            stamp.wrapping_mul(0x0000_0100_0000_01B3).wrapping_add(part)
        })
    }

    fn book_for(&self, owner: Option<&str>) -> Box<dyn Fn(&str) -> Option<RouteRole> + '_> {
        let principal = owner.map(str::to_owned).or_else(|| (self.active_sid)());
        let Some(principal) = principal else {
            return Box::new(|_| Some(RouteRole::Primary));
        };
        if self.paused.as_ref().is_some_and(|p| p.contains(&principal)) {
            return Box::new(|_| Some(RouteRole::Primary));
        }
        let snapshot = self.books.book_of(&principal);
        Box::new(move |hostname| route_in_book(Some(&snapshot.as_ref()?.rule_book), hostname))
    }
}

/// The served users, longest-served first.
pub type ServedPrincipalsFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// [`FlowOwners`] for the running service: nobody is looked up while one
/// user is served, so a single-user machine pays nothing; with two or more,
/// each new flow's owner is read from the connection table, and a flow whose
/// owner is unknown or not served is refused.
pub struct ServedFlowOwners {
    lookup: Arc<dyn FlowOwnerLookup>,
    served: ServedPrincipalsFn,
    routing: Arc<dyn Fn() -> Option<String> + Send + Sync>,
}

impl ServedFlowOwners {
    #[must_use]
    pub fn new(
        lookup: Arc<dyn FlowOwnerLookup>,
        served: ServedPrincipalsFn,
        routing: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        Self {
            lookup,
            served,
            routing,
        }
    }
}

/// A machine account (LocalSystem, LocalService, NetworkService, a per-service
/// SID): its traffic follows the route-table owner, as the leak guard has it.
fn is_service_account(principal: &str) -> bool {
    nrr_platform_api::types::is_service_account_sid(principal)
}

impl FlowOwners for ServedFlowOwners {
    fn owner_of(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        transport: Option<FlowTransport>,
    ) -> FlowOwner {
        self.context_for(client, destination, transport).owner
    }

    fn context_for(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        transport: Option<FlowTransport>,
    ) -> super::relay::FlowOwnerContext {
        let routing_principal = (self.routing)();
        let served = (self.served)();
        let multiple_users = served.len() > 1;
        let mut identified_user = false;
        let owner = (|| {
            if !multiple_users {
                return match (served.first(), routing_principal.as_deref()) {
                    (Some(sid), Some(current)) if sid.eq_ignore_ascii_case(current) => {
                        FlowOwner::RoutingUser
                    }
                    _ => FlowOwner::Refused("owner-unknown"),
                };
            }
            let Some(transport) = transport else {
                return FlowOwner::Refused("owner-unreadable");
            };
            let Some(owner) = self.lookup.owner_principal(client, destination, transport) else {
                return FlowOwner::Refused("owner-unknown");
            };
            if is_service_account(&owner) {
                return if routing_principal.as_ref().is_some_and(|routing| {
                    served.iter().any(|sid| sid.eq_ignore_ascii_case(routing))
                }) {
                    FlowOwner::RoutingUser
                } else {
                    FlowOwner::Refused("owner-unknown")
                };
            }
            let Some(principal) = served
                .into_iter()
                .find(|sid| sid.eq_ignore_ascii_case(&owner))
            else {
                return FlowOwner::Refused("owner-not-served");
            };
            identified_user = true;
            if routing_principal.as_deref() == Some(principal.as_str()) {
                FlowOwner::RoutingUser
            } else {
                FlowOwner::Principal(principal)
            }
        })();
        super::relay::FlowOwnerContext {
            owner,
            routing_principal,
            multiple_users,
            identified_user,
        }
    }

    fn several_served(&self) -> bool {
        (self.served)().len() >= 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fqdn_cache_lookup::MockFqdnCacheLookup;
    use crate::per_sid_orchestrator::ActiveRulesSnapshot;
    use nrr_domain::canonical::{
        CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
    };
    use nrr_domain::RuleId;
    use std::net::Ipv4Addr;

    struct ChangingDns(std::sync::atomic::AtomicUsize, u32);

    impl DnsResolverPort for ChangingDns {
        fn resolve(
            &self,
            hostname: &str,
            _: AddressFamily,
        ) -> Result<nrr_platform_api::dns::ResolvedRecord, nrr_platform_api::dns::DnsResolverError>
        {
            let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(nrr_platform_api::dns::ResolvedRecord {
                canonical_hostname: nrr_platform_api::dns::canonicalize_hostname(hostname),
                addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, (n % 256) as u8))],
                ttl_seconds: Some(self.1),
            })
        }
    }

    fn memo_fixture(
        ttl: u32,
    ) -> (
        Arc<ChangingDns>,
        ConfirmedNameResolver,
        crate::fqdn_cache_lookup::SqliteFqdnCacheLookup,
    ) {
        use nrr_domain::decision_lookup::FreshnessThresholds;
        use nrr_storage::migration::SqliteMigrationRunner;
        use nrr_storage::repository::MigrationRunner;
        use nrr_storage::store::SqliteCacheStore;
        let conn = rusqlite::Connection::open_in_memory().expect("open");
        let runner = SqliteMigrationRunner::for_cache_db(conn);
        runner.run_pending_migrations().expect("migrate");
        let cache: Arc<Mutex<dyn CacheRepository + Send>> =
            Arc::new(Mutex::new(SqliteCacheStore::new(
                runner.into_connection(),
                FreshnessThresholds::default_production(),
            )));
        let dns = Arc::new(ChangingDns(Default::default(), ttl));
        let lookup = crate::fqdn_cache_lookup::SqliteFqdnCacheLookup::new(
            Arc::clone(&cache),
            FreshnessThresholds::default_production(),
        );
        let scoped_dns = Arc::clone(&dns);
        let resolver = ConfirmedNameResolver::new(dns.clone(), cache).with_scoped_secondary(
            Arc::new(|_| {
                Some(crate::dns_egress::SecondarySource {
                    address: Ipv4Addr::new(10, 0, 0, 1),
                    interface_index: std::num::NonZeroU32::new(1).expect("index"),
                })
            }),
            Arc::new(move |hostname, _| scoped_dns.resolve(hostname, AddressFamily::Ipv4).ok()),
        );
        (dns, resolver, lookup)
    }

    #[test]
    fn opposite_books_resolve_primary_without_the_shared_machine_or_the_other_users_dns() {
        let (shared, mut resolver, lookup) = memo_fixture(60);
        resolver.scoped_primary = Some(Arc::new(|_, owner| {
            Some(if owner == "primary-user" {
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))]
            } else {
                Vec::new()
            })
        }));
        let secondary =
            resolver.resolve_for("same.example", Some("vpn-user"), RouteRole::Secondary);
        let foreign = SocketAddr::new(secondary[0], 443);
        let mut target = crate::fake_ip::dialer::UpstreamTarget::at(
            "same.example".into(),
            foreign,
            RouteRole::Primary,
        );
        target.verified_primary = true;
        target.owner = Some("primary-user".into());
        let dialer =
            crate::fake_ip::dialer::SystemRelayDialer::new().with_name_resolver(Arc::new(resolver));
        let expected = vec![SocketAddr::from(([192, 0, 2, 99], 443))];
        assert_eq!(
            dialer
                .candidate_addresses(&target)
                .expect("cold lookup or warm foreign address"),
            expected
        );
        target.address = None;
        assert_eq!(
            dialer.candidate_addresses(&target).expect("cold lookup"),
            expected
        );
        target.address = Some(foreign);
        target.owner = Some("unserved".into());
        assert!(
            dialer.candidate_addresses(&target).is_err(),
            "a refused owner cannot reuse the other user's cached address"
        );
        assert_eq!(
            shared.0.load(Ordering::SeqCst),
            1,
            "only the scoped Secondary fixture queries this server"
        );
        assert!(lookup.ips_for_hostname("same.example").is_empty());
    }

    #[test]
    fn confirmed_secondary_answers_are_stored_only_for_their_owner() {
        let (_, resolver, _) = memo_fixture(60);
        let resolver = resolver.with_principal_cache();
        let alice = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        let bob = resolver.resolve_for("example.com", Some("S-1-5-21-2"), RouteRole::Secondary);
        let cache = resolver.cache.lock().expect("cache");
        for (sid, expected) in [("S-1-5-21-1", alice), ("S-1-5-21-2", bob)] {
            let rows = cache
                .resolutions_for(sid, "example.com")
                .expect("scoped read");
            let actual: Vec<_> = rows.into_iter().flat_map(|row| row.resolved_ips).collect();
            assert!(!expected.is_empty());
            assert_eq!(actual, expected);
        }
        assert!(cache.snapshot_resolutions().expect("legacy").is_empty());
    }

    #[test]
    fn scoped_resolution_without_a_bound_provider_never_uses_shared_dns() {
        let (dns, resolver, _) = memo_fixture(60);
        let resolver = resolver.with_principal_cache();
        assert!(resolver
            .resolve_for("example.com", None, RouteRole::Primary)
            .is_empty());
        assert!(resolver
            .resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Primary)
            .is_empty());
        assert_eq!(dns.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn owner_memo_separates_users_and_routes_and_canonicalizes_names() {
        let (dns, resolver, lookup) = memo_fixture(60);
        let alice = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        assert_eq!(
            alice,
            resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary)
        );
        let bob = resolver.resolve_for("example.com", Some("S-1-5-21-2"), RouteRole::Secondary);
        let primary = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Primary);
        assert_ne!(alice, bob);
        assert_ne!(alice, primary);
        assert_eq!(dns.0.load(Ordering::SeqCst), 3);
        assert!(
            lookup.ips_for_hostname("example.com").is_empty(),
            "personal answers must not enter the shared database"
        );
    }

    #[test]
    fn owner_memo_canonicalizes_equivalent_names() {
        let (dns, resolver, _) = memo_fixture(60);
        let first = resolver.resolve_for("Example.COM.", Some("S-1-5-21-1"), RouteRole::Secondary);
        let second = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        assert_eq!(first, second);
        assert_eq!(dns.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn owner_memo_does_not_reuse_answers_after_policy_changes() {
        let (dns, resolver, _) = memo_fixture(60);
        let generation = Arc::new(AtomicU64::new(1));
        let stamp = Arc::clone(&generation);
        let resolver = resolver.with_policy_stamp(Arc::new(move || stamp.load(Ordering::SeqCst)));
        let first = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        generation.store(2, Ordering::SeqCst);
        let second = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        assert_ne!(first, second, "a changed policy must trigger a new lookup");
        assert_eq!(dns.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn owner_answer_is_discarded_when_policy_changes_during_lookup() {
        struct ChangingPolicyDns(Arc<AtomicU64>);
        impl DnsResolverPort for ChangingPolicyDns {
            fn resolve(
                &self,
                hostname: &str,
                _: AddressFamily,
            ) -> Result<
                nrr_platform_api::dns::ResolvedRecord,
                nrr_platform_api::dns::DnsResolverError,
            > {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(nrr_platform_api::dns::ResolvedRecord {
                    canonical_hostname: hostname.to_owned(),
                    addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                    ttl_seconds: Some(60),
                })
            }
        }
        let (_, mut resolver, _) = memo_fixture(60);
        let generation = Arc::new(AtomicU64::new(1));
        let dns = Arc::new(ChangingPolicyDns(Arc::clone(&generation)));
        resolver.resolver = dns.clone();
        resolver.scoped_secondary = Some(Arc::new(move |hostname, _| {
            dns.resolve(hostname, AddressFamily::Ipv4).ok()
        }));
        let stamp = Arc::clone(&generation);
        let resolver = resolver.with_policy_stamp(Arc::new(move || stamp.load(Ordering::SeqCst)));
        assert!(resolver
            .resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary)
            .is_empty());
    }

    #[test]
    fn owner_memo_does_not_reuse_an_answer_after_secondary_changes() {
        let (dns, mut resolver, _) = memo_fixture(60);
        let source = Arc::new(Mutex::new(Some(crate::dns_egress::SecondarySource {
            address: Ipv4Addr::new(10, 0, 0, 1),
            interface_index: std::num::NonZeroU32::new(1).expect("index"),
        })));
        let live = Arc::clone(&source);
        resolver.secondary_source = Some(Arc::new(move |_| {
            *live.lock().unwrap_or_else(|p| p.into_inner())
        }));
        let first = resolver.resolve_for("example.com", Some("alice"), RouteRole::Secondary);
        *source.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(crate::dns_egress::SecondarySource {
                address: Ipv4Addr::new(10, 0, 0, 2),
                interface_index: std::num::NonZeroU32::new(2).expect("index"),
            });
        let second = resolver.resolve_for("example.com", Some("alice"), RouteRole::Secondary);
        assert_ne!(first, second);
        *source.lock().unwrap_or_else(|p| p.into_inner()) = None;
        assert!(resolver
            .resolve_for("example.com", Some("alice"), RouteRole::Secondary)
            .is_empty());
        assert_eq!(dns.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn secondary_without_scoped_resolver_never_uses_shared_dns() {
        let (dns, mut resolver, _) = memo_fixture(60);
        resolver.scoped_secondary = None;
        assert!(resolver
            .resolve_for("example.com", Some("alice"), RouteRole::Secondary)
            .is_empty());
        assert_eq!(dns.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn secondary_without_an_owner_never_uses_shared_dns() {
        let (dns, resolver, _) = memo_fixture(60);
        let personal =
            resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        let unknown = resolver.resolve_for("example.com", None, RouteRole::Secondary);
        let again = resolver.resolve_for("example.com", None, RouteRole::Secondary);
        assert!(!personal.is_empty());
        assert!(unknown.is_empty());
        assert!(again.is_empty());
        assert_eq!(dns.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn owner_memo_does_not_extend_zero_dns_ttl() {
        let (dns, resolver, _) = memo_fixture(0);
        let _ = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        let _ = resolver.resolve_for("example.com", Some("S-1-5-21-1"), RouteRole::Secondary);
        assert_eq!(dns.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn owner_memo_is_bounded_across_users_and_routes() {
        let (dns, resolver, _) = memo_fixture(60);
        for n in 0..=NAME_MEMO_CAP {
            let _ = resolver.resolve_for(
                &format!("h{n}.example"),
                Some(if n % 2 == 0 {
                    "S-1-5-21-1"
                } else {
                    "S-1-5-21-2"
                }),
                RouteRole::Secondary,
            );
        }
        let _ = resolver.resolve_for("h0.example", Some("S-1-5-21-1"), RouteRole::Secondary);
        assert_eq!(dns.0.load(Ordering::SeqCst), NAME_MEMO_CAP + 2);
    }

    /// `on_flow_opened` runs while a TCP connection is being established, so it
    /// must hand the fact over and return without waiting on SID resolution or
    /// the global ledger mutex — the same mutex the discovery tick holds through
    /// tens of thousands of qualify calls. A backlog must cost observations,
    /// never connections.
    #[test]
    fn a_flow_notice_never_waits_on_the_worker() {
        use super::super::stack::FlowObserver;
        use crate::auto_rules::{AutoRulesEngine, InMemoryDismissalStore, InMemoryPendingStore};
        use crate::per_sid_orchestrator::{NoopRulesProvider, RulesProvider};
        use nrr_storage::auto_rules::AutoRulesMode;
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};

        let engine = Arc::new(AutoRulesEngine::new(
            Arc::new(NoopRulesProvider) as Arc<dyn RulesProvider>,
            Arc::new(|_: &str| AutoRulesMode::Off),
            Arc::new(InMemoryDismissalStore::new()),
            Arc::new(InMemoryPendingStore::new()),
            SystemTime::UNIX_EPOCH,
        ));

        // A slow worker, not a stuck one: a regression here has to FAIL the
        // time assertion below, not hang the suite waiting for a lock.
        let active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync> = Arc::new(|| {
            std::thread::sleep(Duration::from_millis(20));
            Some("S-1-5-21-test".to_owned())
        });
        let observer = FlowActivityObserver::new(engine, active_sid, None);

        let addr: SocketAddr = "127.0.0.1:443".parse().expect("addr");
        let notices = FLOW_NOTICE_QUEUE_DEPTH * 2;
        let started = Instant::now();
        for _ in 0..notices {
            observer.on_flow_opened(addr, addr, "cdn.example.net", None);
        }
        let elapsed = started.elapsed();

        // Doing the work inline would have cost `notices * 20 ms` — ten seconds
        // of connection latency for this many flows.
        assert!(
            elapsed < Duration::from_secs(2),
            "the connection path blocked for {elapsed:?} behind a slow observer",
        );
        assert!(
            observer.dropped.load(Ordering::Relaxed) > 0,
            "a full queue must drop notices, not wait",
        );
    }

    #[test]
    fn a_relayed_flow_teaches_its_owners_book_not_the_routing_users() {
        let routing = || Some("S-1-5-21-ALICE".to_owned());
        assert_eq!(
            notice_principal(Some("S-1-5-21-BOB".to_owned()), &routing).as_deref(),
            Some("S-1-5-21-BOB"),
        );
        assert_eq!(
            notice_principal(None, &routing).as_deref(),
            Some("S-1-5-21-ALICE"),
        );
    }

    #[test]
    fn cache_resolver_returns_cached_v4_addresses() {
        let cache = Arc::new(MockFqdnCacheLookup::new());
        cache.set_ips(
            "assistant.example",
            vec![
                Ipv4Addr::new(203, 0, 113, 140),
                Ipv4Addr::new(203, 0, 113, 141),
            ],
        );
        let resolver = CacheUpstreamResolver::new(cache);
        assert_eq!(
            resolver.addresses_for("assistant.example"),
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 140)),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 141)),
            ]
        );
        // An un-cached host yields nothing — the relay then fails the flow closed
        // rather than dialling a guess.
        assert!(resolver.addresses_for("unknown.example").is_empty());
    }

    struct FakeRules {
        primary: CanonicalRuleSet,
        secondary: CanonicalRuleSet,
    }

    #[test]
    fn owner_flow_dns_distinguishes_a_missing_policy_from_an_unreadable_one() {
        struct Books;
        impl RulesProvider for Books {
            fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
                None
            }

            fn rules_read_for(&self, sid: &str) -> crate::per_sid_orchestrator::RulesRead {
                use crate::per_sid_orchestrator::RulesRead;
                match sid {
                    "empty" => RulesRead::NoPolicy,
                    _ => RulesRead::Unreadable("read failed".into()),
                }
            }
        }
        let routes = RuleBookRouteSelector::new(Arc::new(Books), Arc::new(|| None));
        for (sid, expected) in [("empty", Some(RouteRole::Primary)), ("unreadable", None)] {
            assert_eq!(
                routes.route_for_principal(sid, "protected.example"),
                expected
            );
            assert_eq!(routes.book_for(Some(sid))("protected.example"), expected);
        }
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

    /// The book it holds now, counting every read of it.
    struct CountingBook {
        book: Mutex<CanonicalRuleBook>,
        reads: std::sync::atomic::AtomicUsize,
    }
    impl CountingBook {
        fn routing(secondary_host: &str) -> CanonicalRuleBook {
            CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(Vec::new()),
                secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", secondary_host)]),
            }
        }
        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl RulesProvider for CountingBook {
        fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
            None
        }
        fn active_rules_for(&self, _principal: &str) -> Option<ActiveRulesSnapshot> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(ActiveRulesSnapshot {
                rule_book: self.book.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            })
        }
    }

    /// A relayed flow costs no read of the rule store while the books hold:
    /// the store sits behind the lock every writer takes, and a flow waiting
    /// on it is a stalled connection. A rule change reaches the next flow.
    #[test]
    fn a_relayed_flow_reads_the_rule_store_only_when_the_books_moved() {
        let rules = Arc::new(CountingBook {
            book: Mutex::new(CountingBook::routing("tunnel.example")),
            reads: Default::default(),
        });
        let stamp = Arc::new(AtomicU64::new(1));
        let seen = Arc::clone(&stamp);
        let selector = RuleBookRouteSelector::new(
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            Arc::new(|| Some("S-1-5-21-1".to_owned())),
        )
        .with_books_stamp(Arc::new(move || seen.load(Ordering::SeqCst)));

        for _ in 0..20 {
            assert_eq!(
                selector.route_for("tunnel.example"),
                Some(RouteRole::Secondary)
            );
            assert_eq!(
                selector.route_for_principal("S-1-5-21-1", "other.example"),
                Some(RouteRole::Primary)
            );
            assert!(!selector.held_only_by_public_zone("tunnel.example"));
            assert_eq!(
                selector.book_for(None)("tunnel.example"),
                Some(RouteRole::Secondary)
            );
        }
        assert_eq!(rules.reads(), 1, "one read for 80 flows");

        *rules.book.lock().unwrap_or_else(|p| p.into_inner()) =
            CountingBook::routing("elsewhere.example");
        stamp.store(2, Ordering::SeqCst);
        assert_eq!(
            selector.route_for("tunnel.example"),
            Some(RouteRole::Primary),
            "the changed book is the one a flow takes"
        );
        assert_eq!(rules.reads(), 2);
    }

    fn selector_for(secondary_host: &str, sid: Option<&'static str>) -> RuleBookRouteSelector {
        let rules = Arc::new(FakeRules {
            primary: CanonicalRuleSet::from_rules(vec![exact_rule("r-p", "primary.example")]),
            secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", secondary_host)]),
        });
        RuleBookRouteSelector::new(rules, Arc::new(move || sid.map(str::to_string)))
    }

    #[test]
    fn route_selector_steers_secondary_hosts_and_defaults_others_to_primary() {
        let selector = selector_for("assistant.example", Some("S-1-5-21-1"));
        assert_eq!(
            selector.route_for("assistant.example"),
            Some(RouteRole::Secondary)
        );
        // A primary-only rule host, and an unmatched host, both take the primary.
        assert_eq!(
            selector.route_for("primary.example"),
            Some(RouteRole::Primary)
        );
        assert_eq!(
            selector.route_for("random.example.net"),
            Some(RouteRole::Primary)
        );
    }

    #[test]
    fn route_selector_defaults_to_primary_with_no_active_principal() {
        let selector = selector_for("assistant.example", None);
        assert_eq!(
            selector.route_for("assistant.example"),
            Some(RouteRole::Primary)
        );
    }

    /// The routing user's own block holds on the relay path too: a host moved
    /// to Block keeps its virtual address for a while, and without this the
    /// relay dialled it over the primary where no filter of theirs looks.
    #[test]
    fn the_routing_users_block_refuses_the_host_like_any_other_users() {
        let mut blocked = exact_rule("r-b", "bank.example");
        blocked.action = nrr_domain::RuleAction::Block;
        let rules = Arc::new(FakeRules {
            primary: CanonicalRuleSet::from_rules(vec![
                blocked,
                suffix_rule("r-w", "wide.example", nrr_domain::RuleAction::Block),
                exact_rule("r-n", "open.wide.example"),
            ]),
            secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "tunnel.example")]),
        });
        let selector =
            RuleBookRouteSelector::new(rules, Arc::new(|| Some("S-1-5-21-1".to_owned())));

        assert_eq!(selector.route_for("bank.example"), None);
        assert_eq!(selector.route_for("deep.wide.example"), None);
        assert_eq!(
            selector.route_for("open.wide.example"),
            Some(RouteRole::Primary)
        );
        assert_eq!(
            selector.route_for("tunnel.example"),
            Some(RouteRole::Secondary)
        );
        assert_eq!(
            selector.route_for_principal("S-1-5-21-1", "bank.example"),
            None,
            "the same answer whichever path asks"
        );
        let routing = selector.book_for(None);
        assert_eq!(routing("bank.example"), None);
        assert_eq!(routing("tunnel.example"), Some(RouteRole::Secondary));
        assert_eq!(
            selector.book_for(Some("S-1-5-21-1"))("deep.wide.example"),
            None
        );
    }

    /// A paused user's rule host is dialled over the primary, block or route:
    /// pause takes every filter and route of theirs down, and the relay is the
    /// one path that kept carrying it over the tunnel.
    #[test]
    fn a_paused_users_hosts_take_the_primary_until_they_resume() {
        let mut blocked = exact_rule("r-b", "bank.example");
        blocked.action = nrr_domain::RuleAction::Block;
        let rules = Arc::new(FakeRules {
            primary: CanonicalRuleSet::from_rules(vec![blocked]),
            secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "tunnel.example")]),
        });
        let paused = Arc::new(crate::routing_pause::PausedPrincipals::default());
        let selector =
            RuleBookRouteSelector::new(rules, Arc::new(|| Some("S-1-5-21-1".to_owned())))
                .with_paused(Arc::clone(&paused));
        let unpaused_stamp = selector.policy_stamp();

        crate::routing_pause::PausedPrincipals::set_for_test(&paused, "S-1-5-21-1", true);
        assert_ne!(
            selector.policy_stamp(),
            unpaused_stamp,
            "held flows are re-decided"
        );
        assert_eq!(
            selector.route_for("tunnel.example"),
            Some(RouteRole::Primary)
        );
        assert_eq!(selector.route_for("bank.example"), Some(RouteRole::Primary));
        assert_eq!(
            selector.route_for_principal("S-1-5-21-1", "tunnel.example"),
            Some(RouteRole::Primary)
        );
        assert_eq!(
            selector.book_for(None)("tunnel.example"),
            Some(RouteRole::Primary)
        );

        crate::routing_pause::PausedPrincipals::set_for_test(&paused, "S-1-5-21-1", false);
        assert_eq!(
            selector.route_for("tunnel.example"),
            Some(RouteRole::Secondary)
        );
    }

    /// `example.*` on the secondary yields where the primary names
    /// `*.example.by` outright, exactly as the engine decides.
    #[test]
    fn a_site_any_zone_rule_yields_to_a_rule_naming_its_zone() {
        let site = CanonicalRule {
            address_match: Some(CanonicalAddressMatch::AnyZoneDomain("example".into())),
            ..exact_rule("r-site", "unused.example")
        };
        let book = CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![suffix_rule(
                "r-by",
                "example.by",
                nrr_domain::RuleAction::Route,
            )]),
            secondary: CanonicalRuleSet::from_rules(vec![site]),
        };

        assert_eq!(
            route_in_book(Some(&book), "www.example.by"),
            Some(RouteRole::Primary)
        );
        assert_eq!(
            route_in_book(Some(&book), "www.example.de"),
            Some(RouteRole::Secondary)
        );
    }

    fn suffix_rule(id: &str, suffix: &str, action: nrr_domain::RuleAction) -> CanonicalRule {
        CanonicalRule {
            address_match: Some(CanonicalAddressMatch::SuffixDomain(suffix.into())),
            action,
            ..exact_rule(id, "unused.example")
        }
    }

    /// Each served user's flow takes that user's book: the blocks in it hold
    /// even though the relay's own dial passes every user's filters, and the
    /// narrower rule still beats the wider block.
    #[test]
    fn another_users_book_routes_and_blocks_their_flow() {
        let mut blocked = exact_rule("r-b", "blocked.example");
        blocked.action = nrr_domain::RuleAction::Block;
        let rules = Arc::new(FakeRules {
            primary: CanonicalRuleSet::from_rules(vec![
                blocked,
                suffix_rule("r-w", "wide.example", nrr_domain::RuleAction::Block),
                exact_rule("r-n", "open.wide.example"),
            ]),
            secondary: CanonicalRuleSet::from_rules(vec![exact_rule("r-s", "tunnel.example")]),
        });
        let selector = RuleBookRouteSelector::new(rules, Arc::new(|| None::<String>));

        let route = |host| selector.route_for_principal("S-1-5-21-2", host);
        assert_eq!(route("tunnel.example"), Some(RouteRole::Secondary));
        assert_eq!(route("blocked.example"), None);
        assert_eq!(route("deep.wide.example"), None);
        assert_eq!(route("open.wide.example"), Some(RouteRole::Primary));
        assert_eq!(route("elsewhere.example"), Some(RouteRole::Primary));
    }

    /// The narrower rule wins in the relay as in the engine: a main-route rule
    /// for one host under a wider additional-route one keeps that host on the
    /// main link, and the wider rule still takes its other hosts.
    #[test]
    fn a_narrower_main_route_rule_beats_a_wider_additional_one() {
        let book = CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![exact_rule("r-p", "mail.example.com")]),
            secondary: CanonicalRuleSet::from_rules(vec![suffix_rule(
                "r-s",
                "example.com",
                nrr_domain::RuleAction::Route,
            )]),
        };
        assert_eq!(
            route_in_book(Some(&book), "mail.example.com"),
            Some(RouteRole::Primary)
        );
        assert_eq!(
            route_in_book(Some(&book), "www.example.com"),
            Some(RouteRole::Secondary)
        );
    }

    fn owners(
        served: &'static [&'static str],
        lookup: Arc<MockFlowOwnerLookup>,
    ) -> ServedFlowOwners {
        ServedFlowOwners::new(
            lookup,
            Arc::new(move || served.iter().map(|s| s.to_string()).collect()),
            Arc::new(move || served.first().map(|s| s.to_string())),
        )
    }

    use nrr_platform_api::MockFlowOwnerLookup;

    /// With two users served, a flow is carried for its own owner, a service
    /// account follows the routing user, and a flow nobody can be named for
    /// is refused rather than carried by somebody else's rules.
    #[test]
    fn a_flow_is_carried_for_its_owner_when_two_users_are_served() {
        let fake: SocketAddr = "198.18.0.9:443".parse().expect("addr");
        let a: SocketAddr = "10.0.0.2:50001".parse().expect("addr");
        let b: SocketAddr = "10.0.0.2:50002".parse().expect("addr");
        let svc: SocketAddr = "10.0.0.2:50003".parse().expect("addr");
        let ghost: SocketAddr = "10.0.0.2:50004".parse().expect("addr");
        let stranger: SocketAddr = "10.0.0.2:50005".parse().expect("addr");
        let lookup = Arc::new(MockFlowOwnerLookup::new());
        lookup.set_principal(a, FlowTransport::Tcp, "S-1-5-21-1");
        lookup.set_principal(b, FlowTransport::Tcp, "S-1-5-21-2");
        lookup.set_principal(svc, FlowTransport::Tcp, "S-1-5-18");
        lookup.set_principal(stranger, FlowTransport::Tcp, "S-1-5-21-9");
        let owners = owners(&["S-1-5-21-1", "S-1-5-21-2"], lookup);
        assert!(owners.several_served(), "each user then has a share");

        let tcp = Some(FlowTransport::Tcp);
        assert_eq!(owners.owner_of(a, fake, tcp), FlowOwner::RoutingUser);
        assert!(owners.context_for(a, fake, tcp).identified_user);
        assert!(owners.context_for(b, fake, tcp).identified_user);
        assert!(!owners.context_for(svc, fake, tcp).identified_user);
        assert_eq!(
            owners.owner_of(b, fake, tcp),
            FlowOwner::Principal("S-1-5-21-2".into())
        );
        assert_eq!(owners.owner_of(svc, fake, tcp), FlowOwner::RoutingUser);
        assert!(matches!(
            owners.owner_of(ghost, fake, tcp),
            FlowOwner::Refused(_)
        ));
        assert!(matches!(
            owners.owner_of(stranger, fake, tcp),
            FlowOwner::Refused(_)
        ));
        assert!(matches!(
            owners.owner_of(b, fake, None),
            FlowOwner::Refused(_)
        ));
    }

    /// One user served: no lookup at all, whatever the table would say.
    #[test]
    fn a_single_user_machine_never_looks_an_owner_up() {
        let lookup = Arc::new(MockFlowOwnerLookup::new());
        let owners = owners(&["S-1-5-21-1"], Arc::clone(&lookup));
        let any: SocketAddr = "10.0.0.2:50001".parse().expect("addr");
        assert_eq!(owners.owner_of(any, any, None), FlowOwner::RoutingUser);
        assert_eq!(lookup.call_count(), 0);
        assert!(!owners.several_served(), "a sole user has the whole relay");
    }

    /// A new routing user brings another book for every `RoutingUser` flow,
    /// so the stamp the stack rechecks live flows on must move with them.
    #[test]
    fn the_stamp_moves_when_the_routing_user_changes() {
        let stamp = RoutingUserStamp::new(Duration::ZERO);
        let alice = stamp.current(|| Some("S-1-5-21-1".to_owned()));
        assert_eq!(alice, stamp.current(|| Some("S-1-5-21-1".to_owned())));
        let bob = stamp.current(|| Some("S-1-5-21-2".to_owned()));
        assert_ne!(alice, bob);
        let nobody = stamp.current(|| None);
        assert_ne!(nobody, alice);
        assert_ne!(nobody, bob);

        let current = Arc::new(Mutex::new(Some("S-1-5-21-1".to_owned())));
        let read = Arc::clone(&current);
        let mut selector = RuleBookRouteSelector::new(
            Arc::new(FakeRules {
                primary: CanonicalRuleSet::from_rules(Vec::new()),
                secondary: CanonicalRuleSet::from_rules(Vec::new()),
            }),
            Arc::new(move || read.lock().unwrap_or_else(|p| p.into_inner()).clone()),
        );
        selector.routing_user = RoutingUserStamp::new(Duration::ZERO);
        let before = selector.policy_stamp();
        *current.lock().unwrap_or_else(|p| p.into_inner()) = Some("S-1-5-21-2".to_owned());
        assert_ne!(selector.policy_stamp(), before);
    }

    /// The routing user is read under the session registry's lock: on the poll
    /// thread that is paid once per interval, not once per step.
    #[test]
    fn the_routing_user_is_not_reread_within_the_interval() {
        let stamp = RoutingUserStamp::new(Duration::from_secs(3600));
        let reads = std::cell::Cell::new(0u32);
        let first = stamp.current(|| {
            reads.set(reads.get() + 1);
            Some("S-1-5-21-1".to_owned())
        });
        let second = stamp.current(|| {
            reads.set(reads.get() + 1);
            Some("S-1-5-21-2".to_owned())
        });
        assert_eq!(reads.get(), 1);
        assert_eq!(first, second);
    }
}
