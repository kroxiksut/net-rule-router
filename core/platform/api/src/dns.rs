//! DNS resolver subsystem.
//!
//! Defines the platform-agnostic [`DnsResolverPort`] trait, the data
//! types that flow across it ([`ResolvedRecord`], [`DnsResolverError`]),
//! and a [`MockDnsResolver`] for unit tests. The real Windows
//! implementation backed by `DnsQuery_W` lives in `win32_dns`
//! (`nrr_platform_windows::dns::win32_dns`).
//!
//! ## Architectural seam
//!
//! `DnsResolverPort` is the single boundary between the service layer
//! and the OS resolver. Callers (the DNS refresh task, manual cache
//! refresh handlers) only ever see this trait — they never reach
//! Win32 directly. This keeps:
//!
//! - `nrr-service-runtime` testable without admin rights or live DNS,
//! - `cargo check --workspace` working on Linux/macOS CI,
//! - alternative resolver backends (DoH, system stub) plug-compatible
//!   for any future unsupported extension.
//!
//! ## Scope
//!
//! - IPv4 (`DNS_TYPE_A`) only. IPv6 (`AAAA`) is intentionally out of
//!   scope for the Free edition — see `crate::types` module docs.
//! - Synchronous, blocking calls. Callers wrap in their own threading
//!   model (the refresh task uses `build_dns_refresh_task` which
//!   runs on the supervisor tick thread).
//! - No DoH/DoT — uses the system resolver, honours `%SystemRoot%\\
//!   System32\\drivers\\etc\\hosts`, follows the configured DNS
//!   servers.

pub use nrr_domain::address_class::AddressFamily;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::Duration;

// ── DTOs ─────────────────────────────────────────────────────────────────────

/// Result of a successful address-record query.
///
/// All addresses share the queried hostname and belong to the family that was
/// asked for; `ttl_seconds` is the **minimum** TTL across the returned record
/// set so callers can use a single expiry timestamp without surprising the OS
/// resolver cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRecord {
    /// Canonical hostname queried. Normalised by the resolver: lower-
    /// cased, no trailing dot.
    pub canonical_hostname: String,
    /// Addresses returned by DNS, all of the requested family. Always
    /// non-empty in `Ok` results — empty answers are reported as
    /// [`DnsResolverError::NxDomain`] instead.
    pub addresses: Vec<IpAddr>,
    /// Minimum TTL (seconds) across returned records. `None` when the
    /// resolver could not surface a TTL (rare — system stub usually
    /// caps very small TTLs at a few seconds).
    pub ttl_seconds: Option<u32>,
}

/// Reasons a DNS resolution can fail.
///
/// The variants intentionally mirror the categories the storage
/// negative-cache schema understands (`nxdomain`, `resolve_failed`,
/// `unsupported_addr_family`) plus the engine-level errors that need
/// to be surfaced separately (timeout, refused) so callers can decide
/// on retry strategy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsResolverError {
    /// Hostname is syntactically invalid (empty, contains NUL, …).
    InvalidName { name: String },
    /// DNS returned NXDOMAIN — authoritative "this name does not
    /// exist". Cache as negative for the documented negative TTL.
    NxDomain { hostname: String },
    /// DNS query timed out. Transient — caller may retry.
    Timeout { hostname: String },
    /// DNS server refused the query (`REFUSED` rcode or transport
    /// error). Soft-failure — schedule retry.
    Refused { hostname: String, code: u32 },
    /// Network failure reaching the DNS server (cable unplugged,
    /// adapter down). Caller treats as transient.
    Network { hostname: String, code: u32 },
    /// The platform does not support DNS at all (non-Windows build
    /// returns this from the production resolver helpers).
    UnsupportedPlatform { reason: &'static str },
}

impl DnsResolverError {
    /// Returns the hostname the error applies to, when one was
    /// supplied. Useful for logging / negative-cache key derivation.
    pub fn hostname(&self) -> Option<&str> {
        match self {
            Self::InvalidName { name } => Some(name),
            Self::NxDomain { hostname }
            | Self::Timeout { hostname }
            | Self::Refused { hostname, .. }
            | Self::Network { hostname, .. } => Some(hostname),
            Self::UnsupportedPlatform { .. } => None,
        }
    }

    /// Returns `true` when the error is *authoritative* — the resolver
    /// is confident the name will not produce different results on
    /// immediate retry. Currently only `NxDomain` and `InvalidName`.
    pub fn is_authoritative(&self) -> bool {
        matches!(self, Self::NxDomain { .. } | Self::InvalidName { .. })
    }
}

// ── OS resolver-cache control ───────────────────────────────────────────────

/// Reasons an OS resolver-cache flush can fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsCacheFlushError {
    /// The OS API reported failure. `code` is the raw OS status when one
    /// is available, `0` when the API only reports a boolean failure.
    Failed { code: u32 },
    /// The platform has no flushable system resolver cache (or the
    /// mechanism is not implemented for this OS yet).
    Unsupported { reason: &'static str },
}

impl std::fmt::Display for DnsCacheFlushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed { code: 0 } => f.write_str("the OS refused to flush its DNS cache"),
            Self::Failed { code } => {
                write!(f, "the OS refused to flush its DNS cache (code {code})")
            }
            Self::Unsupported { reason } => {
                write!(f, "the OS DNS cache cannot be flushed here: {reason}")
            }
        }
    }
}

impl std::error::Error for DnsCacheFlushError {}

/// Control surface over the **OS-level** DNS resolver cache.
///
/// Why this port exists: suffix/zone rule
/// enforcement learns hostnames ONLY by observing live DNS queries
/// (ETW `Microsoft-Windows-DNS-Client` event 3008 on Windows). A host
/// resolved *before* the service started — or before a fail-closed
/// block-all armed — sits in the OS resolver cache, so subsequent
/// lookups never hit the wire, the observer never sees the name, the
/// FQDN cache never learns it, and the codegen never emits its permit.
/// Flushing the OS cache at those boundaries forces every next lookup
/// back onto the wire where the observer can see it.
///
/// Policy (when to flush) stays in `nrr-service-runtime`; this trait is
/// the per-OS mechanism only (policy/mechanism seam).
pub trait DnsCacheControlPort: Send + Sync {
    /// Flush the OS resolver cache. Idempotent; safe to call repeatedly.
    fn flush_resolver_cache(&self) -> Result<(), DnsCacheFlushError>;
}

/// Default no-op implementation: reports success without touching any
/// OS state. Used by tests and as the unwired default so the
/// orchestration layer never needs an `Option` dance.
#[derive(Debug, Default)]
pub struct NoopDnsCacheControl;

impl DnsCacheControlPort for NoopDnsCacheControl {
    fn flush_resolver_cache(&self) -> Result<(), DnsCacheFlushError> {
        Ok(())
    }
}

/// Test mock counting flush invocations. Always compiled (not
/// `#[cfg(test)]`) so dependent crates can use it in their tests, same
/// convention as [`MockDnsResolver`].
#[derive(Debug, Default)]
pub struct MockDnsCacheControl {
    flushes: std::sync::atomic::AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
}

impl MockDnsCacheControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of `flush_resolver_cache` calls since construction.
    pub fn flush_count(&self) -> usize {
        self.flushes.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Make subsequent flush calls fail (still counted).
    pub fn set_fail(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

impl DnsCacheControlPort for MockDnsCacheControl {
    fn flush_resolver_cache(&self) -> Result<(), DnsCacheFlushError> {
        self.flushes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err(DnsCacheFlushError::Failed { code: 0 })
        } else {
            Ok(())
        }
    }
}

// ── OS resolver-cache read ──────────────────────────────────────────────────

/// One entry read from the OS resolver cache: a hostname and the addresses
/// (`A` and `AAAA`) currently cached for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsCachedResolution {
    /// Canonical hostname (lower-cased, no trailing dot) as it appears in the
    /// OS cache.
    pub canonical_hostname: String,
    /// Addresses of both families the OS currently has cached for the
    /// hostname, an IPv4-mapped one as IPv4. May be empty when the cached
    /// entry is a negative/CNAME-only record; callers skip empties.
    pub addresses: Vec<IpAddr>,
}

/// Reasons an OS resolver-cache read can fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsCacheReadError {
    /// The OS API reported failure. `code` is the raw OS status when one is
    /// available, `0` when the API only reports a boolean/null failure.
    Failed { code: u32 },
    /// The platform has no readable system resolver cache (or the mechanism is
    /// not implemented for this OS yet).
    Unsupported { reason: &'static str },
}

impl std::fmt::Display for DnsCacheReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed { code: 0 } => f.write_str("the OS refused to list its DNS cache"),
            Self::Failed { code } => {
                write!(f, "the OS refused to list its DNS cache (code {code})")
            }
            Self::Unsupported { reason } => {
                write!(f, "the OS DNS cache cannot be read here: {reason}")
            }
        }
    }
}

impl std::error::Error for DnsCacheReadError {}

/// Read surface over the **OS-level** DNS resolver cache.
///
/// The complement to [`DnsCacheControlPort`]. Suffix/zone enforcement
/// learns hostnames only by observing live DNS queries (ETW event 3008 on
/// Windows). A host resolved *before* the service started — or served straight
/// from the OS resolver cache so no wire query ever fires — is invisible to the
/// observer, so its zone permit is never emitted and the catch-all blocks it.
/// Flushing (the control port) forces a re-query; reading (this port) is the
/// passive alternative — snapshot what the OS already resolved and seed the
/// FQDN cache with the rule-matching entries directly, no flush and no wire
/// round-trip.
///
/// Policy (which entries to keep, when to snapshot) stays in
/// `nrr-service-runtime`; this trait is the per-OS mechanism only
/// (policy/mechanism seam). Implementations MUST return hostnames in canonical
/// form (lower-case, no trailing dot) and MUST NOT block on the network.
pub trait DnsCacheReadPort: Send + Sync {
    /// Enumerate the address records currently in the OS resolver cache. The result
    /// is a point-in-time snapshot; entries with no address may be omitted or
    /// returned with an empty `addresses` vec.
    fn read_resolver_cache(&self) -> Result<Vec<OsCachedResolution>, DnsCacheReadError>;

    /// Like [`read_resolver_cache`](Self::read_resolver_cache) but only for names
    /// `keep` accepts. An implementation that pays a per-name OS call overrides
    /// this to filter before the call; the default filters the full snapshot.
    fn read_resolver_cache_matching(
        &self,
        keep: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<OsCachedResolution>, DnsCacheReadError> {
        let mut all = self.read_resolver_cache()?;
        all.retain(|e| keep(&e.canonical_hostname));
        Ok(all)
    }
}

/// Default no-op implementation: reports an empty cache. Used by tests and as
/// the unwired default so the orchestration layer never needs an `Option`
/// dance. (An empty snapshot is indistinguishable from "nothing cached", which
/// is the safe interpretation — the observer path still learns hosts.)
#[derive(Debug, Default)]
pub struct NoopDnsCacheRead;

impl DnsCacheReadPort for NoopDnsCacheRead {
    fn read_resolver_cache(&self) -> Result<Vec<OsCachedResolution>, DnsCacheReadError> {
        Ok(Vec::new())
    }
}

/// Test mock returning a preconfigured snapshot and counting reads. Always
/// compiled (not `#[cfg(test)]`) so dependent crates can use it in their tests,
/// same convention as [`MockDnsResolver`]/[`MockDnsCacheControl`].
#[derive(Debug, Default)]
pub struct MockDnsCacheRead {
    entries: Mutex<Vec<OsCachedResolution>>,
    reads: std::sync::atomic::AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
}

// Test-only mock: `Mutex::lock().unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl MockDnsCacheRead {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the snapshot the next `read_resolver_cache` returns.
    pub fn set_entries(&self, entries: Vec<OsCachedResolution>) {
        *self.entries.lock().unwrap() = entries;
    }

    /// Number of `read_resolver_cache` calls since construction.
    pub fn read_count(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Make subsequent reads fail (still counted).
    pub fn set_fail(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

// Test-only mock: lock-poisoning `unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl DnsCacheReadPort for MockDnsCacheRead {
    fn read_resolver_cache(&self) -> Result<Vec<OsCachedResolution>, DnsCacheReadError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(DnsCacheReadError::Failed { code: 0 });
        }
        Ok(self.entries.lock().unwrap().clone())
    }
}

// ── System upstream DNS servers ─────────────────────────────────────────────

/// One configured upstream DNS server together with the interface that carries
/// it. The interface matters because "reachable" is not the only question: a
/// resolver reached over a link the routing policy does not use answers for the
/// internet but not for that link's internal names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamDnsCandidate {
    /// OS interface index the server is configured on, when known.
    pub interface_index: Option<u32>,
    pub server: Ipv4Addr,
}

impl UpstreamDnsCandidate {
    pub fn new(interface_index: Option<u32>, server: Ipv4Addr) -> Self {
        Self {
            interface_index,
            server,
        }
    }
}

/// One configured upstream server of either family. The forwarding pool works
/// on this shape; [`UpstreamDnsCandidate`] is the IPv4 list the mechanisms
/// have always produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamDnsServer {
    pub interface_index: Option<u32>,
    pub server: IpAddr,
}

impl From<UpstreamDnsCandidate> for UpstreamDnsServer {
    fn from(c: UpstreamDnsCandidate) -> Self {
        Self {
            interface_index: c.interface_index,
            server: IpAddr::V4(c.server),
        }
    }
}

/// Enumerates the IPv4 DNS servers the OS is configured with, best first.
///
/// The loopback resolver forwards everything it does not intercept to one of
/// these, so a dead pick breaks name resolution machine-wide. Implementations
/// therefore return an ORDERED list of candidates rather than a single address:
/// which one is actually reachable is a policy question, decided by
/// `nrr-service-runtime` (it probes, prefers, and rotates), while enumeration is
/// the per-OS mechanism that lives here.
///
/// Implementations MUST exclude loopback/unspecified/broadcast addresses and
/// MUST NOT return servers belonging to interfaces that are down — a
/// disconnected adapter's stale static DNS is the classic way to end up
/// forwarding every query into a black hole.
pub trait SystemDnsServersPort: Send + Sync {
    /// Candidate upstream servers, most-preferred first. Empty when none can
    /// be determined — the caller MUST then leave the system resolver alone.
    fn upstream_candidates_v4(&self) -> Vec<UpstreamDnsCandidate>;

    /// [`Self::upstream_candidates_v4`] for a caller that must answer within
    /// `budget`: empty when the list is not known in time. An implementation
    /// that enumerates in place cannot stop a running command, so the default
    /// ignores the budget.
    fn upstream_candidates_v4_within(&self, _budget: Duration) -> Vec<UpstreamDnsCandidate> {
        self.upstream_candidates_v4()
    }

    /// The IPv6 servers, same rules as the IPv4 list. Empty by default: a
    /// mechanism that has not learned to read them offers none, and a network
    /// with DNS only over IPv6 is then one the caller cannot forward on.
    fn upstream_candidates_v6(&self) -> Vec<UpstreamDnsServer> {
        Vec::new()
    }

    /// [`Self::upstream_candidates_v6`] for a caller that must answer within
    /// `budget`: empty when the list is not known in time.
    fn upstream_candidates_v6_within(&self, _budget: Duration) -> Vec<UpstreamDnsServer> {
        self.upstream_candidates_v6()
    }

    /// Both families, IPv4 first: the caller probes, so order is a first guess.
    fn upstream_candidates(&self) -> Vec<UpstreamDnsServer> {
        let mut all: Vec<UpstreamDnsServer> = self
            .upstream_candidates_v4()
            .into_iter()
            .map(UpstreamDnsServer::from)
            .collect();
        all.extend(self.upstream_candidates_v6());
        all
    }

    /// [`Self::upstream_candidates_v4`] with a server listed once per link that
    /// offers it, for a caller that weighs the link: barring one link must not
    /// hide a server another link offers too. The plain lists keep each server
    /// once, since their callers query them in turn. A mechanism that reports
    /// one link per server keeps the default.
    fn upstream_candidates_v4_per_link(&self) -> Vec<UpstreamDnsCandidate> {
        self.upstream_candidates_v4()
    }

    /// The per-link IPv4 list when it is available within `budget`.
    /// A source without a bounded snapshot returns no candidates.
    fn upstream_candidates_v4_per_link_within(
        &self,
        _budget: Duration,
    ) -> Vec<UpstreamDnsCandidate> {
        Vec::new()
    }

    /// The IPv6 twin of [`Self::upstream_candidates_v4_per_link`].
    fn upstream_candidates_v6_per_link(&self) -> Vec<UpstreamDnsServer> {
        self.upstream_candidates_v6()
    }

    /// Both families per link, IPv4 first.
    fn upstream_candidates_per_link(&self) -> Vec<UpstreamDnsServer> {
        let mut all: Vec<UpstreamDnsServer> = self
            .upstream_candidates_v4_per_link()
            .into_iter()
            .map(UpstreamDnsServer::from)
            .collect();
        all.extend(self.upstream_candidates_v6_per_link());
        all
    }

    /// A lookup reached none of `servers` — every one ended in a network error
    /// or a timeout. An implementation that keeps a list may take this as the
    /// sign that its list is stale; a server that answered, even with an
    /// error, is not reported.
    fn report_all_unreachable(&self, _servers: &[UpstreamDnsCandidate]) {}
}

/// A shared port is the port: one list read by several owners needs no
/// forwarding wrapper of its own.
impl<T: SystemDnsServersPort + ?Sized> SystemDnsServersPort for std::sync::Arc<T> {
    fn upstream_candidates_v4(&self) -> Vec<UpstreamDnsCandidate> {
        (**self).upstream_candidates_v4()
    }

    fn upstream_candidates_v4_within(&self, budget: Duration) -> Vec<UpstreamDnsCandidate> {
        (**self).upstream_candidates_v4_within(budget)
    }

    fn upstream_candidates_v6(&self) -> Vec<UpstreamDnsServer> {
        (**self).upstream_candidates_v6()
    }

    fn upstream_candidates_v6_within(&self, budget: Duration) -> Vec<UpstreamDnsServer> {
        (**self).upstream_candidates_v6_within(budget)
    }

    fn upstream_candidates_v4_per_link(&self) -> Vec<UpstreamDnsCandidate> {
        (**self).upstream_candidates_v4_per_link()
    }

    fn upstream_candidates_v4_per_link_within(
        &self,
        budget: Duration,
    ) -> Vec<UpstreamDnsCandidate> {
        (**self).upstream_candidates_v4_per_link_within(budget)
    }

    fn upstream_candidates_v6_per_link(&self) -> Vec<UpstreamDnsServer> {
        (**self).upstream_candidates_v6_per_link()
    }

    fn report_all_unreachable(&self, servers: &[UpstreamDnsCandidate]) {
        (**self).report_all_unreachable(servers);
    }
}

/// Each server once, at the first link that offers it: the plain lists' shape
/// for a mechanism that reads its servers per link.
#[must_use]
pub fn once_per_server<T, K: PartialEq>(listed: Vec<T>, server: impl Fn(&T) -> K) -> Vec<T> {
    let mut out: Vec<T> = Vec::with_capacity(listed.len());
    for item in listed {
        if !out.iter().any(|kept| server(kept) == server(&item)) {
            out.push(item);
        }
    }
    out
}

/// Each `(link, server)` pair once: the per-link lists' shape.
#[must_use]
pub fn once_per_link<T: PartialEq>(listed: Vec<T>) -> Vec<T> {
    let mut out: Vec<T> = Vec::with_capacity(listed.len());
    for item in listed {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// Fixed candidate list. Production-usable as a manual override and the
/// standard stand-in in tests. Always compiled, same convention as the mocks
/// above.
#[derive(Debug, Default, Clone)]
pub struct StaticDnsServers {
    servers: Vec<UpstreamDnsCandidate>,
    servers_v6: Vec<UpstreamDnsServer>,
}

impl StaticDnsServers {
    /// Servers with no interface attribution — the shape tests use when the
    /// interface plays no part in what they exercise.
    pub fn new(servers: Vec<Ipv4Addr>) -> Self {
        Self {
            servers: servers
                .into_iter()
                .map(|ip| UpstreamDnsCandidate::new(None, ip))
                .collect(),
            servers_v6: Vec::new(),
        }
    }

    pub fn with_interfaces(servers: Vec<UpstreamDnsCandidate>) -> Self {
        Self {
            servers,
            servers_v6: Vec::new(),
        }
    }

    /// Add IPv6 servers with no interface attribution.
    pub fn with_v6(mut self, servers: Vec<std::net::Ipv6Addr>) -> Self {
        self.servers_v6 = servers
            .into_iter()
            .map(|ip| UpstreamDnsServer {
                interface_index: None,
                server: IpAddr::V6(ip),
            })
            .collect();
        self
    }
}

impl SystemDnsServersPort for StaticDnsServers {
    fn upstream_candidates_v4(&self) -> Vec<UpstreamDnsCandidate> {
        self.servers.clone()
    }

    fn upstream_candidates_v6(&self) -> Vec<UpstreamDnsServer> {
        self.servers_v6.clone()
    }
}

// ── Trait ────────────────────────────────────────────────────────────────────

/// Abstraction over a synchronous DNS resolver.
///
/// One implementation per platform; mocks for tests. Methods take
/// `&self` so the trait is `Sync` and can be shared via `Arc<dyn …>`
/// across the supervisor tick thread and ad-hoc IPC handler calls.
///
/// The family is an argument rather than a second method: a caller asks for
/// the one it is about to act on, so the intercept path never pays for a round
/// trip whose answer it would discard.
pub trait DnsResolverPort: Send + Sync {
    /// Resolve `hostname` to a set of addresses of `family` (`A` or `AAAA`).
    ///
    /// Implementations MUST normalise `hostname` to lower-case, no
    /// trailing dot before issuing the query and before populating
    /// [`ResolvedRecord::canonical_hostname`]. Empty hostnames or
    /// hostnames containing NUL bytes / characters that Win32 rejects
    /// MUST surface as [`DnsResolverError::InvalidName`]. Every returned
    /// address MUST belong to `family`.
    fn resolve(
        &self,
        hostname: &str,
        family: AddressFamily,
    ) -> Result<ResolvedRecord, DnsResolverError>;
}

// ── Mock implementation ─────────────────────────────────────────────────────

/// Test-only mock. Pre-configures per-hostname success / failure
/// results; any hostname not pre-configured returns
/// [`DnsResolverError::NxDomain`].
///
/// Always compiled (not `#[cfg(test)]`) so the service-runtime crate
/// can construct it in integration tests without re-implementing the
/// trait.
pub struct MockDnsResolver {
    inner: Mutex<MockState>,
}

#[derive(Default)]
struct MockState {
    responses: Vec<(String, Result<ResolvedRecord, DnsResolverError>)>,
    queries: Vec<String>,
}

// Test-only mock: `Mutex::lock().unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl MockDnsResolver {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MockState::default()),
        }
    }

    /// Configure a successful response for `hostname`. Last write
    /// wins. `hostname` is lower-cased before lookup so callers may
    /// pass it in any case.
    pub fn set_response(&self, hostname: &str, record: ResolvedRecord) {
        let mut s = self.inner.lock().unwrap();
        let canonical = canonicalize_hostname(hostname);
        s.responses.retain(|(h, _)| h != &canonical);
        s.responses.push((canonical, Ok(record)));
    }

    /// Configure an error response for `hostname`.
    pub fn set_error(&self, hostname: &str, error: DnsResolverError) {
        let mut s = self.inner.lock().unwrap();
        let canonical = canonicalize_hostname(hostname);
        s.responses.retain(|(h, _)| h != &canonical);
        s.responses.push((canonical, Err(error)));
    }

    /// Returns a snapshot of the hostnames passed to
    /// [`resolve`](DnsResolverPort::resolve) since construction.
    pub fn observed_queries(&self) -> Vec<String> {
        self.inner.lock().unwrap().queries.clone()
    }
}

impl Default for MockDnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

// Test-only mock: lock-poisoning `unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl DnsResolverPort for MockDnsResolver {
    /// Configured responses are keyed by hostname alone; the answer is then
    /// narrowed to `family`, so a fixture written for one family reads as
    /// "no records of that type" to the other — which is what a real resolver
    /// says about a name that has only `A`.
    fn resolve(
        &self,
        hostname: &str,
        family: AddressFamily,
    ) -> Result<ResolvedRecord, DnsResolverError> {
        let canonical = canonicalize_hostname(hostname);
        let mut s = self.inner.lock().unwrap();
        s.queries.push(canonical.clone());
        for (host, result) in s.responses.iter() {
            if host != &canonical {
                continue;
            }
            let Ok(record) = result else {
                return result.clone();
            };
            let addresses: Vec<IpAddr> = record
                .addresses
                .iter()
                .copied()
                .filter(|ip| family.holds(*ip))
                .collect();
            if addresses.is_empty() {
                return Err(DnsResolverError::NxDomain {
                    hostname: canonical,
                });
            }
            return Ok(ResolvedRecord {
                addresses,
                ..record.clone()
            });
        }
        Err(DnsResolverError::NxDomain {
            hostname: canonical,
        })
    }
}

/// Lower-case + strip trailing dot. Used by both [`MockDnsResolver`]
/// and the production Windows resolver (`WindowsDnsResolver`) to keep
/// the canonical hostname form consistent across implementations.
///
/// `pub` (rather than `pub(crate)`) so the `nrr-platform-windows`
/// re-export makes it visible to `win32_dns.rs`.
pub fn canonicalize_hostname(input: &str) -> String {
    let trimmed = input.trim_end_matches('.');
    trimmed.to_ascii_lowercase()
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_lowercases_and_strips_trailing_dot() {
        assert_eq!(canonicalize_hostname("Example.COM."), "example.com");
        assert_eq!(canonicalize_hostname("example.com"), "example.com");
        assert_eq!(canonicalize_hostname(""), "");
    }

    #[test]
    fn cache_read_matching_default_keeps_only_accepted_names() {
        let r = MockDnsCacheRead::new();
        let entry = |n: &str| OsCachedResolution {
            canonical_hostname: n.into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))],
        };
        r.set_entries(vec![entry("a.example"), entry("b.test")]);
        let got = r
            .read_resolver_cache_matching(&|n| n.ends_with(".example"))
            .expect("mock read");
        assert_eq!(got, vec![entry("a.example")]);
    }

    #[test]
    fn mock_default_response_is_nxdomain() {
        let r = MockDnsResolver::new();
        let err = r
            .resolve("nope.example", AddressFamily::Ipv4)
            .expect_err("unconfigured hostname must error");
        match err {
            DnsResolverError::NxDomain { hostname } => assert_eq!(hostname, "nope.example"),
            other => panic!("expected NxDomain, got {other:?}"),
        }
    }

    #[test]
    fn mock_records_observed_queries() {
        let r = MockDnsResolver::new();
        let _ = r.resolve("a.test", AddressFamily::Ipv4);
        let _ = r.resolve("B.test", AddressFamily::Ipv4);
        assert_eq!(
            r.observed_queries(),
            vec!["a.test".to_string(), "b.test".to_string()]
        );
    }

    #[test]
    fn mock_set_response_overwrites_previous() {
        let r = MockDnsResolver::new();
        let first = ResolvedRecord {
            canonical_hostname: "x.test".into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
            ttl_seconds: Some(60),
        };
        let second = ResolvedRecord {
            canonical_hostname: "x.test".into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))],
            ttl_seconds: Some(120),
        };
        r.set_response("x.test", first);
        r.set_response("x.test", second.clone());
        assert_eq!(r.resolve("x.test", AddressFamily::Ipv4).unwrap(), second);
    }

    /// A fixture written for one family must not answer the other: a name with
    /// only `A` records really does have no `AAAA`, and a mock that pretended
    /// otherwise would hide exactly the case the AAAA path exists to handle.
    #[test]
    fn mock_narrows_the_answer_to_the_asked_family() {
        let r = MockDnsResolver::new();
        r.set_response(
            "x.test",
            ResolvedRecord {
                canonical_hostname: "x.test".into(),
                addresses: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
                ttl_seconds: Some(60),
            },
        );
        assert!(r.resolve("x.test", AddressFamily::Ipv4).is_ok());
        assert!(matches!(
            r.resolve("x.test", AddressFamily::Ipv6),
            Err(DnsResolverError::NxDomain { .. })
        ));
    }

    #[test]
    fn mock_set_error_returns_configured_variant() {
        let r = MockDnsResolver::new();
        r.set_error(
            "down.test",
            DnsResolverError::Timeout {
                hostname: "down.test".into(),
            },
        );
        assert!(matches!(
            r.resolve("down.test", AddressFamily::Ipv4),
            Err(DnsResolverError::Timeout { .. })
        ));
    }

    #[test]
    fn mock_cache_control_counts_flushes_and_can_fail() {
        let c = MockDnsCacheControl::new();
        assert_eq!(c.flush_count(), 0);
        assert!(c.flush_resolver_cache().is_ok());
        c.set_fail(true);
        assert_eq!(
            c.flush_resolver_cache(),
            Err(DnsCacheFlushError::Failed { code: 0 })
        );
        assert_eq!(c.flush_count(), 2);
    }

    #[test]
    fn noop_cache_control_always_succeeds() {
        assert!(NoopDnsCacheControl.flush_resolver_cache().is_ok());
    }

    #[test]
    fn noop_cache_read_returns_empty() {
        assert_eq!(NoopDnsCacheRead.read_resolver_cache(), Ok(Vec::new()));
    }

    #[test]
    fn mock_cache_read_returns_configured_and_counts_and_can_fail() {
        let r = MockDnsCacheRead::new();
        assert_eq!(r.read_count(), 0);
        assert_eq!(r.read_resolver_cache(), Ok(Vec::new()));
        let entries = vec![OsCachedResolution {
            canonical_hostname: "shop.example".into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))],
        }];
        r.set_entries(entries.clone());
        assert_eq!(r.read_resolver_cache(), Ok(entries));
        r.set_fail(true);
        assert_eq!(
            r.read_resolver_cache(),
            Err(DnsCacheReadError::Failed { code: 0 })
        );
        assert_eq!(r.read_count(), 3);
    }

    #[test]
    fn error_is_authoritative_only_for_nxdomain_and_invalid() {
        assert!(DnsResolverError::NxDomain {
            hostname: "x".into()
        }
        .is_authoritative());
        assert!(DnsResolverError::InvalidName { name: "x".into() }.is_authoritative());
        assert!(!DnsResolverError::Timeout {
            hostname: "x".into()
        }
        .is_authoritative());
        assert!(!DnsResolverError::Network {
            hostname: "x".into(),
            code: 0
        }
        .is_authoritative());
    }
}
