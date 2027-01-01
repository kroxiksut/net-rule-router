//! production port impls for the local
//! DNS resolver.
//!
//! Thin adapters wiring the pure [`crate::dns_resolver`] handler to the real
//! service components — all already used by the seeder / observer, so the
//! resolver reuses the existing enforcement path rather than inventing one:
//!
//! - [`ActiveRuleHostOracle`] — rule matching via `rule_covers` (SSOT), over
//!   the rules a name index says can match.
//! - [`PortUpstreamResolver`] — upstream via the platform [`DnsResolverPort`].
//! - [`CacheFactSink`] — FQDN-cache upsert via [`CacheRepository`].
//!
//! The listener constructs these and hands them to
//! [`crate::dns_resolver::handle_a_query`].

mod doh;
#[cfg(feature = "fuzzing")]
pub use doh::fuzz_doh_headers;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use nrr_platform_api::dns::{DnsResolverError, DnsResolverPort, ResolvedRecord};
use nrr_platform_api::error::PlatformError;
use nrr_platform_api::own_traffic::{AsSocketHandle, SocketHandle};
use nrr_platform_api::source_link::pin_ipv4_to_interface;
use nrr_storage::dto::ResolutionEntry;
use nrr_storage::repository::CacheRepository;
use nrr_storage::resolution_source::StorageResolutionSource;

use crate::dns_address_sanity::{classify_answer, AnswerSanity};
use crate::dns_resolver::{
    FactSink, ReconcileOutcome, ResolveError, ResolvedAddresses, RuleHostOracle, SyncReconciler,
    UpstreamResolver,
};
use crate::managed_policy_transition::{ManagedDnsAuthority, ManagedDnsBinding, ManagedDnsScope};
use crate::net_filter::is_non_routable;
use crate::per_sid_orchestrator::{BookSource, RulesProvider, RulesRead};
use crate::recent_rule_addresses::RecentRuleAddressIndex;
use crate::secondary_address_owners::SecondaryAddressOwners;
use crate::supervised_runtime::RouteRecomputeHook;
use nrr_platform_api::dns::AddressFamily;

/// TTL (seconds) applied when the upstream record carries none — short, so a
/// rotating host re-installs enforcement soon after via TTL-driven re-query.
const DEFAULT_TTL_SECS: u32 = 300;

/// The users whose books the local resolver answers by, routing user first.
pub type ResolverPrincipalsFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Run one client query. Inside it every principals source is asked once on
/// this thread: a query consults the served users several times, and each ask
/// locks the session registry and copies the list.
pub fn one_query<R>(f: impl FnOnce() -> R) -> R {
    /// Restores the enclosing scope however `f` ends, a panic included.
    struct Restore(Option<QueryPrincipals>);
    impl Drop for Restore {
        fn drop(&mut self) {
            QUERY_PRINCIPALS.with(|scope| *scope.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(QUERY_PRINCIPALS.with(|scope| scope.replace(Some(Vec::new()))));
    f()
}

/// Each source's answer in the query this thread is handling, keyed by the
/// source's address (it outlives the query: its owner does).
type QueryPrincipals = Vec<(usize, std::rc::Rc<Vec<String>>)>;

thread_local! {
    static QUERY_PRINCIPALS: std::cell::RefCell<Option<QueryPrincipals>> =
        const { std::cell::RefCell::new(None) };
}

/// `principals`' answer, asked once per [`one_query`] (every time outside one).
fn with_principals<R>(principals: &ResolverPrincipalsFn, f: impl FnOnce(&[String]) -> R) -> R {
    let key = Arc::as_ptr(principals).cast::<()>() as usize;
    let remembered = QUERY_PRINCIPALS.with(|scope| {
        let scope = scope.borrow();
        let answers = scope.as_ref()?;
        Some(
            answers
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, list)| std::rc::Rc::clone(list)),
        )
    });
    match remembered {
        None => f(&principals()),
        Some(Some(list)) => f(&list),
        Some(None) => {
            let list = std::rc::Rc::new(principals());
            QUERY_PRINCIPALS.with(|scope| {
                if let Some(answers) = scope.borrow_mut().as_mut() {
                    answers.push((key, std::rc::Rc::clone(&list)));
                }
            });
            // The borrow is released: `f` may ask again, of this source or another.
            f(&list)
        }
    }
}

/// The routing user alone, for a wiring that names no served set.
pub fn principals_of_routing_user(
    active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync>,
) -> ResolverPrincipalsFn {
    Arc::new(move || active_sid().into_iter().collect())
}

/// [`RuleHostOracle`] over the served users' books: a query is a rule host iff
/// an enabled **secondary** rule of ANY served user matches it (same
/// `rule_set_matches` the DNS observer uses). A query carries no trace of who
/// asked — on Windows every program's query comes from the DNS Client service —
/// so the host's owners are the users whose rules name it. Only secondary rules
/// are enforced destinations, so a primary-only match is NOT a rule host.
pub struct ActiveRuleHostOracle {
    managed_dns: Option<ManagedRuleScope>,
    books: RememberedBooks,
    principals: ResolverPrincipalsFn,
    served_list_available: bool,
    paused: Option<Arc<crate::routing_pause::PausedPrincipals>>,
}

enum ManagedRuleScope {
    Authority(ManagedDnsAuthority),
    Oracle(Arc<dyn RuleHostOracle>),
}

/// Each user's rule book as last read: a DNS answer or a relayed flow must not
/// wait on the store's lock, which every writer holds.
pub(crate) struct RememberedBooks {
    rules_provider: Arc<dyn RulesProvider>,
    read_book: fn(&dyn RulesProvider, &str) -> Option<nrr_domain::canonical::CanonicalRuleBook>,
    /// Moves whenever an input the books are made of moves.
    books_stamp: Arc<dyn Fn() -> u64 + Send + Sync>,
    books: Arc<Mutex<HashMap<String, BookMemo>>>,
}

struct BookMemo {
    stamp: u64,
    read_at: Instant,
    book: Option<Arc<RememberedBook>>,
    /// A safety re-read runs beside the queries; at most one per user.
    refreshing: bool,
}

/// One user's book, its secondary rules indexed by name once per change.
pub(crate) struct RememberedBook {
    pub(crate) rule_book: nrr_domain::canonical::CanonicalRuleBook,
    secondary_names: crate::rule_host_index::RuleHostIndex,
    primary_names: crate::rule_host_index::RuleHostIndex,
}

impl RememberedBook {
    fn new(rule_book: nrr_domain::canonical::CanonicalRuleBook) -> Self {
        let secondary_names = crate::rule_host_index::RuleHostIndex::build(&rule_book.secondary);
        let primary_names = crate::rule_host_index::RuleHostIndex::build(&rule_book.primary);
        Self {
            rule_book,
            secondary_names,
            primary_names,
        }
    }

    /// An enabled secondary rule names `hostname`, as `rule_set_matches` says.
    pub(crate) fn names(&self, hostname: &str) -> bool {
        self.secondary_names
            .requires_secondary(hostname, &self.rule_book, &self.primary_names)
    }

    /// The secondary rules route `hostname` only through a public zone.
    pub(crate) fn held_only_by_public_zone(&self, hostname: &str) -> bool {
        crate::dns_observation_consumer::held_only_by_public_zone_among(
            hostname,
            self.secondary_names
                .candidates(hostname, &self.rule_book.secondary),
        )
    }
}

/// How long a remembered book is trusted with no event: a change that moves
/// no counter (a setting written beside the books) shows within this plus
/// one read of the store.
const BOOK_MEMO_TTL: Duration = Duration::from_secs(2);

impl RememberedBooks {
    pub(crate) fn new(rules_provider: Arc<dyn RulesProvider>) -> Self {
        Self {
            rules_provider,
            read_book: |rules, sid| rules.active_rules_for(sid).map(|s| s.rule_book),
            books_stamp: Arc::new(crate::production_rules_provider::books_stamp),
            books: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// A relay runs as the service. Only a confirmed absence of policy
    /// authorizes its default route when the user has no rules.
    pub(crate) fn for_relay(rules: Arc<dyn RulesProvider>) -> Self {
        let mut books = Self::new(rules);
        books.read_book = |rules, sid| match rules.rules_read_for(sid) {
            RulesRead::Rules(s) => Some(s.rule_book),
            RulesRead::NoPolicy => Some(Default::default()),
            RulesRead::Unreadable(_) => None,
        };
        books
    }

    pub(crate) fn set_books_stamp(&mut self, stamp: Arc<dyn Fn() -> u64 + Send + Sync>) {
        self.books_stamp = stamp;
        self.books
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// `principal`'s book: remembered while the stamp holds, else read once
    /// and remembered. A memo past its age still answers while it is re-read
    /// beside the query: the read waits on the store's lock.
    pub(crate) fn book_of(&self, principal: &str) -> Option<Arc<RememberedBook>> {
        self.book_of_at(principal, Instant::now())
    }

    pub(crate) fn read_current_book(
        &self,
        principal: &str,
    ) -> Option<nrr_domain::canonical::CanonicalRuleBook> {
        (self.read_book)(self.rules_provider.as_ref(), principal)
    }

    fn book_of_at(&self, principal: &str, now: Instant) -> Option<Arc<RememberedBook>> {
        let stamp = (self.books_stamp)();
        let refresh = {
            let mut books = self.books.lock().unwrap_or_else(PoisonError::into_inner);
            match books.get_mut(principal) {
                Some(memo) if memo.stamp == stamp => {
                    let due = now.saturating_duration_since(memo.read_at) >= BOOK_MEMO_TTL
                        && !memo.refreshing;
                    memo.refreshing |= due;
                    Some((memo.book.clone(), due))
                }
                _ => None,
            }
        };
        if let Some((book, due)) = refresh {
            if due {
                self.refresh_in_background(principal, stamp, now);
            }
            return book;
        }
        // Read with the memo unlocked: a hit for another user does not wait
        // on this read.
        let book = (self.read_book)(self.rules_provider.as_ref(), principal)
            .map(|book| Arc::new(RememberedBook::new(book)));
        let mut books = self.books.lock().unwrap_or_else(PoisonError::into_inner);
        // Users who left take their memos with them.
        if books.len() > 64 {
            books.clear();
        }
        books.insert(
            principal.to_owned(),
            BookMemo {
                stamp,
                read_at: now,
                book: book.clone(),
                refreshing: false,
            },
        );
        book
    }

    /// Re-read `principal`'s book as of `asked` on a worker. The memo is
    /// replaced only if nothing newer took its place meanwhile.
    fn refresh_in_background(&self, principal: &str, stamp: u64, asked: Instant) {
        /// Clears the flag however the worker ends: left set, the book would
        /// never be re-read again until the stamp moves.
        struct Done {
            books: Arc<Mutex<HashMap<String, BookMemo>>>,
            principal: String,
            stamp: u64,
        }
        impl Drop for Done {
            fn drop(&mut self) {
                let mut books = self.books.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(memo) = books.get_mut(&self.principal) {
                    if memo.stamp == self.stamp {
                        memo.refreshing = false;
                    }
                }
            }
        }
        let rules_provider = Arc::clone(&self.rules_provider);
        let read_book = self.read_book;
        let done = Done {
            books: Arc::clone(&self.books),
            principal: principal.to_owned(),
            stamp,
        };
        let spawned = std::thread::Builder::new()
            .name("nrr-dns-book-refresh".into())
            .spawn(move || {
                let book = read_book(rules_provider.as_ref(), &done.principal)
                    .map(|book| Arc::new(RememberedBook::new(book)));
                let mut books = done.books.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(memo) = books.get_mut(&done.principal) {
                    if memo.stamp == done.stamp && memo.read_at < asked {
                        memo.book = book;
                        memo.read_at = asked;
                    }
                }
                drop(books);
                drop(done);
            });
        // A failed spawn drops the closure and its `Done`: the next query
        // tries again, answered by the remembered book meanwhile.
        if let Err(e) = spawned {
            tracing::warn!(
                target: "nrr::dns-resolver",
                error = %e,
                "could not start the rule-book re-read; the remembered book stays in use",
            );
        }
    }
}

impl ActiveRuleHostOracle {
    pub fn new(
        rules_provider: Arc<dyn RulesProvider>,
        active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        Self {
            managed_dns: None,
            books: RememberedBooks::new(rules_provider),
            principals: principals_of_routing_user(active_sid),
            served_list_available: false,
            paused: None,
        }
    }

    /// The stamp the remembered books are checked against.
    #[must_use]
    pub fn with_books_stamp(mut self, stamp: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.books.set_books_stamp(stamp);
        self
    }

    /// Leave paused users out: their rule hosts resolve like any other name.
    #[must_use]
    pub fn with_paused(mut self, paused: Arc<crate::routing_pause::PausedPrincipals>) -> Self {
        self.paused = Some(paused);
        self
    }

    /// The served users who are not paused, handed to `f` without a copy.
    fn any_routing<R>(&self, f: impl FnOnce(&mut dyn Iterator<Item = &String>) -> R) -> R {
        with_principals(&self.principals, |principals| {
            let paused = self.paused.as_deref();
            let mut routing = principals
                .iter()
                .filter(|sid| paused.is_none_or(|p| !p.contains(sid)));
            f(&mut routing)
        })
    }

    /// Answer for every user in `served`, not only the routing one.
    #[must_use]
    pub fn with_served(mut self, served: ResolverPrincipalsFn) -> Self {
        self.principals = served;
        self.served_list_available = true;
        self
    }

    pub(crate) fn with_managed_dns(mut self, authority: ManagedDnsAuthority) -> Self {
        self.managed_dns = Some(ManagedRuleScope::Authority(authority));
        self
    }

    /// Use the egress oracle's publication and served-user scope for the local
    /// enforcement and leak-guard views as well as for the listener itself.
    pub(crate) fn with_managed_scope_from(mut self, oracle: Arc<dyn RuleHostOracle>) -> Self {
        self.managed_dns = Some(ManagedRuleScope::Oracle(oracle));
        self
    }

    /// The served users whose secondary rules name `hostname`.
    pub fn owners_of(&self, hostname: &str) -> Vec<String> {
        self.any_routing(|routing| {
            let mut owners = Vec::new();
            for sid in routing {
                if self.names(sid, hostname) {
                    owners.push(sid.clone());
                }
            }
            owners
        })
    }

    /// A redirect-wide decision must preserve possible protected names.
    /// Check the live books off the per-query path. A read failure, or an
    /// unavailable served-user list, cannot establish that the redirect is safe to lift.
    pub(crate) fn protected_dns_may_exist(&self) -> bool {
        use nrr_domain::canonical::CanonicalAddressMatch::{
            AnyZoneDomain, ExactFqdn, SuffixDomain, Zone,
        };
        with_principals(&self.principals, |principals| {
            principals.is_empty()
                || principals.iter().any(|sid| {
                    if self
                        .paused
                        .as_ref()
                        .is_some_and(|paused| paused.contains(sid))
                    {
                        return false;
                    }
                    match self.books.rules_provider.rules_read_for(sid) {
                        RulesRead::Rules(snapshot) => {
                            snapshot.rule_book.secondary.rules().iter().any(|rule| {
                                rule.enabled
                                    && matches!(
                                        rule.address_match,
                                        Some(
                                            ExactFqdn(_)
                                                | SuffixDomain(_)
                                                | AnyZoneDomain(_)
                                                | Zone(_)
                                        )
                                    )
                            })
                        }
                        RulesRead::NoPolicy => false,
                        RulesRead::Unreadable(_) => true,
                    }
                })
        })
    }

    fn names(&self, sid: &str, hostname: &str) -> bool {
        self.books
            .book_of(sid)
            .is_some_and(|book| book.names(hostname))
    }
}

impl RuleHostOracle for ActiveRuleHostOracle {
    fn managed_dns_scope(&self) -> ManagedDnsScope {
        let authority = match &self.managed_dns {
            None => return ManagedDnsScope::Independent,
            Some(ManagedRuleScope::Oracle(oracle)) => return oracle.managed_dns_scope(),
            Some(ManagedRuleScope::Authority(authority)) => authority,
        };
        let mut scope = authority.scope(|| {
            if !self.served_list_available {
                return None;
            }
            // A send or a reply cannot use the memo taken at query entry.
            let users = (self.principals)();
            if self
                .paused
                .as_ref()
                .is_some_and(|p| users.iter().any(|sid| p.contains(sid)))
            {
                return None;
            }
            Some(users)
        });
        if let ManagedDnsScope::Shared(grant) = &mut scope {
            grant.books_stamp = (self.books.books_stamp)();
        }
        scope
    }

    fn managed_requires_secondary(
        &self,
        binding: &ManagedDnsBinding,
        hostname: &str,
    ) -> Option<bool> {
        let (first, rest) = binding.users.split_first()?;
        let required = self.books.book_of(first)?.names(hostname);
        for sid in rest {
            if self.books.book_of(sid)?.names(hostname) != required {
                return None;
            }
        }
        (binding.books_stamp == (self.books.books_stamp)()).then_some(required)
    }

    fn sole_served_principal(&self) -> Option<String> {
        if !self.served_list_available {
            return None;
        }
        // Deliberately bypass the per-query memo: a send must see a change
        // reported while this query was in progress.
        let principals = (self.principals)();
        let first = principals.first()?;
        (!first.is_empty() && principals.iter().all(|sid| sid.eq_ignore_ascii_case(first)))
            .then(|| first.clone())
    }

    fn served_principal_count(&self) -> Option<usize> {
        if !self.served_list_available {
            return None;
        }
        with_principals(&self.principals, |principals| {
            let count = principals
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len();
            (count > 0).then_some(count)
        })
    }

    fn is_rule_host(&self, hostname: &str) -> bool {
        // A false answer allows the listener to forward the raw question
        // without ever asking the egress policy. Only unanimous, readable
        // books can authorize that path during managed operation.
        match self.managed_dns_scope() {
            ManagedDnsScope::Independent => {}
            ManagedDnsScope::Unavailable => return true,
            ManagedDnsScope::Shared(binding) => {
                return self
                    .managed_requires_secondary(&binding, hostname)
                    .unwrap_or(true);
            }
        }
        self.any_routing(|routing| {
            for sid in routing {
                if self.names(sid, hostname) {
                    return true;
                }
            }
            false
        })
    }

    fn held_only_by_public_zone(&self, hostname: &str) -> bool {
        self.any_routing(|routing| {
            let mut held = false;
            for sid in routing {
                let Some(book) = self.books.book_of(sid) else {
                    continue;
                };
                if !book.names(hostname) {
                    continue;
                }
                if !book.held_only_by_public_zone(hostname) {
                    return false;
                }
                held = true;
            }
            held
        })
    }
}

/// The leak guard as each served user's own: a rule host is withheld while the
/// guard of a user whose rule names it holds, so one user's tunnel going down
/// fails nobody else's names.
pub struct HostOwnersLeakGuard {
    oracle: Arc<ActiveRuleHostOracle>,
    principals: ResolverPrincipalsFn,
    armed_for: crate::dns_stack::PrincipalFlag,
}

impl HostOwnersLeakGuard {
    pub fn new(
        oracle: Arc<ActiveRuleHostOracle>,
        principals: ResolverPrincipalsFn,
        armed_for: crate::dns_stack::PrincipalFlag,
    ) -> Self {
        Self {
            oracle,
            principals,
            armed_for,
        }
    }
}

impl crate::dns_resolver::LeakGuardPosture for HostOwnersLeakGuard {
    fn blocking(&self) -> bool {
        match self.oracle.managed_dns_scope() {
            ManagedDnsScope::Independent => with_principals(&self.principals, |principals| {
                principals.iter().any(|sid| (self.armed_for)(sid))
            }),
            ManagedDnsScope::Unavailable => true,
            ManagedDnsScope::Shared(binding) => {
                binding.users.iter().any(|sid| (self.armed_for)(sid))
            }
        }
    }

    fn blocking_for_host(&self, hostname: &str) -> bool {
        match self.oracle.managed_dns_scope() {
            ManagedDnsScope::Unavailable => true,
            ManagedDnsScope::Shared(binding) => {
                match self.oracle.managed_requires_secondary(&binding, hostname) {
                    None => true,
                    Some(false) => false,
                    Some(true) => binding.users.iter().any(|sid| (self.armed_for)(sid)),
                }
            }
            ManagedDnsScope::Independent => {
                self.blocking()
                    && self
                        .oracle
                        .owners_of(hostname)
                        .iter()
                        .any(|sid| (self.armed_for)(sid))
            }
        }
    }
}

/// [`UpstreamResolver`] over the platform [`DnsResolverPort`]. The upstream is
/// the system-configured resolver (`DnsQuery_W` today; hickory later), which
/// honours the hosts file + configured servers — so split-horizon / corporate
/// zones resolve correctly, provided it is the resolver captured *before* any
/// DNS redirect.
pub struct PortUpstreamResolver {
    resolver: Arc<dyn DnsResolverPort>,
}

impl PortUpstreamResolver {
    pub fn new(resolver: Arc<dyn DnsResolverPort>) -> Self {
        Self { resolver }
    }
}

impl UpstreamResolver for PortUpstreamResolver {
    // The budget is not ours to divide: the port behind this is already wrapped
    // in `BudgetedDnsResolver`, which caps one call and hands the caller back a
    // `Timeout`. Narrowing it further would mean a second timer over a call we
    // cannot cancel.
    fn resolve_within(
        &self,
        hostname: &str,
        family: AddressFamily,
        _budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        match self.resolver.resolve(hostname, family) {
            Ok(ResolvedRecord {
                addresses,
                ttl_seconds,
                ..
            }) => Ok(ResolvedAddresses {
                addresses,
                ttl_seconds: ttl_seconds.unwrap_or(DEFAULT_TTL_SECS),
            }),
            // NXDOMAIN / invalid name = authoritative "no answer".
            Err(e) if e.is_authoritative() => Err(ResolveError::NoRecords),
            // Timeout / refused / network / unsupported = transient/unavailable.
            Err(e) => Err(ResolveError::Unavailable(format!("{e:?}"))),
        }
    }
}

/// [`DnsResolverPort`] over an [`UpstreamResolver`] — the inverse of
/// [`PortUpstreamResolver`].
///
/// It exists so a decorator written for the intercept path can also protect the
/// callers that speak the platform port. Concretely: the rule-host seeder and
/// the DNS refresh populate the FQDN cache the relay dials from, and without
/// this they take a filtering provider's placeholder at face value — the
/// intercept path's second-source confirmation never sees their queries.
pub struct UpstreamResolverPort {
    upstream: Arc<dyn UpstreamResolver>,
}

impl UpstreamResolverPort {
    #[must_use]
    pub fn new(upstream: Arc<dyn UpstreamResolver>) -> Self {
        Self { upstream }
    }
}

impl DnsResolverPort for UpstreamResolverPort {
    fn resolve(
        &self,
        hostname: &str,
        family: AddressFamily,
    ) -> Result<ResolvedRecord, DnsResolverError> {
        match self.upstream.resolve(hostname, family) {
            Ok(resolved) if !resolved.addresses.is_empty() => {
                // The confirmation above already tried to replace a placeholder
                // with a real answer. One that still looks like a placeholder
                // was not confirmed by anyone, and writing it to the cache would
                // point the rule at nowhere — worse than having no address,
                // because nothing would ever re-query it.
                let usable: Option<Vec<IpAddr>> = match family {
                    AddressFamily::Ipv4 => {
                        let answered = crate::dns_wire::only_v4(&resolved.addresses);
                        match classify_answer(&answered) {
                            AnswerSanity::Clean => Some(answered),
                            AnswerSanity::Sanitized { keep } => Some(keep),
                            AnswerSanity::Unusable => None,
                        }
                        .map(|v4| v4.into_iter().map(IpAddr::V4).collect())
                    }
                    AddressFamily::Ipv6 => {
                        let v6: Vec<IpAddr> =
                            resolved.addresses.into_iter().filter(usable_v6).collect();
                        (!v6.is_empty()).then_some(v6)
                    }
                };
                let addresses = match usable {
                    Some(addresses) => addresses,
                    None => {
                        tracing::info!(
                            target: "nrr::dns-resolver",
                            msg_key = "dns-resolver-no-usable-address",
                            host = %hostname,
                            "no source could answer this host with a usable address — not caching a placeholder",
                        );
                        // Transient, NOT NXDOMAIN: the name almost certainly
                        // exists, we were simply not told where it lives. A
                        // negative entry would also stop the retry that
                        // succeeds the moment the tunnel is up.
                        return Err(DnsResolverError::Timeout {
                            hostname: hostname.to_string(),
                        });
                    }
                };
                Ok(ResolvedRecord {
                    canonical_hostname: hostname.to_ascii_lowercase(),
                    addresses,
                    ttl_seconds: Some(resolved.ttl_seconds),
                })
            }
            // The port's contract: an empty answer IS NXDOMAIN.
            Ok(_) | Err(ResolveError::NoRecords) => Err(DnsResolverError::NxDomain {
                hostname: hostname.to_string(),
            }),
            // The inner layers do not distinguish timeout from refusal, and the
            // callers treat both as "retry later" — the honest mapping is the
            // transient one.
            Err(ResolveError::Unavailable(_)) => Err(DnsResolverError::Timeout {
                hostname: hostname.to_string(),
            }),
        }
    }
}

/// [`UpstreamResolver`] that speaks RFC 1035 wire format straight to
/// one upstream server. Secondary uses a pinned HTTPS socket, primary uses
/// UDP with TCP retry on truncation ([`crate::dns_wire`] client codec).
///
/// This is the Mode-B upstream PIN: the OS resolver (`DnsQuery_W`) honours the
/// very NRPT catch-all Mode B installs, so resolving a rule host through it
/// loops back into our own loopback listener and times out. A raw socket is
/// invisible to NRPT by construction
/// (NRPT steers only the Windows DNS Client service), and it never consults
/// the hosts file — which is also the enforcement mechanism behind the
/// `resolve_hosts_bypass` posture for rule hosts. OS-neutral: std sockets, no
/// Win32 (the *choice* of upstream address stays with the caller, which is
/// where the per-OS capture lives).
pub struct DirectUdpUpstreamResolver {
    server: std::net::SocketAddr,
    timeout: Duration,
    attempts: u32,
    pin_interface: PinInterface,
    // Only a relay lookup for an identified socket owner supplies this callback.
    primary_binding: Option<Arc<PrimaryDnsPathLookup>>,
    /// Optional live egress policy (DNS-over-secondary). When wired, it decides
    /// per attempt which upstream is asked and which local address the socket
    /// binds to; when absent, every attempt uses `server` unbound — the
    /// historical behaviour.
    egress: Option<Arc<dyn crate::dns_egress::DnsEgressPolicy>>,
    /// Live upstream choice for the primary path. When wired it supersedes
    /// `server`, so a resolver that stops answering is retired here too and not
    /// only on the listener's forward path.
    pool: Option<Arc<crate::dns_upstream::UpstreamDnsPool>>,
}

/// A fact about the terminal egress decision of one explicit DNS call.
/// A refusal does not establish why selection failed or whether an earlier
/// retry sent traffic. The ordinary resolver calls do not retain this fact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DnsEgressObservation {
    #[default]
    Unknown,
    NoEligibleEgress,
}

type PinInterface = fn(SocketHandle<'_>, NonZeroU32, Ipv4Addr) -> Result<(), PlatformError>;

/// A fresh, unguessable id for each query.
///
/// A predictable id (e.g. a counter) would make every id after the first one
/// guessable from a single observed query. The socket is connected and the
/// answer is matched on id plus question, so a forger already has to guess the
/// ephemeral port and spoof the server's source address — but randomizing the
/// id costs nothing and removes one more barrier a forger would otherwise not
/// need to clear, protecting the cache the routes, the pins and the
/// kill-switch exemptions are all derived from.
///
/// A failed draw falls back to the clock rather than to a constant: worse than
/// random, still not fixed, and it cannot fail the resolution.
pub(crate) fn next_query_id() -> u16 {
    let mut bytes = [0u8; 2];
    match getrandom::fill(&mut bytes) {
        Ok(()) => u16::from_ne_bytes(bytes),
        Err(_) => SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u16)
            .unwrap_or(0),
    }
}

struct BoundDnsEgress {
    egress: crate::dns_egress::DnsEgress,
    owner: Option<String>,
    managed: Option<crate::managed_policy_transition::ManagedDnsBinding>,
}

impl std::ops::Deref for BoundDnsEgress {
    type Target = crate::dns_egress::DnsEgress;

    fn deref(&self) -> &Self::Target {
        &self.egress
    }
}

impl DirectUdpUpstreamResolver {
    /// Retry a lost datagram, never change the effective user set, book
    /// generation or channel in the middle of a managed lookup. Resolver
    /// rotation within the same channel is still allowed.
    fn remember_attempt(
        previous: &mut Option<BoundDnsEgress>,
        next: BoundDnsEgress,
    ) -> Result<&BoundDnsEgress, ResolveError> {
        if let Some(first) = previous.as_ref() {
            let current = match (&first.managed, &next.managed) {
                (Some(a), Some(b)) => {
                    a.matches(b)
                        && first.via_secondary == next.via_secondary
                        && first.bind == next.bind
                        && first.interface_index == next.interface_index
                }
                (None, None) => true,
                _ => false,
            };
            if !current {
                return Err(ResolveError::Unavailable(SECONDARY_BINDING_CHANGED.into()));
            }
        }
        Ok(previous.insert(next))
    }

    fn check_binding(&self, egress: &BoundDnsEgress) -> Result<(), ResolveError> {
        if let Some(current) = &self.primary_binding {
            if current().map(PrimaryDnsPath::egress) != Some(egress.egress) {
                return Err(ResolveError::Unavailable(
                    "owner's primary DNS path changed".into(),
                ));
            }
        }
        let valid = match &egress.managed {
            Some(grant) => {
                egress.owner.is_none()
                    && self
                        .egress
                        .as_ref()
                        .is_some_and(|policy| policy.managed_binding_is_current(egress, grant))
            }
            None => {
                !egress.via_secondary
                    || self.egress.as_ref().is_some_and(|policy| {
                        policy.bound_binding_is_current(egress, egress.owner.as_deref())
                    })
            }
        };
        if valid {
            Ok(())
        } else {
            Err(ResolveError::Unavailable(SECONDARY_BINDING_CHANGED.into()))
        }
    }

    /// `timeout` is the per-attempt receive window; `attempts` bounds the
    /// send+wait cycles (so worst case ≈ `attempts × timeout`).
    pub fn new(server: std::net::SocketAddr, timeout: Duration, attempts: u32) -> Self {
        Self {
            server,
            timeout,
            attempts: attempts.max(1),
            pin_interface: pin_ipv4_to_interface,
            primary_binding: None,
            egress: None,
            pool: None,
        }
    }

    /// Attach the live DNS-egress policy so each attempt can be sent through
    /// the secondary link to a public resolver instead of the primary
    /// provider's. Chain after [`Self::new`].
    pub fn with_egress(mut self, egress: Arc<dyn crate::dns_egress::DnsEgressPolicy>) -> Self {
        self.egress = Some(egress);
        self
    }

    /// Take the primary-path upstream from the live pool rather than the fixed
    /// address given to [`Self::new`].
    pub fn with_upstream_pool(mut self, pool: Arc<crate::dns_upstream::UpstreamDnsPool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// The primary-path server: the pool's current pick when wired, else the
    /// fixed address.
    fn primary_server(&self) -> std::net::SocketAddr {
        self.pool
            .as_ref()
            .and_then(|pool| pool.current())
            .unwrap_or(self.server)
    }

    /// Keep the principal used to select the binding for this attempt.
    fn select_egress(&self, hostname: Option<&str>, attempt: u32) -> Option<BoundDnsEgress> {
        use crate::dns_egress::NamedDnsEgress;
        if let Some(current) = &self.primary_binding {
            return Some(BoundDnsEgress {
                egress: current()?.egress(),
                managed: None,
                owner: None,
            });
        }
        let decision = self
            .egress
            .as_ref()
            .map(|policy| policy.decide_bound(hostname, attempt));
        let (decision, owner, managed) = match decision {
            Some(bound) => (bound.decision, bound.owner, bound.managed),
            None => (NamedDnsEgress::CallerUpstream, None, None),
        };
        match decision {
            NamedDnsEgress::CallerUpstream => Some(BoundDnsEgress {
                egress: crate::dns_egress::DnsEgress::primary(self.primary_server()),
                owner: None,
                managed,
            }),
            NamedDnsEgress::Secondary(egress) => Some(BoundDnsEgress {
                egress,
                owner,
                managed,
            }),
            NamedDnsEgress::SecondaryUnavailable => None,
        }
    }

    /// Report an attempt's outcome to the pool — but only for attempts that
    /// actually went to the pool's server. A failure on the secondary link (or
    /// to a public resolver) says nothing about the primary upstream's health.
    fn note_attempt(&self, egress: &crate::dns_egress::DnsEgress, ok: bool, epoch: Option<u64>) {
        if self
            .pool
            .as_ref()
            .zip(epoch)
            .is_some_and(|(pool, epoch)| pool.readiness_epoch() != epoch)
        {
            return;
        }
        // The policy needs its own attempts back, whichever way they went: it
        // is the only thing that can stop feeding a tunnel that has stopped
        // carrying traffic.
        if let Some(policy) = self.egress.as_ref() {
            policy.note_outcome(egress.via_secondary, ok);
        }
        let Some(pool) = self.pool.as_ref() else {
            return;
        };
        if egress.via_secondary && egress.bind.is_some() {
            if let Some(epoch) = epoch {
                pool.note_secondary_answer_in_epoch(epoch, ok);
            }
        }
        if egress.via_secondary || Some(egress.server) != pool.current() {
            return;
        }
        if ok {
            if let Some(epoch) = epoch {
                pool.note_success_in_epoch(epoch);
            }
        } else {
            pool.note_failure();
        }
    }

    fn needs_tls(egress: &crate::dns_egress::DnsEgress) -> bool {
        // Existing UDP fixtures inject an ephemeral loopback responder.
        #[cfg(test)]
        if egress.server.ip().is_loopback() && egress.server.port() > 1023 {
            return false;
        }
        egress.via_secondary
    }

    /// Open the query socket for one attempt: bound to the egress policy's
    /// local address when it names one, else to the unspecified address.
    ///
    /// A bind failure on a specific source is NOT fatal by itself — the
    /// adapter may have just dropped its address — but it must not silently
    /// fall back to an unbound socket: that would leak the query over the
    /// primary link, which is exactly what the setting exists to prevent. The
    /// attempt fails instead and the policy re-decides on the next one.
    fn open_socket(
        &self,
        egress: &crate::dns_egress::DnsEgress,
    ) -> Result<std::net::UdpSocket, ResolveError> {
        if Self::needs_tls(egress) {
            return Err(ResolveError::Unavailable(
                "secondary DNS requires TLS".into(),
            ));
        }
        if egress.via_secondary && egress.bind.is_none() {
            return Err(ResolveError::Unavailable(
                "secondary source address unavailable".into(),
            ));
        }
        let wildcard: std::net::SocketAddr = match egress.server {
            std::net::SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            std::net::SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let sock = match egress.bind {
            Some(src) => std::net::UdpSocket::bind((src, 0))
                .map_err(|e| ResolveError::Unavailable(format!("bind {src}: {e}")))?,
            None => std::net::UdpSocket::bind(wildcard)
                .map_err(|e| ResolveError::Unavailable(format!("bind: {e}")))?,
        };
        if egress.interface_index.is_some() || egress.via_secondary {
            self.pin_dns_interface(sock.socket_handle(), egress)?;
        }
        nrr_platform_api::own_traffic::mark_own_socket(&sock);
        // Connected, so the kernel drops every datagram that did not come from
        // the server we asked. An unconnected socket accepts an answer from
        // anyone who guesses the ephemeral port, and what it answers into is the
        // cache the routes, pins and kill-switch exemptions are built from.
        sock.connect(egress.server)
            .map_err(|e| ResolveError::Unavailable(format!("connect {}: {e}", egress.server)))?;
        Ok(sock)
    }

    fn pin_dns_interface(
        &self,
        socket: SocketHandle<'_>,
        egress: &crate::dns_egress::DnsEgress,
    ) -> Result<(), ResolveError> {
        let index = egress.interface_index.ok_or_else(|| {
            ResolveError::Unavailable("selected DNS interface unavailable".into())
        })?;
        let std::net::SocketAddr::V4(destination) = egress.server else {
            return Err(ResolveError::Unavailable(
                "interface-bound DNS egress is IPv4-only".into(),
            ));
        };
        (self.pin_interface)(socket, index, *destination.ip())
            .map_err(|e| ResolveError::Unavailable(format!("pin selected DNS interface: {e}")))
    }

    /// One send + receive window, `window` long. Loops on non-matching
    /// datagrams (late replies of a previous query, off-path noise) until it
    /// elapses. The caller narrows the window when a shared budget leaves less
    /// than the configured per-attempt timeout.
    fn attempt(
        &self,
        query: &[u8],
        id: u16,
        hostname: &str,
        qtype: u16,
        egress: &BoundDnsEgress,
        window: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        if Self::needs_tls(egress) {
            return self.attempt_tcp(query, id, hostname, qtype, egress, window);
        }
        let key = crate::dns_upstream_sockets::UpstreamKey {
            bind: egress.bind,
            server: egress.server,
        };
        if egress.via_secondary || self.primary_binding.is_some() {
            let sock = self.open_socket(egress)?;
            return self.exchange(&sock, query, id, (hostname, qtype), egress, window);
        }
        let lease =
            crate::dns_upstream_sockets::shared().checkout(key, || self.open_socket(egress))?;
        let sock = lease.socket();
        let result = self.exchange(sock, query, id, (hostname, qtype), egress, window);
        if result.is_ok() || matches!(result, Err(ResolveError::NoRecords)) {
            lease.release();
        }
        result
    }

    fn exchange(
        &self,
        sock: &std::net::UdpSocket,
        query: &[u8],
        id: u16,
        (hostname, qtype): (&str, u16),
        egress: &BoundDnsEgress,
        window: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.check_binding(egress)?;
        sock.send(query)
            .map_err(|e| ResolveError::Unavailable(format!("send: {e}")))?;
        let started = std::time::Instant::now();
        let mut buf = [0u8; MAX_REPLY_DATAGRAM];
        loop {
            let remaining = window.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(ResolveError::Unavailable("timeout".into()));
            }
            sock.set_read_timeout(Some(remaining))
                .map_err(|e| ResolveError::Unavailable(format!("timeout cfg: {e}")))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(ResolveError::Unavailable("timeout".into()))
                }
                // Port-unreachable & co. — same per-datagram noise the listener
                // loop tolerates; keep waiting out the window.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(ResolveError::Unavailable(format!("recv: {e}"))),
            };
            match Self::interpret(id, hostname, qtype, &buf[..n]) {
                Some(Err(ResolveError::Unavailable(reason))) if reason == TRUNCATED => {
                    // The answer did not fit a datagram: ask again over TCP,
                    // on the same link, within what is left of the window.
                    let left = window.saturating_sub(started.elapsed());
                    return self.attempt_tcp(query, id, hostname, qtype, egress, left);
                }
                Some(outcome) => {
                    return outcome;
                }
                None => continue,
            }
        }
    }

    /// What one reply means: `None` for a datagram that is not ours.
    fn interpret(
        id: u16,
        hostname: &str,
        qtype: u16,
        reply: &[u8],
    ) -> Option<Result<ResolvedAddresses, ResolveError>> {
        use crate::dns_wire::{parse_address_response, AddressResponseOutcome};
        Some(match parse_address_response(id, hostname, qtype, reply) {
            AddressResponseOutcome::Answers { addresses, min_ttl } => Ok(ResolvedAddresses {
                addresses,
                // A 0-TTL record still needs a positive cache horizon; 1 s
                // keeps the "do not cache" spirit without a special case.
                ttl_seconds: min_ttl.max(1),
            }),
            AddressResponseOutcome::NoRecords => Err(ResolveError::NoRecords),
            AddressResponseOutcome::Truncated => Err(ResolveError::Unavailable(TRUNCATED.into())),
            AddressResponseOutcome::Failed(rcode) => {
                Err(ResolveError::Unavailable(format!("rcode {rcode}")))
            }
            AddressResponseOutcome::Mismatch => return None,
        })
    }

    /// The same question over TCP: one connection from the same source, one
    /// framed exchange, all inside `window`. A reply over TCP cannot be
    /// truncated, so a TC here is simply a failure.
    fn attempt_tcp(
        &self,
        query: &[u8],
        id: u16,
        hostname: &str,
        qtype: u16,
        egress: &BoundDnsEgress,
        window: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        let reply = self.tcp_reply(query, egress, window)?;
        Self::interpret(id, hostname, qtype, &reply).unwrap_or_else(|| {
            Err(ResolveError::Unavailable(
                "tcp: reply to another question".into(),
            ))
        })
    }

    fn tcp_reply(
        &self,
        query: &[u8],
        egress: &BoundDnsEgress,
        window: Duration,
    ) -> Result<Vec<u8>, ResolveError> {
        let tls_name = if Self::needs_tls(egress) {
            Some(crate::dns_egress::tls_name(egress.server).ok_or_else(|| {
                ResolveError::Unavailable("unknown secondary TLS endpoint".into())
            })?)
        } else {
            None
        };
        if window.is_zero() {
            return Err(ResolveError::Unavailable("timeout".into()));
        }
        if egress.via_secondary && egress.bind.is_none() {
            return Err(ResolveError::Unavailable(
                "secondary source address unavailable".into(),
            ));
        }
        let deadline = Instant::now()
            .checked_add(window)
            .ok_or_else(|| ResolveError::Unavailable("timeout".into()))?;
        let connect_window = || {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ResolveError::Unavailable("timeout".into()));
            }
            Ok(left)
        };
        let unavailable =
            |what: &str, e: std::io::Error| ResolveError::Unavailable(format!("tcp {what}: {e}"));
        let mut stream = match egress.bind {
            // `std` cannot bind before connecting; `socket2` can, and the bind
            // is what keeps the query on the link the policy chose.
            Some(src) => {
                let domain = match egress.server {
                    std::net::SocketAddr::V4(_) => socket2::Domain::IPV4,
                    std::net::SocketAddr::V6(_) => socket2::Domain::IPV6,
                };
                let socket = socket2::Socket::new(domain, socket2::Type::STREAM, None)
                    .map_err(|e| unavailable("socket", e))?;
                nrr_platform_api::own_traffic::mark_own_socket(&socket);
                if egress.interface_index.is_some() || egress.via_secondary {
                    self.pin_dns_interface(socket.socket_handle(), egress)?;
                }
                socket
                    .bind(&std::net::SocketAddr::from((src, 0)).into())
                    .map_err(|e| unavailable("bind", e))?;
                self.check_binding(egress)?;
                socket
                    .connect_timeout(&egress.server.into(), connect_window()?)
                    .map_err(|e| unavailable("connect", e))?;
                std::net::TcpStream::from(socket)
            }
            None => {
                self.check_binding(egress)?;
                std::net::TcpStream::connect_timeout(&egress.server, connect_window()?)
                    .map_err(|e| unavailable("connect", e))?
            }
        };
        nrr_platform_api::own_traffic::mark_own_socket(&stream);
        self.check_binding(egress)?;
        if let Some(name) = tls_name {
            return doh::exchange(stream, name, query, deadline, || self.check_binding(egress));
        }
        let reply =
            crate::dns_tcp_io::exchange_tcp_frame(&mut stream, query, deadline, Instant::now)
                .map_err(|(stage, error)| match stage {
                    Some(stage) => unavailable(stage, error),
                    None => ResolveError::Unavailable("timeout".into()),
                })?
                .ok_or_else(|| ResolveError::Unavailable("tcp: closed without a reply".into()))?;
        Ok(reply)
    }
}

/// The resolver and source on one verified, live Primary interface.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PrimaryDnsPath {
    pub source: Ipv4Addr,
    pub interface: std::num::NonZeroU32,
    pub server: Ipv4Addr,
}

impl PrimaryDnsPath {
    fn egress(self) -> crate::dns_egress::DnsEgress {
        crate::dns_egress::DnsEgress {
            server: (self.server, 53).into(),
            bind: Some(self.source.into()),
            interface_index: Some(self.interface),
            via_secondary: false,
        }
    }
}

pub type PrimaryDnsPathLookup = dyn Fn() -> Option<PrimaryDnsPath> + Send + Sync;

/// Dial-worker lookup. No system DNS, shared UDP socket, secondary retry or shared cache.
pub fn resolve_owner_primary_v4(
    hostname: &str,
    current: Arc<PrimaryDnsPathLookup>,
) -> Option<ResolvedRecord> {
    let path = current()?;
    let mut resolver =
        DirectUdpUpstreamResolver::new(path.egress().server, Duration::from_millis(1500), 1);
    resolver.primary_binding = Some(Arc::new(move || current().filter(|now| *now == path)));
    let record = resolver.resolve(hostname, AddressFamily::Ipv4).ok()?;
    Some(ResolvedRecord {
        canonical_hostname: hostname.to_owned(),
        addresses: record.addresses,
        ttl_seconds: Some(record.ttl_seconds),
    })
}

/// Resolve through the explicitly selected principal's secondary interface.
/// The ordinary shared resolver and primary upstream are never used here.
pub fn resolve_secondary_for_owner(
    hostname: &str,
    family: AddressFamily,
    sid: &str,
    source: Arc<crate::dns_egress::PrincipalSourceLookup>,
    hosts: &dyn nrr_platform_api::hosts_file::HostsFileReader,
) -> Option<ResolvedRecord> {
    resolve_secondary_for_owner_with_use(hostname, family, sid, source, hosts, OwnerDnsUse::Relay)
}

#[derive(Clone, Copy)]
pub(crate) enum OwnerDnsUse {
    Relay,
    BackgroundSeed,
}

pub(crate) fn resolve_secondary_for_owner_with_use(
    hostname: &str,
    family: AddressFamily,
    sid: &str,
    source: Arc<crate::dns_egress::PrincipalSourceLookup>,
    hosts: &dyn nrr_platform_api::hosts_file::HostsFileReader,
    usage: OwnerDnsUse,
) -> Option<ResolvedRecord> {
    let hostname = nrr_platform_api::dns::canonicalize_hostname(hostname);
    if hostname.is_empty() || hostname.len() > 253 || sid.is_empty() || sid.len() > 256 {
        return None;
    }
    if let Some(address) = hosts
        .lookup(&hostname)
        .and_then(|pin| pin.address_of(matches!(family, AddressFamily::Ipv6)))
    {
        if is_non_routable(&address) {
            return None;
        }
        return Some(ResolvedRecord {
            canonical_hostname: hostname,
            addresses: vec![address],
            ttl_seconds: None,
        });
    }
    let policy = crate::dns_egress::ScopedSecondaryEgress::new(sid.to_owned(), source);
    let resolver = DirectUdpUpstreamResolver::for_owner(policy, usage);
    let record = resolver.resolve_bound_owner_query(&hostname, family).ok()?;
    Some(ResolvedRecord {
        canonical_hostname: hostname,
        addresses: record.addresses,
        ttl_seconds: Some(record.ttl_seconds),
    })
}

/// The `Unavailable` reason a truncated datagram carries.
const TRUNCATED: &str = "truncated (TC=1)";
const SECONDARY_BINDING_CHANGED: &str = "secondary binding changed";

/// The largest datagram an upstream can send. A smaller buffer fails the
/// receive on Windows, and an oversized answer counted against the server.
pub(crate) const MAX_REPLY_DATAGRAM: usize = 65_535;

impl DirectUdpUpstreamResolver {
    fn for_owner(policy: crate::dns_egress::ScopedSecondaryEgress, usage: OwnerDnsUse) -> Self {
        let server = std::net::SocketAddr::from((
            crate::dns_egress::RULE_HOST_RESOLVER,
            crate::dns_egress::DNS_PORT,
        ));
        let timeout = match usage {
            // A cold relay lookup opens TCP, authenticates TLS, then waits
            // for HTTP/2 headers and the DNS body on the owner's tunnel.
            OwnerDnsUse::Relay => Duration::from_secs(3),
            // A pass may visit dozens of names on one worker.
            OwnerDnsUse::BackgroundSeed => Duration::from_millis(750),
        };
        Self::new(server, timeout, 2).with_egress(Arc::new(policy))
    }

    fn resolve_bound_owner_query(
        &self,
        hostname: &str,
        family: AddressFamily,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.resolve_tunnel_only_within(hostname, family, self.timeout * self.attempts)
    }

    /// one PTR send + receive window for `ip`.
    /// Loops on non-matching datagrams within the window like [`attempt`].
    fn attempt_ptr(
        &self,
        query: &[u8],
        id: u16,
        ip: Ipv4Addr,
        egress: &BoundDnsEgress,
    ) -> Result<Vec<String>, ResolveError> {
        use crate::dns_wire::{parse_ptr_response, PtrResponseOutcome};
        if Self::needs_tls(egress) {
            let reply = self.tcp_reply(query, egress, self.timeout)?;
            return match parse_ptr_response(id, ip, &reply) {
                PtrResponseOutcome::Names(names) => Ok(names),
                PtrResponseOutcome::NoRecords => Err(ResolveError::NoRecords),
                _ => Err(ResolveError::Unavailable(
                    "invalid PTR reply over TLS".into(),
                )),
            };
        }
        let sock = self.open_socket(egress)?;
        self.check_binding(egress)?;
        sock.send(query)
            .map_err(|e| ResolveError::Unavailable(format!("send: {e}")))?;
        let started = std::time::Instant::now();
        let mut buf = [0u8; MAX_REPLY_DATAGRAM];
        loop {
            let remaining = self.timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(ResolveError::Unavailable("timeout".into()));
            }
            sock.set_read_timeout(Some(remaining))
                .map_err(|e| ResolveError::Unavailable(format!("timeout cfg: {e}")))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(ResolveError::Unavailable("timeout".into()))
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(ResolveError::Unavailable(format!("recv: {e}"))),
            };
            match parse_ptr_response(id, ip, &buf[..n]) {
                PtrResponseOutcome::Names(names) => return Ok(names),
                PtrResponseOutcome::NoRecords => return Err(ResolveError::NoRecords),
                PtrResponseOutcome::Truncated => {
                    return Err(ResolveError::Unavailable("truncated (TC=1)".into()))
                }
                PtrResponseOutcome::Failed(rcode) => {
                    return Err(ResolveError::Unavailable(format!("rcode {rcode}")))
                }
                PtrResponseOutcome::Mismatch => continue,
            }
        }
    }

    /// Reverse-resolve `ip` to its PTR name(s) over the trusted upstream. Empty
    /// vec on NXDOMAIN / no records; `Err` only on transient transport failure
    /// (the FCrDNS learner treats both as "no name").
    pub fn resolve_ptr(&self, ip: Ipv4Addr) -> Result<Vec<String>, ResolveError> {
        use crate::dns_wire::build_ptr_query;
        let id = next_query_id();
        let Some(query) = build_ptr_query(id, ip) else {
            return Err(ResolveError::NoRecords);
        };
        let mut last = ResolveError::Unavailable("no attempts".into());
        let mut previous = None;
        for attempt in 0..self.attempts {
            let Some(egress) = self.select_egress(None, attempt) else {
                return Err(ResolveError::Unavailable(
                    "secondary DNS unavailable".into(),
                ));
            };
            let egress = Self::remember_attempt(&mut previous, egress)?;
            let result = self.attempt_ptr(&query, id, ip, egress);
            if egress.managed.is_some() {
                self.check_binding(egress)?;
            }
            match result {
                Ok(names) => return Ok(names),
                Err(ResolveError::NoRecords) => return Err(ResolveError::NoRecords),
                Err(ResolveError::Unavailable(reason)) if reason == SECONDARY_BINDING_CHANGED => {
                    return Err(ResolveError::Unavailable(reason));
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

impl UpstreamResolver for DirectUdpUpstreamResolver {
    fn resolve_within(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.resolve_via(hostname, family, budget, false, None)
    }

    fn resolve_tunnel_only_within(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.resolve_via(hostname, family, budget, true, None)
    }
}

impl DirectUdpUpstreamResolver {
    /// Resolve once through the normal path and retain only this call's
    /// terminal egress decision; never start another query for diagnostics.
    #[allow(dead_code)] // A later consumer will opt in after ownership checks.
    pub(crate) fn resolve_with_egress_observation(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
    ) -> (
        Result<ResolvedAddresses, ResolveError>,
        DnsEgressObservation,
    ) {
        let mut observation = DnsEgressObservation::Unknown;
        let result = self.resolve_via(hostname, family, budget, false, Some(&mut observation));
        (result, observation)
    }

    /// The query loop. With `tunnel_only`, an attempt the egress policy would
    /// send over the main link is not made at all: the name must not get there.
    fn resolve_via(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
        tunnel_only: bool,
        mut observation: Option<&mut DnsEgressObservation>,
    ) -> Result<ResolvedAddresses, ResolveError> {
        use crate::dns_wire::{build_address_query, QTYPE_A, QTYPE_AAAA};
        let qtype = match family {
            AddressFamily::Ipv4 => QTYPE_A,
            AddressFamily::Ipv6 => QTYPE_AAAA,
        };
        let id = next_query_id();
        // An unencodable name (empty/oversized label, non-ASCII — IDN arrives
        // here already punycoded) can never resolve: authoritative no-answer.
        let Some(query) = build_address_query(id, hostname, qtype) else {
            return Err(ResolveError::NoRecords);
        };
        let mut last = ResolveError::Unavailable("no attempts".into());
        let started = std::time::Instant::now();
        let mut previous = None;
        for attempt in 0..self.attempts {
            // The retry exists to survive one lost datagram, not to spend a
            // budget the caller has already promised to its own client.
            if started.elapsed() >= budget {
                return Err(ResolveError::Unavailable("budget exhausted".into()));
            }
            let epoch = self.pool.as_ref().map(|pool| pool.readiness_epoch());
            let Some(egress) = self.select_egress(Some(hostname), attempt) else {
                if let Some(observation) = observation.as_deref_mut() {
                    *observation = DnsEgressObservation::NoEligibleEgress;
                }
                return Err(ResolveError::Unavailable(
                    "secondary interface unavailable for this name".into(),
                ));
            };
            let egress = Self::remember_attempt(&mut previous, egress)?;
            if tunnel_only && !egress.via_secondary {
                last = ResolveError::Unavailable("tunnel not available for the query".into());
                continue;
            }
            // Selecting the owner's live adapter may itself consume the rest
            // of the call. Give the transport only what is still available.
            let window = budget.saturating_sub(started.elapsed()).min(self.timeout);
            if window.is_zero() {
                return Err(ResolveError::Unavailable("budget exhausted".into()));
            }
            let result = self.attempt(&query, id, hostname, qtype, egress, window);
            // Do not publish a late answer from a retired policy or count a
            // membership change as a failure of the common tunnel.
            if egress.managed.is_some() || self.primary_binding.is_some() {
                self.check_binding(egress)?;
            }
            match result {
                Ok(resolved) => {
                    tracing::debug!(
                        target: "nrr::dns-resolver",
                        host = %hostname,
                        upstream = %egress.server,
                        via_secondary = egress.via_secondary,
                        addresses = resolved.addresses.len(),
                        ttl = resolved.ttl_seconds,
                        attempt,
                        family = family.as_str(),
                        "direct upstream address query answered",
                    );
                    self.note_attempt(egress, true, epoch);
                    return Ok(resolved);
                }
                Err(ResolveError::NoRecords) => {
                    tracing::debug!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-upstream-no-records",
                        host = %hostname,
                        upstream = %egress.server,
                        via_secondary = egress.via_secondary,
                        attempt,
                        family = family.as_str(),
                        "direct upstream address query returned no records",
                    );
                    self.note_attempt(egress, true, epoch);
                    return Err(ResolveError::NoRecords);
                }
                Err(ResolveError::Unavailable(reason)) if reason == SECONDARY_BINDING_CHANGED => {
                    if let Some(observation) = observation.as_deref_mut() {
                        *observation = DnsEgressObservation::NoEligibleEgress;
                    }
                    // A revoked binding is not evidence that the tunnel failed.
                    return Err(ResolveError::Unavailable(reason));
                }
                Err(e) => {
                    self.note_attempt(egress, false, epoch);
                    tracing::debug!(
                        target: "nrr::dns-resolver",
                        host = %hostname,
                        upstream = %egress.server,
                        via_secondary = egress.via_secondary,
                        attempt,
                        error = %match &e {
                            ResolveError::Unavailable(msg) => msg.as_str(),
                            ResolveError::NoRecords => "no records",
                        },
                        family = family.as_str(),
                        "direct upstream address query attempt failed",
                    );
                    last = e;
                }
            }
        }
        Err(last)
    }
}

/// Second-source confirmation for a suspect RULE-host answer.
///
/// The captured ISP upstream is what preserves split-horizon zones, but a
/// filtering provider answers rule hosts with a placeholder rather than a
/// destination: loopback/unspecified stubs, a bare NXDOMAIN (observed on
/// rotating `videocdn.test` video nodes), or a synthetic address pair handed
/// to every blocked name alike. Such an answer is worthless to enforcement, so
/// this decorator re-asks the public resolvers
/// ([`crate::dns_egress::PUBLIC_DNS_SERVERS`]). It fires only when the captured
/// upstream's answer is already unusable, so there is nothing to lose by
/// asking. When an egress policy is wired (see [`Self::with_egress`]) the
/// confirming query leaves through the tunnel — on the primary link the same
/// interception that produced the placeholder also answers the confirmation.
///
/// Two triggers, both cheap and both requiring an actual suspicion — the
/// ordinary answer never leaves the primary path:
///
/// 1. **Nothing in the answer could be a destination** (see
///    [`crate::dns_address_sanity`]), NXDOMAIN included.
/// 2. **The whole address set already belongs to an unrelated hostname** — one
///    upstream cache entry serving every filtered name at once. Read from the
///    recent-resolution memory the resolver already maintains, so it costs no
///    extra work.
///
/// What counts as confirmation differs per trigger. An unusable answer is
/// settled by any usable one. A reuse collision is settled by *agreement*: an
/// upstream serving one cache entry for many names cannot make an independent
/// resolver repeat it, so a second source returning the same addresses proves
/// the set genuine. Demanding that the second answer raise no suspicion would
/// reject every honest one, since a truthful answer carries the very address
/// set that raised the alarm.
///
/// When nothing confirms — or the confirmation budget runs out — the original
/// outcome is returned unchanged (split horizon keeps working: an internal-zone
/// host resolves fine upstream and never reaches the fallback at all).
pub struct PoisonFallbackUpstreamResolver {
    inner: Arc<dyn UpstreamResolver>,
    fallbacks: Vec<Arc<dyn UpstreamResolver>>,
    /// Memory of what other rule hostnames recently resolved to. `None` = the
    /// reuse trigger is not wired (tests / non-resolver callers).
    recent: Option<Arc<RecentRuleAddressIndex>>,
    /// Hosts whose upstream answer was recently found unusable, so the next
    /// query skips the doomed round-trip.
    verdicts: Mutex<HostVerdicts>,
}

/// What a confirmation round last learned about a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostVerdict {
    /// The captured upstream's answer was unusable and a public resolver
    /// answered clean.
    UpstreamUnusable,
    /// Every source agreed the name has nothing to pin.
    NothingToPin,
}

/// Bounded, short-lived memory of [`HostVerdict`]s. A wrong entry costs at
/// most one TTL of the old behaviour, so a provider that stops filtering is
/// noticed within it.
#[derive(Default)]
struct HostVerdicts {
    entries: std::collections::HashMap<(Box<str>, bool), (Instant, HostVerdict)>,
}

impl HostVerdicts {
    const TTL: Duration = Duration::from_secs(120);
    const CAPACITY: usize = 512;

    fn key(hostname: &str, family: AddressFamily) -> (Box<str>, bool) {
        (
            hostname.to_ascii_lowercase().into_boxed_str(),
            family == AddressFamily::Ipv6,
        )
    }

    fn recall(
        &mut self,
        hostname: &str,
        family: AddressFamily,
        now: Instant,
    ) -> Option<HostVerdict> {
        let key = Self::key(hostname, family);
        match self.entries.get(&key) {
            Some((until, verdict)) if *until > now => Some(*verdict),
            Some(_) => {
                self.entries.remove(&key);
                None
            }
            None => None,
        }
    }

    fn remember(
        &mut self,
        hostname: &str,
        family: AddressFamily,
        verdict: HostVerdict,
        now: Instant,
    ) {
        if self.entries.len() >= Self::CAPACITY {
            self.entries.retain(|_, (until, _)| *until > now);
            if self.entries.len() >= Self::CAPACITY {
                return;
            }
        }
        self.entries
            .insert(Self::key(hostname, family), (now + Self::TTL, verdict));
    }

    fn forget(&mut self, hostname: &str, family: AddressFamily) {
        self.entries.remove(&Self::key(hostname, family));
    }
}

/// Why an upstream answer is not taken at face value.
#[derive(Clone, Debug)]
enum Suspicion {
    /// Not one address in it could be a destination.
    NoUsableAddress,
    /// The whole address set is already spoken for by an unrelated hostname.
    AlsoAnsweredFor(String),
}

impl Suspicion {
    fn as_str(&self) -> &'static str {
        match self {
            Self::NoUsableAddress => "no usable address",
            Self::AlsoAnsweredFor(_) => "same address set as an unrelated host",
        }
    }
}

/// How an independent resolver settled a suspicion.
#[derive(Clone, Copy, Debug)]
enum Confirmation {
    /// It named the same addresses — the alarm was a false positive.
    Agreed,
    /// It named different, usable addresses — those are answered instead.
    Replaced,
}

impl PoisonFallbackUpstreamResolver {
    /// Per-attempt timeout for one public resolver. A working link answers a
    /// public resolver in tens of milliseconds; this only bounds a dead one.
    const FALLBACK_TIMEOUT: Duration = Duration::from_millis(700);

    /// Wall-clock cap on the whole confirmation, checked before each attempt.
    /// Two attempts fit inside it, so the client's answer is delayed by at most
    /// this much — comfortably under the listener's forward timeout. Past the
    /// cap the upstream answer is returned unconfirmed, and the downstream
    /// sanity gate then refuses to pin it.
    const CONFIRM_BUDGET: Duration = Duration::from_millis(1400);

    #[must_use]
    pub fn new(inner: Arc<dyn UpstreamResolver>) -> Self {
        Self {
            inner,
            fallbacks: Self::public_fallbacks(None, pin_ipv4_to_interface),
            recent: None,
            verdicts: Mutex::new(HostVerdicts::default()),
        }
    }

    /// Send the confirming query through the tunnel whenever the egress policy
    /// says one is available.
    ///
    /// Asking a public resolver over plain UDP/53 on the primary link does not
    /// escape a provider that answers for names it filters — the same
    /// interception that produced the placeholder answers the confirmation too,
    /// so the second source agrees with the first and the host is never pinned.
    /// The tunnel is what makes the second source independent. Degrades on its
    /// own: with the feature off or the tunnel down the policy returns nothing
    /// and the query takes the primary path exactly as before.
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<dyn crate::dns_egress::DnsEgressPolicy>) -> Self {
        self.fallbacks = Self::public_fallbacks(Some(egress), pin_ipv4_to_interface);
        self
    }

    fn public_fallbacks(
        egress: Option<Arc<dyn crate::dns_egress::DnsEgressPolicy>>,
        pin_interface: PinInterface,
    ) -> Vec<Arc<dyn UpstreamResolver>> {
        crate::dns_egress::PUBLIC_DNS_SERVERS
            .iter()
            .map(|ip| {
                let mut resolver = DirectUdpUpstreamResolver::new(
                    std::net::SocketAddr::from((*ip, 53)),
                    Self::FALLBACK_TIMEOUT,
                    1,
                );
                resolver.pin_interface = pin_interface;
                if let Some(policy) = egress.clone() {
                    resolver = resolver.with_egress(policy);
                }
                Arc::new(resolver) as Arc<dyn UpstreamResolver>
            })
            .collect()
    }

    /// Replace the fallback resolvers (tests).
    #[must_use]
    pub fn with_fallbacks(mut self, fallbacks: Vec<Arc<dyn UpstreamResolver>>) -> Self {
        self.fallbacks = fallbacks;
        self
    }

    /// Wire the recent-resolution memory that arms the address-reuse trigger.
    #[must_use]
    pub fn with_recent_addresses(mut self, recent: Arc<RecentRuleAddressIndex>) -> Self {
        self.recent = Some(recent);
        self
    }

    /// Is the whole answer already remembered for ONE other hostname that
    /// shares no origin with this one? Two unrelated names cannot honestly
    /// resolve to an identical set.
    ///
    /// Bails on the first address nobody remembers, so an ordinary answer costs
    /// a single map lookup.
    fn reused_by_another_host(&self, hostname: &str, addresses: &[Ipv4Addr]) -> Option<String> {
        let recent = self.recent.as_ref()?;
        let mut owner: Option<String> = None;
        for ip in addresses {
            let previous = recent.lookup(*ip)?;
            if crate::dns_resolver::hosts_share_origin(hostname, &previous) {
                return None;
            }
            match &owner {
                None => owner = Some(previous),
                // More than one prior owner means a shared front end, not a
                // wholesale reassignment.
                Some(seen) if *seen != previous => return None,
                Some(_) => {}
            }
        }
        owner
    }

    /// Why `resolved` needs a second source, or `None` when it stands alone.
    fn suspicion(
        &self,
        hostname: &str,
        resolved: &ResolvedAddresses,
        family: AddressFamily,
    ) -> Option<Suspicion> {
        match family {
            AddressFamily::Ipv4 => {
                let answered = crate::dns_wire::only_v4(&resolved.addresses);
                if matches!(classify_answer(&answered), AnswerSanity::Unusable) {
                    return Some(Suspicion::NoUsableAddress);
                }
                self.reused_by_another_host(hostname, &answered)
                    .map(Suspicion::AlsoAnsweredFor)
            }
            // The reuse memory holds IPv4 fronts only. An empty AAAA answer is
            // the ordinary one, so only a non-empty set of placeholders is a doubt.
            AddressFamily::Ipv6 => (!resolved.addresses.is_empty()
                && carries_nothing_to_pin(resolved, family))
            .then_some(Suspicion::NoUsableAddress),
        }
    }

    fn recall_verdict(&self, hostname: &str, family: AddressFamily) -> Option<HostVerdict> {
        let mut verdicts = self.verdicts.lock().unwrap_or_else(|p| p.into_inner());
        verdicts.recall(hostname, family, Instant::now())
    }

    fn remember_verdict(&self, hostname: &str, family: AddressFamily, verdict: HostVerdict) {
        let mut verdicts = self.verdicts.lock().unwrap_or_else(|p| p.into_inner());
        verdicts.remember(hostname, family, verdict, Instant::now());
    }

    fn forget_verdict(&self, hostname: &str, family: AddressFamily) {
        let mut verdicts = self.verdicts.lock().unwrap_or_else(|p| p.into_inner());
        verdicts.forget(hostname, family);
    }

    /// Straight to the public resolvers for a host whose upstream answer was
    /// recently unusable. `None` sends the caller down the ordinary path.
    fn ask_fallbacks_directly(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
    ) -> Option<ResolvedAddresses> {
        let started = Instant::now();
        let budget = budget.min(Self::CONFIRM_BUDGET);
        for fallback in &self.fallbacks {
            let left = budget.saturating_sub(started.elapsed());
            if left.is_zero() {
                break;
            }
            let Ok(candidate) = fallback.resolve_within(hostname, family, left) else {
                continue;
            };
            if self
                .confirmation(
                    hostname,
                    &Suspicion::NoUsableAddress,
                    None,
                    &candidate,
                    family,
                )
                .is_some()
            {
                crate::dns_tamper_summary::record(hostname);
                return Some(candidate);
            }
        }
        None
    }

    /// How `candidate` settles `suspicion`, or `None` when it does not.
    fn confirmation(
        &self,
        hostname: &str,
        suspicion: &Suspicion,
        primary: Option<&ResolvedAddresses>,
        candidate: &ResolvedAddresses,
        family: AddressFamily,
    ) -> Option<Confirmation> {
        if carries_nothing_to_pin(candidate, family) {
            return None;
        }
        let agreed = matches!(suspicion, Suspicion::AlsoAnsweredFor(_))
            && primary.is_some_and(|p| same_address_set(&p.addresses, &candidate.addresses));
        if agreed {
            return Some(Confirmation::Agreed);
        }
        if family == AddressFamily::Ipv6 {
            return Some(Confirmation::Replaced);
        }
        self.reused_by_another_host(hostname, &crate::dns_wire::only_v4(&candidate.addresses))
            .is_none()
            .then_some(Confirmation::Replaced)
    }
}

/// What kept a confirmation round from confirming, as the log says it.
fn unconfirmed_because(out_of_time: bool, failure: Option<&str>) -> String {
    match (failure, out_of_time) {
        (Some(why), true) => format!("{why}; then out of time"),
        (Some(why), false) => why.to_string(),
        (None, true) => "out of time".to_string(),
        (None, false) => "no usable answer".to_string(),
    }
}

/// An IPv6 address a route or a filter could name.
fn usable_v6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if !crate::dns_address_sanity::is_unreachable_v6(v6))
}

/// Whether an answer holds no address of `family` that could ever be pinned —
/// either it names none at all, or every one of them is a placeholder.
///
/// The two are the same for the caller (there is nothing to enforce on) but
/// they are NOT the same evidence, which is why the loop below asks who
/// answered rather than only what they said.
fn carries_nothing_to_pin(answer: &ResolvedAddresses, family: AddressFamily) -> bool {
    answer.addresses.is_empty()
        || match family {
            AddressFamily::Ipv4 => matches!(
                classify_answer(&crate::dns_wire::only_v4(&answer.addresses)),
                AnswerSanity::Unusable
            ),
            AddressFamily::Ipv6 => !answer.addresses.iter().any(usable_v6),
        }
}

/// Do two answers name the same addresses, order aside? Answer sets are a
/// handful of entries, so the quadratic scan beats allocating a set.
fn same_address_set(a: &[IpAddr], b: &[IpAddr]) -> bool {
    a.len() == b.len() && a.iter().all(|ip| b.contains(ip))
}

impl UpstreamResolver for PoisonFallbackUpstreamResolver {
    /// No second opinion: the public resolvers' queries would be made by
    /// resolvers of their own, and only the inner one is held to the tunnel.
    fn resolve_tunnel_only_within(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        self.inner
            .resolve_tunnel_only_within(hostname, family, budget)
    }

    fn resolve_within(
        &self,
        hostname: &str,
        family: AddressFamily,
        budget: Duration,
    ) -> Result<ResolvedAddresses, ResolveError> {
        let call_started = std::time::Instant::now();
        let verdict = self.recall_verdict(hostname, family);
        if verdict == Some(HostVerdict::UpstreamUnusable) {
            if let Some(answer) = self.ask_fallbacks_directly(hostname, family, budget) {
                return Ok(answer);
            }
            self.forget_verdict(hostname, family);
        }
        let primary = self.inner.resolve_within(hostname, family, budget);
        // Everyone agreed last time that there is nothing to pin: the ordinary
        // answer goes out without another confirmation round.
        if verdict == Some(HostVerdict::NothingToPin) {
            return primary;
        }
        let suspicion = match &primary {
            Ok(resolved) => self.suspicion(hostname, resolved, family),
            // A filtering provider's refusal shows on the A answer, asked
            // beside this one; a host without AAAA is the common case, and
            // doubting it would put a second round-trip on nearly every one.
            Err(ResolveError::NoRecords) => {
                (family == AddressFamily::Ipv4).then_some(Suspicion::NoUsableAddress)
            }
            // Transport failure: the egress policy / attempt rotation already
            // handles availability; adding more timeouts here would only stall
            // the client.
            Err(ResolveError::Unavailable(_)) => None,
        };
        let Some(suspicion) = suspicion else {
            return primary;
        };
        if let Suspicion::AlsoAnsweredFor(other) = &suspicion {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-reuse-suspected",
                host = %hostname,
                also_answered_for = %other,
                "upstream handed this host the exact address set of an unrelated one — asking a second source",
            );
        }
        let started = std::time::Instant::now();
        // The confirmation round gets what the primary resolve left, capped at
        // its own budget: a doubt worth a second opinion is not worth the
        // client's whole wait.
        let confirm_budget = budget
            .saturating_sub(call_started.elapsed())
            .min(Self::CONFIRM_BUDGET);
        // Did anyone answer at all, and did they see what we saw? A second
        // source that replies "this name has no address" has CONFIRMED the
        // doubt, not failed to resolve it — and most rule hosts are zone
        // suffixes whose apex legitimately carries no A record.
        let mut second_source_saw_nothing_either = false;
        // Why nothing confirmed, for the log: a round cut short and a source
        // that failed call for different fixes.
        let mut out_of_time = false;
        let mut failure: Option<String> = None;
        for fallback in &self.fallbacks {
            let left = confirm_budget.saturating_sub(started.elapsed());
            if left.is_zero() {
                out_of_time = true;
                break;
            }
            let candidate = match fallback.resolve_within(hostname, family, left) {
                Ok(candidate) => candidate,
                // NXDOMAIN or an empty answer is the second source's answer,
                // not its failure.
                Err(ResolveError::NoRecords) => {
                    second_source_saw_nothing_either = true;
                    continue;
                }
                Err(ResolveError::Unavailable(why)) => {
                    failure = Some(why);
                    continue;
                }
            };
            second_source_saw_nothing_either |= carries_nothing_to_pin(&candidate, family);
            match self.confirmation(
                hostname,
                &suspicion,
                primary.as_ref().ok(),
                &candidate,
                family,
            ) {
                Some(Confirmation::Agreed) => {
                    tracing::info!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-confirmation-agreed",
                        host = %hostname,
                        addresses = candidate.addresses.len(),
                        "an independent resolver named the same addresses — the reuse alarm was a false alarm",
                    );
                    return Ok(candidate);
                }
                Some(Confirmation::Replaced) => {
                    crate::dns_tamper_summary::record(hostname);
                    if matches!(suspicion, Suspicion::NoUsableAddress) {
                        self.remember_verdict(hostname, family, HostVerdict::UpstreamUnusable);
                    }
                    tracing::info!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-fallback-answered-clean",
                        host = %hostname,
                        reason = %suspicion.as_str(),
                        addresses = candidate.addresses.len(),
                        "captured upstream answered a rule host with an unusable answer — a public resolver answered clean",
                    );
                    return Ok(candidate);
                }
                None => {}
            }
        }
        // Two different outcomes, so two messages: an unusable answer really is
        // dropped by the downstream sanity gate, a reuse collision is not.
        match &suspicion {
            // Everyone agrees the name has nothing to pin. On a rule book full
            // of zone suffixes that is the ORDINARY answer for the apex, and
            // reporting it as a failed confirmation buried the real alarms:
            // measured at ten a minute on a live machine, every one of them a
            // CDN zone with no A record of its own.
            Suspicion::NoUsableAddress if second_source_saw_nothing_either => {
                self.remember_verdict(hostname, family, HostVerdict::NothingToPin);
                tracing::debug!(
                    target: "nrr::dns-resolver",
                    host = %hostname,
                    "a second source agrees this host has no address of its own — nothing to pin",
                );
            }
            Suspicion::NoUsableAddress => tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-unconfirmed-answer",
                host = %hostname,
                reason = %suspicion.as_str(),
                second_source = %unconfirmed_because(out_of_time, failure.as_deref()),
                "no second source could confirm this host's addresses — returning the upstream answer unconfirmed (it will not be pinned)",
            ),
            Suspicion::AlsoAnsweredFor(other) => tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-reuse-unconfirmed",
                host = %hostname,
                also_answered_for = %other,
                "no second source could confirm this host's addresses — answering with the upstream set as-is",
            ),
        }
        primary
    }
}

/// hosts-bypass decorator over the platform [`DnsResolverPort`].
///
/// The seeder / DNS-refresh resolve rule hosts through the OS resolver, which
/// honours the hosts/adblock file — so a pinned rule host (an adblock entry
/// mapping it to `127.0.0.1`) never yields a routable public IP and the
/// rule never enforces. When the per-SID `resolve_hosts_bypass` posture is ON
/// (the default), this decorator resolves rule hosts DIRECTLY against the
/// selected upstream instead. Protected names require HTTPS on Secondary.
/// Only ordinary names may fall back to the system resolver.
///
/// OS-neutral: the *mechanism* for capturing the upstream address and reading
/// the per-SID posture is injected as closures by the per-OS composition root.
pub struct HostsBypassDnsResolver {
    system: Arc<dyn DnsResolverPort>,
    bypass_enabled: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Full upstream address (the composition root supplies `captured_ip:53`;
    /// tests supply an ephemeral fake). `None` = no upstream available.
    upstream: Arc<dyn Fn() -> Option<std::net::SocketAddr> + Send + Sync>,
    timeout: Duration,
    /// Optional DNS-over-secondary policy, handed to each direct query so the
    /// seeder and refresh take the same egress path as the Mode-B resolver.
    egress: Option<Arc<dyn crate::dns_egress::DnsEgressPolicy>>,
    /// The hosts file, whose real (not black-hole) address for a rule host is
    /// where programs connect, past the public answer.
    hosts: Option<Arc<dyn nrr_platform_api::hosts_file::HostsFileReader>>,
}

impl HostsBypassDnsResolver {
    pub fn new(
        system: Arc<dyn DnsResolverPort>,
        bypass_enabled: Arc<dyn Fn() -> bool + Send + Sync>,
        upstream: Arc<dyn Fn() -> Option<std::net::SocketAddr> + Send + Sync>,
        timeout: Duration,
    ) -> Self {
        Self {
            system,
            bypass_enabled,
            upstream,
            timeout,
            egress: None,
            hosts: None,
        }
    }

    /// Keep the hosts file's real address for a rule host beside the public
    /// one. Chain after [`Self::new`].
    pub fn with_hosts(
        mut self,
        hosts: Arc<dyn nrr_platform_api::hosts_file::HostsFileReader>,
    ) -> Self {
        self.hosts = Some(hosts);
        self
    }

    /// The hosts file's address for `hostname` in `family`, when it is one a
    /// connection can reach (a black-hole pin is not).
    fn hosts_address(&self, hostname: &str, family: AddressFamily) -> Option<IpAddr> {
        self.hosts
            .as_ref()?
            .lookup(hostname)?
            .address_of(matches!(family, AddressFamily::Ipv6))
            .filter(|ip| !is_non_routable(ip))
    }

    /// Attach the DNS-over-secondary policy so the direct (hosts-bypassing)
    /// queries this resolver makes leave over the same link as the Mode-B
    /// resolver's. Chain after [`Self::new`].
    pub fn with_egress(mut self, egress: Arc<dyn crate::dns_egress::DnsEgressPolicy>) -> Self {
        self.egress = Some(egress);
        self
    }
}

impl DnsResolverPort for HostsBypassDnsResolver {
    fn resolve(
        &self,
        hostname: &str,
        family: AddressFamily,
    ) -> Result<ResolvedRecord, DnsResolverError> {
        let canonical = nrr_platform_api::dns::canonicalize_hostname(hostname);
        if canonical.is_empty() {
            return Err(DnsResolverError::InvalidName { name: canonical });
        }
        let protected = self
            .egress
            .as_ref()
            .is_some_and(|policy| policy.requires_secondary(&canonical));
        if !(self.bypass_enabled)() && !protected {
            return self.system.resolve(hostname, family);
        }
        let pinned = self.hosts_address(&canonical, family);
        if !(self.bypass_enabled)() && protected {
            if let Some(ip) = pinned {
                return Ok(ResolvedRecord {
                    canonical_hostname: canonical,
                    addresses: vec![ip],
                    ttl_seconds: None,
                });
            }
        }
        let server = match (self.upstream)() {
            Some(server) => server,
            // The protected decision supplies its own upstream. The placeholder
            // is never sent to: SecondaryUnavailable fails before opening a socket.
            None if protected => std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            None => return self.system.resolve(hostname, family),
        };
        let mut direct = DirectUdpUpstreamResolver::new(server, self.timeout, 2);
        if let Some(policy) = &self.egress {
            direct = direct.with_egress(Arc::clone(policy));
        }
        let answer = if protected {
            direct.resolve_tunnel_only_within(&canonical, family, self.timeout.saturating_mul(2))
        } else {
            direct.resolve(&canonical, family)
        };
        match answer {
            Ok(ResolvedAddresses {
                mut addresses,
                ttl_seconds,
            }) => {
                if let Some(ip) = pinned.filter(|ip| !addresses.contains(ip)) {
                    addresses.push(ip);
                }
                Ok(ResolvedRecord {
                    canonical_hostname: canonical,
                    addresses,
                    ttl_seconds: Some(ttl_seconds),
                })
            }
            // A name only the hosts file knows is still where programs go.
            Err(ResolveError::NoRecords) => match pinned {
                Some(ip) => Ok(ResolvedRecord {
                    canonical_hostname: canonical,
                    addresses: vec![ip],
                    ttl_seconds: None,
                }),
                None => Err(DnsResolverError::NxDomain {
                    hostname: canonical,
                }),
            },
            // Transient direct failure → system fallback. A hosts-poisoned
            // loopback answer is filtered downstream; an unreachable upstream
            // must not zero out general rule seeding.
            Err(ResolveError::Unavailable(reason)) => {
                if protected {
                    return Err(DnsResolverError::Timeout {
                        hostname: canonical,
                    });
                }
                tracing::debug!(
                    target: "nrr::dns-resolver",
                    host = %canonical,
                    upstream = %server,
                    reason = %reason,
                    "hosts-bypass direct resolve failed — falling back to the system resolver",
                );
                self.system.resolve(hostname, family)
            }
        }
    }
}

/// Build the FQDN-cache entry for a resolver fact, dropping non-routable
/// addresses first (an ad-block hosts pin to `127.0.0.1` / `0.0.0.0` must never
/// become a `/32` route out the secondary link). `None` when nothing routable
/// remains — the caller then records nothing. Pure; the injected `now` keeps it
/// deterministic for tests.
fn build_resolution_entry(
    hostname: &str,
    resolved: &ResolvedAddresses,
    now: SystemTime,
) -> Option<ResolutionEntry> {
    let routable: Vec<IpAddr> = resolved
        .addresses
        .iter()
        .copied()
        .filter(|ip| !is_non_routable(ip))
        .collect();
    if routable.is_empty() {
        return None;
    }
    Some(ResolutionEntry {
        canonical_hostname: hostname.to_string(),
        raw_hostname_sample: None,
        resolved_ips: routable,
        ttl_seconds: Some(resolved.ttl_seconds),
        source: StorageResolutionSource::Dns,
        resolved_at: now,
        active_revision_id: None,
    })
}

/// [`FactSink`] that upserts resolver-learned facts into the FQDN cache with
/// `source = Dns` (union semantics via the `UNIQUE(hostname, ip, source)`
/// constraint), mirroring the seeder's proven upsert path.
pub struct CacheFactSink {
    cache: Arc<Mutex<dyn CacheRepository + Send>>,
    /// Read-side view over the same cache for the stable-answer
    /// preference ([`FactSink::cached_routable_ips`]).
    lookup: crate::fqdn_cache_lookup::SqliteFqdnCacheLookup,
}

impl CacheFactSink {
    pub fn new(cache: Arc<Mutex<dyn CacheRepository + Send>>) -> Self {
        let lookup = crate::fqdn_cache_lookup::SqliteFqdnCacheLookup::new(
            Arc::clone(&cache),
            nrr_domain::decision_lookup::FreshnessThresholds::default_production(),
        );
        Self { cache, lookup }
    }
}

impl FactSink for CacheFactSink {
    fn record(&self, hostname: &str, resolved: &ResolvedAddresses) {
        let Some(entry) = build_resolution_entry(hostname, resolved, SystemTime::now()) else {
            return; // nothing routable to enforce
        };
        let guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Err(e) = guard.upsert_resolution(entry) {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-cache-upsert-failed",
                error = %e,
                "upsert_resolution failed while recording resolver fact",
            );
        }
    }

    fn cached_routable_ips(&self, hostname: &str) -> Vec<Ipv4Addr> {
        use crate::fqdn_cache_lookup::FqdnCacheLookup;
        // This feeds an `A` answer, so it is the v4 half by construction; the
        // AAAA answer gets its own selection when the family is enforced.
        crate::dns_wire::only_v4(&self.lookup.ips_for_hostname(hostname))
    }
}

/// production [`SecondaryOwnedIps`]: what the routing-active principal's
/// secondary rules send over the additional link — the rule-book × FQDN-cache
/// join the DNS observer uses, plus the networks the arbiter gives that link
/// ([`crate::secondary_address_owners::SecondaryAddressOwners`]). Memoized
/// for a few seconds — the listener consults it on every direct-host `A`
/// answer, and the underlying join walks the whole secondary rule fan-out.
///
/// ## Why this set is NOT gated on the secondary being usable
///
/// Gating this set on the secondary being usable is tempting: "nothing is
/// pinned to a dead link, so there is nothing to steer away from." The premise
/// is inverted: an unusable secondary is exactly when the fail-closed posture
/// installs a BLOCK over these addresses, so they go from "would take a
/// detour" to "will be dropped" — the moment a direct host most needs to be
/// steered off them. Gating on usability would let a direct host that shares
/// front-end addresses with a secondary rule host receive those addresses
/// verbatim while the secondary is down, losing connectivity instead of being
/// steered onto clean ones. Steering is therefore unconditional.
///
/// Steering away can never leak rule-host traffic: it only ever REMOVES
/// addresses from a NON-rule host's answer (rule hosts are intercepted and
/// answered upstream of this path), and it removes nothing from the enforced
/// pin/block set. The worst case is over-caution — a direct host is offered a
/// smaller address set than it strictly needed, and a fully-shared answer falls
/// through to the unchanged fail-open reply.
/// The last owned set and when it was built, shared with its rebuild.
type OwnersMemo = Arc<Mutex<Option<(std::time::Instant, Arc<SecondaryAddressOwners>)>>>;

pub struct ActiveSecondaryOwnedIps {
    rules_provider: Arc<dyn RulesProvider>,
    principals: ResolverPrincipalsFn,
    fqdn: Arc<dyn crate::fqdn_cache_lookup::FqdnCacheLookup>,
    memo: OwnersMemo,
    /// A rebuild runs beside the queries; at most one at a time.
    rebuilding: Arc<std::sync::atomic::AtomicBool>,
}

/// How long one computed owned-set snapshot serves steering before a rebuild.
/// Short enough to follow rule edits / cache growth promptly; long enough that
/// a burst of DNS queries costs one join, not one per query.
const OWNED_SET_MEMO_TTL: Duration = Duration::from_secs(3);

impl ActiveSecondaryOwnedIps {
    pub fn new(
        rules_provider: Arc<dyn RulesProvider>,
        active_sid: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        fqdn: Arc<dyn crate::fqdn_cache_lookup::FqdnCacheLookup>,
    ) -> Self {
        Self {
            rules_provider,
            principals: principals_of_routing_user(active_sid),
            fqdn,
            memo: Arc::new(Mutex::new(None)),
            rebuilding: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Build the set now, on the caller's thread, so the first query finds it.
    pub fn prime(&self) {
        let _ = self.owned_ips_at(std::time::Instant::now());
    }

    /// Steer away from any served user's additional-link addresses: on a
    /// machine-wide route table, each of them is somebody's tunnel.
    #[must_use]
    pub fn with_served(mut self, served: ResolverPrincipalsFn) -> Self {
        self.principals = served;
        self
    }

    fn rebuild(
        rules_provider: &dyn RulesProvider,
        principals: &ResolverPrincipalsFn,
        fqdn: &dyn crate::fqdn_cache_lookup::FqdnCacheLookup,
    ) -> SecondaryAddressOwners {
        let parts = principals()
            .iter()
            .filter_map(|sid| rules_provider.active_rules_for(sid))
            .map(|snapshot| SecondaryAddressOwners::build(&snapshot.rule_book, fqdn))
            .collect();
        SecondaryAddressOwners::union(parts)
    }

    /// Memoized read with an injected `now` — the trait impl passes
    /// `Instant::now()`; tests advance `now` to cross the memo TTL without
    /// sleeping. Only the very first build runs on the caller's thread: a
    /// stale set keeps answering while a worker rebuilds it, since a rebuild
    /// waits on the rule store's lock and walks the address cache.
    fn owned_ips_at(&self, now: std::time::Instant) -> std::sync::Arc<SecondaryAddressOwners> {
        let mut guard = self.memo.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, set)) = guard.as_ref() {
            // An `Arc` clone: every direct answer takes this path, and the
            // set is the whole pinned address space.
            let set = std::sync::Arc::clone(set);
            if now.saturating_duration_since(*at) >= OWNED_SET_MEMO_TTL {
                drop(guard);
                self.rebuild_in_background(now);
            }
            return set;
        }
        let set = std::sync::Arc::new(Self::rebuild(
            self.rules_provider.as_ref(),
            &self.principals,
            self.fqdn.as_ref(),
        ));
        *guard = Some((now, std::sync::Arc::clone(&set)));
        set
    }

    /// The set as of `asked`, built on a worker; a call while one runs is
    /// answered by it.
    fn rebuild_in_background(&self, asked: std::time::Instant) {
        use std::sync::atomic::Ordering;
        if self.rebuilding.swap(true, Ordering::AcqRel) {
            return;
        }
        /// Clears the flag however the worker ends: left set, the set would
        /// never be rebuilt again.
        struct Done(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let rules_provider = Arc::clone(&self.rules_provider);
        let principals = Arc::clone(&self.principals);
        let fqdn = Arc::clone(&self.fqdn);
        let memo = Arc::clone(&self.memo);
        let done = Done(Arc::clone(&self.rebuilding));
        let spawned = std::thread::Builder::new()
            .name("nrr-dns-steering-set".into())
            .spawn(move || {
                let _done = done;
                let set = Arc::new(Self::rebuild(
                    rules_provider.as_ref(),
                    &principals,
                    fqdn.as_ref(),
                ));
                *memo.lock().unwrap_or_else(|p| p.into_inner()) = Some((asked, set));
            });
        // A failed spawn drops the closure and its `Done`: the next query
        // tries again, answered by the stale set meanwhile.
        if let Err(e) = spawned {
            tracing::warn!(
                target: "nrr::dns-resolver",
                error = %e,
                "could not start the steering-set rebuild; the previous set stays in use",
            );
        }
    }
}

impl crate::dns_resolver::SecondaryOwnedIps for ActiveSecondaryOwnedIps {
    fn secondary_owned_ips(&self) -> std::sync::Arc<SecondaryAddressOwners> {
        self.owned_ips_at(std::time::Instant::now())
    }
}

/// [`SyncReconciler`] that drives the existing route/WFP reconcile — the
/// `RouteRecomputeHook` (seed + `recompute_active` + leak-guard coverage) — and
/// blocks until it finishes, bounded by the caller's deadline. The reconcile is
/// synchronous and idempotent, so "it returned" means the routes + filters are
/// installed; running it inline is the "awaitable" the resolver needs.
///
/// To honour the deadline without a cancellable reconcile, the hook runs on ONE
/// dedicated worker thread and callers wait on a generation counter: if the
/// deadline elapses first we report [`ReconcileOutcome::DeadlineExceeded`]
/// (fail-open on latency — the app gets its answer while the reconcile finishes
/// in the background and the async safety tick converges). A slow enforcement
/// beats a stalled browser.
///
/// Coalescing: without it, thread-per-call reconciles convoy on the
/// orchestrator lock under an armed block-all — each new host spawns
/// another full reconcile, each one slower than the last, and the
/// answer-path budgets are blown. A caller instead registers its
/// generation (its facts are already recorded/registered by then) and is
/// satisfied by the first hook run that STARTS after its registration;
/// concurrent callers share that run. The worker lives for the reconciler's
/// lifetime and exits on drop.
pub struct HookSyncReconciler {
    hook: RouteRecomputeHook,
    state: Arc<(Mutex<ReconcileWorkerState>, std::sync::Condvar)>,
    /// Duration of the last completed hook run, in milliseconds; `0` until one
    /// has finished. Read by [`SyncReconciler::typical_run`].
    last_run_ms: Arc<std::sync::atomic::AtomicU64>,
    first_contact: Option<FirstContactFn>,
    first_contact_v6: Option<FirstContactV6Fn>,
    /// What the first-contact routes cost the answers that waited on them.
    first_contact_timing: FirstContactTiming,
    /// Where the worker reports; a hook running past
    /// [`RECONCILE_WORK_DEADLINE`] is a hang every waiter pays for.
    liveness: Option<Arc<crate::task_liveness::TaskLiveness>>,
    /// What a forced request runs instead of `hook`.
    forced_hook: Option<RouteRecomputeHook>,
}

/// A run shorter than this was an idle pass, not a plan and an apply.
const SKIPPED_PASS: Duration = Duration::from_millis(20);

/// One reconcile run longer than this is stuck, not slow: waiters give up on
/// it after a fraction of a second.
const RECONCILE_WORK_DEADLINE: Duration = Duration::from_secs(60);

/// A first contact above this held its DNS answer long enough to count.
const FIRST_CONTACT_SLOW: Duration = Duration::from_millis(5);
/// How often the cost of first contacts is written down, at most.
const FIRST_CONTACT_REPORT_EVERY: Duration = Duration::from_secs(60);

/// The time first-contact routes add to the DNS answers that wait on them,
/// summed and written down once a minute: the answer path is where a slow
/// route is paid, and one line per query would cost more than it tells.
#[derive(Default)]
struct FirstContactTiming {
    acc: Mutex<FirstContactAcc>,
}

#[derive(Default)]
struct FirstContactAcc {
    calls: u64,
    slow: u64,
    total: Duration,
    max: Duration,
    since: Option<Instant>,
}

/// One minute of first contacts, as written down.
#[derive(Debug, PartialEq, Eq)]
struct FirstContactSummary {
    calls: u64,
    slow: u64,
    avg_us: u64,
    max_us: u64,
}

impl FirstContactTiming {
    fn record(&self, elapsed: Duration, now: Instant) {
        if let Some(summary) = self.add(elapsed, now) {
            tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "dns-first-contact-timing",
                calls = summary.calls,
                slow = summary.slow,
                avg_us = summary.avg_us,
                max_us = summary.max_us,
                "first-contact routes: time added to DNS answers over the last minute",
            );
        }
    }

    /// Add one call; the summary once a report is due, which starts the next.
    fn add(&self, elapsed: Duration, now: Instant) -> Option<FirstContactSummary> {
        let mut acc = self.acc.lock().unwrap_or_else(|p| p.into_inner());
        let since = *acc.since.get_or_insert(now);
        acc.calls += 1;
        acc.total += elapsed;
        acc.max = acc.max.max(elapsed);
        if elapsed > FIRST_CONTACT_SLOW {
            acc.slow += 1;
        }
        if now.saturating_duration_since(since) < FIRST_CONTACT_REPORT_EVERY {
            return None;
        }
        let done = std::mem::take(&mut *acc);
        let micros = |d: Duration| u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        Some(FirstContactSummary {
            calls: done.calls,
            slow: done.slow,
            avg_us: micros(done.total) / done.calls.max(1),
            max_us: micros(done.max),
        })
    }
}

/// Routes a first contact's addresses ahead of the full run; returns how many
/// got their route. See [`SyncReconciler::install_first_contact`].
pub type FirstContactFn = Arc<dyn Fn(&[std::net::Ipv4Addr]) -> usize + Send + Sync>;

/// The same for an AAAA answer's addresses. A platform without a v6
/// first-contact route leaves it unset and its AAAA answers wait for the
/// full run, as before.
pub type FirstContactV6Fn = Arc<dyn Fn(&[std::net::Ipv6Addr]) -> usize + Send + Sync>;

#[derive(Default)]
struct ReconcileWorkerState {
    /// Highest generation any caller has requested.
    requested: u64,
    /// Highest generation the worker has fully reconciled (the hook run that
    /// completed it started no earlier than the request).
    completed: u64,
    /// Highest generation whose covering run panicked. Its waiters are
    /// answered at once instead of waiting out their deadline, and the worker
    /// does not re-run for it — a hook that always panics must not spin.
    failed: u64,
    /// Highest generation requested with the forced run.
    forced: u64,
    worker_spawned: bool,
    shutdown: bool,
}

impl HookSyncReconciler {
    pub fn new(hook: RouteRecomputeHook) -> Self {
        Self {
            hook,
            state: Arc::new((
                Mutex::new(ReconcileWorkerState::default()),
                std::sync::Condvar::new(),
            )),
            last_run_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            first_contact: None,
            first_contact_v6: None,
            first_contact_timing: FirstContactTiming::default(),
            liveness: None,
            forced_hook: None,
        }
    }

    /// The run a [`SyncReconciler::reconcile_forced`] request gets; without
    /// it a forced request is a plain one.
    #[must_use]
    pub fn with_forced_hook(mut self, hook: RouteRecomputeHook) -> Self {
        self.forced_hook = Some(hook);
        self
    }

    /// Report the worker to `liveness`.
    #[must_use]
    pub fn with_liveness(
        mut self,
        liveness: Option<Arc<crate::task_liveness::TaskLiveness>>,
    ) -> Self {
        self.liveness = liveness;
        self
    }

    #[must_use]
    pub fn with_first_contact(mut self, route: FirstContactFn) -> Self {
        self.first_contact = Some(route);
        self
    }

    #[must_use]
    pub fn with_first_contact_v6(mut self, route: FirstContactV6Fn) -> Self {
        self.first_contact_v6 = Some(route);
        self
    }

    /// Single worker loop: run the hook once per outstanding batch of requests,
    /// crediting every caller whose request preceded the run's start.
    fn worker_loop(
        hook: RouteRecomputeHook,
        forced_hook: Option<RouteRecomputeHook>,
        state: Arc<(Mutex<ReconcileWorkerState>, std::sync::Condvar)>,
        last_run: Arc<std::sync::atomic::AtomicU64>,
        liveness: Option<Arc<crate::task_liveness::TaskLiveness>>,
    ) {
        use crate::task_liveness::{ThreadExit, ThreadLease, Watch};
        let lease = liveness.as_ref().map(|liveness| {
            liveness.lease(
                crate::service_tasks::ServiceTaskKind::DnsReconcileWorker,
                None,
                Watch::Work(RECONCILE_WORK_DEADLINE),
            )
        });
        let (lock, cv) = &*state;
        loop {
            let (target, forced) = {
                let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                loop {
                    if guard.shutdown {
                        drop(guard);
                        if let Some(lease) = lease {
                            lease.finish(ThreadExit::Stopped);
                        }
                        return;
                    }
                    let done = guard.completed.max(guard.failed);
                    if guard.requested > done {
                        break (guard.requested, guard.forced > done);
                    }
                    guard = cv.wait(guard).unwrap_or_else(|p| p.into_inner());
                }
            };
            // Hook runs OUTSIDE the lock — new requests keep registering while
            // it works; they will be covered by the NEXT run (their facts may
            // have landed mid-run, so this run cannot vouch for them).
            let started = std::time::Instant::now();
            let run = lease.as_ref().map(ThreadLease::work);
            // A panic must not take the worker with it: the flag would still
            // say "spawned" and every later reconcile would wait out its
            // deadline, withholding every rule host until a restart.
            let run_hook = match (&forced_hook, forced) {
                (Some(forced_hook), true) => forced_hook,
                _ => &hook,
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_hook()));
            drop(run);
            if let Err(panic) = outcome {
                let detail = panic
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                tracing::error!(
                    target: "nrr::dns",
                    panic = %detail,
                    "route/WFP reconcile panicked — its waiters are told it did not install",
                );
                let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                guard.failed = guard.failed.max(target);
                cv.notify_all();
                continue;
            }
            let took = started.elapsed();
            // Published so the answer gate can tell a wait that can succeed
            // from one that cannot — see `SyncReconciler::typical_run`.
            // A pass skipped as unchanged says nothing about what a real one costs.
            if took >= SKIPPED_PASS {
                last_run.store(
                    took.as_millis().min(u128::from(u64::MAX)) as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            let credited = target.saturating_sub(guard.completed);
            let queued = guard.requested.saturating_sub(target);
            guard.completed = guard.completed.max(target);
            cv.notify_all();
            drop(guard);
            // The answer gate's budget is spent waiting for this, and a waiter
            // that arrived mid-run pays for this run PLUS the next one. Without
            // the duration, a run of unenforced answers cannot be told apart
            // from a resolver that never asked.
            tracing::debug!(
                target: "nrr::dns",
                took_ms = took.as_millis() as u64,
                credited,
                queued,
                "route/WFP reconcile run finished",
            );
        }
    }
}

impl HookSyncReconciler {
    fn wait_for_run(&self, deadline: Duration, forced: bool) -> ReconcileOutcome {
        let (lock, cv) = &*self.state;
        let my_gen = {
            let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            guard.requested += 1;
            if forced {
                guard.forced = guard.requested;
            }
            if !guard.worker_spawned {
                guard.worker_spawned = true;
                let hook = Arc::clone(&self.hook);
                let forced_hook = self.forced_hook.clone();
                let state = Arc::clone(&self.state);
                let last_run = Arc::clone(&self.last_run_ms);
                let liveness = self.liveness.clone();
                std::thread::spawn(move || {
                    Self::worker_loop(hook, forced_hook, state, last_run, liveness)
                });
            }
            cv.notify_all();
            guard.requested
        };
        let start = std::time::Instant::now();
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if guard.completed >= my_gen {
                return ReconcileOutcome::Installed;
            }
            // The run that covered this request panicked: not installed, and
            // the consumers already treat that like a missed deadline.
            if guard.failed >= my_gen {
                return ReconcileOutcome::DeadlineExceeded;
            }
            let Some(remaining) = deadline
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
            else {
                return ReconcileOutcome::DeadlineExceeded;
            };
            let (next, timeout) = cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|p| p.into_inner());
            guard = next;
            if timeout.timed_out() && guard.completed < my_gen {
                return ReconcileOutcome::DeadlineExceeded;
            }
        }
    }
}

impl Drop for HookSyncReconciler {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.shutdown = true;
        cv.notify_all();
    }
}

impl SyncReconciler for HookSyncReconciler {
    fn reconcile_forced(&self, deadline: Duration) -> ReconcileOutcome {
        self.wait_for_run(deadline, self.forced_hook.is_some())
    }

    fn reconcile_now(&self, deadline: Duration) -> ReconcileOutcome {
        self.wait_for_run(deadline, false)
    }

    fn request_reconcile_forced(&self) {
        let _ = self.reconcile_forced(Duration::ZERO);
    }

    fn typical_run(&self) -> Option<Duration> {
        match self.last_run_ms.load(std::sync::atomic::Ordering::Relaxed) {
            0 => None,
            ms => Some(Duration::from_millis(ms)),
        }
    }

    fn install_first_contact(&self, addresses: &[std::net::Ipv4Addr]) -> usize {
        let Some(route) = self.first_contact.as_ref() else {
            return 0;
        };
        let started = Instant::now();
        let routed = route(addresses);
        self.first_contact_timing
            .record(started.elapsed(), Instant::now());
        routed
    }

    fn install_first_contact_v6(&self, addresses: &[std::net::Ipv6Addr]) -> usize {
        let Some(route) = self.first_contact_v6.as_ref() else {
            return 0;
        };
        let started = Instant::now();
        let routed = route(addresses);
        self.first_contact_timing
            .record(started.elapsed(), Instant::now());
        routed
    }
}

/// Production [`crate::dns_resolver::EnforcedAddressView`]: the routing-active
/// principal's slice of what the last apply installed.
///
/// Keyed on the active SID rather than a union across principals — an address
/// enforced for somebody else says nothing about the connection this answer is
/// about to enable. With nobody routing-active nothing is enforced, which is
/// the truth: no principal's filters are installed.
pub struct ActiveSidEnforcedAddresses {
    active_sid: crate::supervised_runtime::ActiveRoutingSidFn,
    register: Arc<crate::enforced_addresses::EnforcedAddressRegister>,
    /// With several users served, a host's answer is held until it is carried
    /// for each user whose rule names it.
    owners: Option<Arc<ActiveRuleHostOracle>>,
}

impl ActiveSidEnforcedAddresses {
    pub fn new(active_sid: crate::supervised_runtime::ActiveRoutingSidFn) -> Self {
        Self {
            active_sid,
            register: crate::enforced_addresses::global_enforced_addresses(),
            owners: None,
        }
    }

    /// Judge each answer by the users whose rules name its host.
    #[must_use]
    pub fn with_host_owners(mut self, oracle: Arc<ActiveRuleHostOracle>) -> Self {
        self.owners = Some(oracle);
        self
    }

    /// Match the sampled filters against each subject's current stable book.
    /// The caller supplies the interface from the live route check.
    pub(crate) fn managed_paths_match(
        &self,
        binding: &ManagedDnsBinding,
        addresses: &[IpAddr],
        link: NonZeroU64,
    ) -> bool {
        let Some(oracle) = &self.owners else {
            return false;
        };
        let mut subjects = Vec::with_capacity(binding.users.len());
        for sid in &binding.users {
            let RulesRead::Rules(current) =
                oracle.books.rules_provider.rules_read_with_source_for(sid)
            else {
                return false;
            };
            if !matches!(&current.source, BookSource::Stored { owner, .. } if owner == binding.owner())
            {
                return false;
            }
            subjects.push((sid.clone(), current.source));
        }
        self.register
            .managed_paths_match(&subjects, addresses, link)
    }
}

impl crate::dns_resolver::EnforcedAddressView for ActiveSidEnforcedAddresses {
    fn is_enforced(&self, ip: std::net::Ipv4Addr) -> bool {
        (self.active_sid)().is_some_and(|sid| self.register.is_enforced(&sid, ip))
    }

    fn unenforced_for_host(
        &self,
        hostname: &str,
        answered: &[std::net::Ipv4Addr],
    ) -> Vec<std::net::Ipv4Addr> {
        let owners = match self.owners.as_ref() {
            Some(oracle) => match oracle.managed_dns_scope() {
                ManagedDnsScope::Shared(grant) => {
                    // This is a reconcile hint. Releasing a managed answer
                    // still requires the live route and all filter conditions.
                    if oracle.managed_requires_secondary(&grant, hostname) != Some(true) {
                        return answered.to_vec();
                    }
                    grant.users
                }
                ManagedDnsScope::Unavailable => return answered.to_vec(),
                ManagedDnsScope::Independent => oracle.owners_of(hostname),
            },
            None => Vec::new(),
        };
        // Resolve the routing user once and retain immutable readback sets for
        // the whole answer. A concurrent publish or sign-in must not make two
        // different users appear to cover one answer together.
        let owners = if owners.is_empty() {
            (self.active_sid)().into_iter().collect::<Vec<_>>()
        } else {
            owners
        };
        if owners.is_empty() {
            return answered.to_vec();
        }
        let snapshots = self.register.snapshots(&owners);
        answered
            .iter()
            .copied()
            .filter(|ip| !snapshots.iter().all(|set| set.contains(ip)))
            .collect()
    }
}

// ── FCrDNS learner adapters ──────────────────────────────────────────────────

use crate::dns_observation_consumer::DnsObservationConsumer;
use crate::fcrdns_learner::{ConfirmedHostSink, ReverseDnsResolver};

/// Production [`ReverseDnsResolver`]: PTR + forward-`A` over the captured trusted
/// upstream (raw UDP), reusing [`DirectUdpUpstreamResolver`]. The upstream address
/// is injected as a closure (the composition root supplies `captured_ip:53`) so
/// the same split-horizon server the OS uses answers — never a hardcoded public
/// resolver. Both calls are best-effort: any failure yields an empty result, so
/// the FCrDNS learner simply does not learn that IP.
pub struct FcrdnsUpstreamResolver {
    pin_interface: PinInterface,
    upstream: Arc<dyn Fn() -> Option<std::net::SocketAddr> + Send + Sync>,
    timeout: Duration,
    tunnel: Option<(
        Arc<dyn crate::dns_egress::DnsEgressPolicy>,
        Arc<std::sync::atomic::AtomicBool>,
    )>,
}

impl FcrdnsUpstreamResolver {
    pub fn new(
        upstream: Arc<dyn Fn() -> Option<std::net::SocketAddr> + Send + Sync>,
        timeout: Duration,
    ) -> Self {
        Self {
            upstream,
            timeout,
            tunnel: None,
            pin_interface: pin_ipv4_to_interface,
        }
    }

    /// Follow "DNS through the tunnel" (`setting`): while it is on, lookups go
    /// where `policy` sends them, and nowhere while the tunnel is down.
    #[must_use]
    pub fn with_tunnel_policy(
        mut self,
        policy: Arc<dyn crate::dns_egress::DnsEgressPolicy>,
        setting: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.tunnel = Some((policy, setting));
        self
    }
}

impl FcrdnsUpstreamResolver {
    /// The resolver one lookup goes through: the tunnel's while "DNS through
    /// the tunnel" is on (`None` while the tunnel is down: nobody is asked),
    /// the captured upstream otherwise.
    fn lookup_resolver(&self) -> Option<DirectUdpUpstreamResolver> {
        if let Some((policy, setting)) = self.tunnel.as_ref() {
            if setting.load(std::sync::atomic::Ordering::Relaxed) {
                let bound = policy.decide_bound(None, 0);
                let crate::dns_egress::NamedDnsEgress::Secondary(egress) = bound.decision else {
                    return None;
                };
                let pinned = PinnedEgress {
                    egress,
                    owner: bound.owner,
                    managed: bound.managed,
                    policy: Arc::clone(policy),
                };
                let mut resolver = DirectUdpUpstreamResolver::new(egress.server, self.timeout, 2)
                    .with_egress(Arc::new(pinned));
                resolver.pin_interface = self.pin_interface;
                return Some(resolver);
            }
        }
        let server = (self.upstream)()?;
        Some(DirectUdpUpstreamResolver::new(server, self.timeout, 2))
    }
}

/// One decision held for every attempt of a lookup, so a retry never falls
/// back to the captured upstream; outcomes still reach the live policy.
struct PinnedEgress {
    egress: crate::dns_egress::DnsEgress,
    owner: Option<String>,
    managed: Option<crate::managed_policy_transition::ManagedDnsBinding>,
    policy: Arc<dyn crate::dns_egress::DnsEgressPolicy>,
}

impl crate::dns_egress::DnsEgressPolicy for PinnedEgress {
    fn decide(&self, _attempt: u32) -> Option<crate::dns_egress::DnsEgress> {
        Some(self.egress)
    }

    fn decide_bound(
        &self,
        _hostname: Option<&str>,
        _attempt: u32,
    ) -> crate::dns_egress::BoundDnsDecision {
        crate::dns_egress::BoundDnsDecision {
            decision: crate::dns_egress::NamedDnsEgress::Secondary(self.egress),
            owner: self.owner.clone(),
            managed: self.managed.clone(),
        }
    }

    fn managed_binding_is_current(
        &self,
        egress: &crate::dns_egress::DnsEgress,
        grant: &crate::managed_policy_transition::ManagedDnsBinding,
    ) -> bool {
        *egress == self.egress
            && self
                .managed
                .as_ref()
                .is_some_and(|pinned| pinned.matches(grant))
            && self.policy.managed_binding_is_current(egress, grant)
    }

    fn bound_binding_is_current(
        &self,
        egress: &crate::dns_egress::DnsEgress,
        owner: Option<&str>,
    ) -> bool {
        *egress == self.egress
            && owner == self.owner.as_deref()
            && self.policy.bound_binding_is_current(egress, owner)
    }

    fn note_outcome(&self, via_secondary: bool, ok: bool) {
        self.policy.note_outcome(via_secondary, ok);
    }
}

impl ReverseDnsResolver for FcrdnsUpstreamResolver {
    fn resolve_ptr(&self, ip: Ipv4Addr) -> Vec<String> {
        let Some(resolver) = self.lookup_resolver() else {
            return Vec::new();
        };
        resolver.resolve_ptr(ip).unwrap_or_default()
    }

    fn resolve_a(&self, hostname: &str) -> Vec<Ipv4Addr> {
        let Some(resolver) = self.lookup_resolver() else {
            return Vec::new();
        };
        match resolver.resolve(hostname, AddressFamily::Ipv4) {
            Ok(ResolvedAddresses { addresses, .. }) => crate::dns_wire::only_v4(&addresses),
            Err(_) => Vec::new(),
        }
    }
}

/// Production [`ConfirmedHostSink`]: feeds an FCrDNS-confirmed `(hostname, IPs)`
/// fact into [`DnsObservationConsumer::learn_reverse_confirmed`], so the same
/// rule/SID gate + cache upsert path runs (source `ReverseConfirmed`). Returns
/// whether the host matched a rule and was cached.
/// Reports a hostname reverse lookup named, which no rule covers.
pub type CompanionNameSink = Arc<dyn Fn(&str) + Send + Sync>;

pub struct ConsumerConfirmedHostSink {
    consumer: Arc<DnsObservationConsumer>,
    /// Companion discovery. A forward-confirmed name that matches no rule is
    /// the one thing reverse lookup is uniquely good for here: the browser
    /// resolved it over DoH or from its own cache, so nothing else in the
    /// service ever learned it existed. If it loaded beside a routed site, it
    /// is exactly what the user is asked about.
    companion_sink: Option<CompanionNameSink>,
}

impl ConsumerConfirmedHostSink {
    pub fn new(consumer: Arc<DnsObservationConsumer>) -> Self {
        Self {
            consumer,
            companion_sink: None,
        }
    }

    /// Report forward-confirmed non-rule names to companion discovery.
    #[must_use]
    pub fn with_companion_sink(mut self, sink: CompanionNameSink) -> Self {
        self.companion_sink = Some(sink);
        self
    }
}

impl ConfirmedHostSink for ConsumerConfirmedHostSink {
    fn record_confirmed(&self, hostname: &str, addresses: &[Ipv4Addr]) -> bool {
        self.consumer
            .learn_reverse_confirmed(hostname, addresses, SystemTime::now())
    }

    /// A forward-confirmed name no rule covers is only reported: whether it
    /// goes with the site that needed it is the user's call. It never lifts a
    /// block.
    fn record_confirmed_direct(&self, hostname: &str, _addresses: &[Ipv4Addr]) -> bool {
        if let Some(sink) = self.companion_sink.as_ref() {
            sink(hostname);
        }
        false
    }
}

#[cfg(test)]
mod tests;
