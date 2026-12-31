//! Mode B (local DNS resolver) runtime lifecycle — binds the loopback DNS
//! listener, points the OS at it, serves until stop, and restores the OS DNS on
//! the way out. Off by default; wired only when `EnforcementMode::Resolver` is
//! active and the platform supports system-DNS redirect.
//!
//! Split out of the boot wiring so the redirect lifecycle — order, fail-safe
//! teardown, cache flush — is unit-testable with a fake redirect + an ephemeral
//! socket, independent of a live Windows DNS client or a privileged `:53` bind.

use std::cell::{Cell, OnceCell};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use nrr_domain::enforcement_mode::EnforcementMode;
use nrr_platform_api::dns_redirect::{
    DnsNamespaceExemption, RedirectHandle, RedirectState, SystemDnsRedirectPort,
};

use crate::boot_clock::BootInstant;
use crate::dns_listener::DnsInterceptListener;
use crate::service_tasks::ServiceTaskKind;
use crate::task_liveness::{TaskLiveness, ThreadExit, ThreadLease, Watch};

mod cold_start;

/// How often the serve loop wakes to check the stop flag (the socket read
/// timeout). Small enough that stop is honoured promptly on shutdown.
const SOCKET_READ_TIMEOUT: Duration = Duration::from_millis(500);

/// watchdog backoff: after a re-arm attempt the watchdog waits
/// this many `tick`s before trying again, so a persistently failing start (e.g.
/// `:53` already taken → `BindFailed`) never busy-spins a resolver thread. At a
/// ~5 s reconcile-tick cadence this is roughly 50 s between retries.
const RESOLVER_RESTART_BACKOFF_TICKS: u32 = 10;

/// Outcome of one [`DnsResolverService::run`] — lets the caller/log/tests tell
/// a bind failure from a redirect failure from a clean served-then-restored run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsResolverRunOutcome {
    /// Could not bind the loopback listener (port already in use / no
    /// privilege). Nothing was redirected — system DNS is untouched.
    BindFailed,
    /// Bound, but pointing the OS at us failed. The socket is dropped and an
    /// explicit `restore` is run as a backstop for a multi-step redirect that
    /// applied part of itself before failing (fail-open — general DNS keeps
    /// working once that rollback lands).
    RedirectFailed,
    /// Entered the serve loop and the port accepted the final restore.
    ServedAndRestored,
    /// Entered the serve loop but the final restore did not succeed.
    RestoreFailed,
    /// a disarm (mode set A, or shutdown) fired while this
    /// arm was still binding, i.e. BEFORE the NRPT redirect was installed. The
    /// redirect is skipped entirely, so a rapid B→A toggle no longer flaps
    /// system DNS onto the loopback listener for the redirect-install +
    /// restore round-trip. Nothing was redirected — system DNS is untouched.
    CancelledBeforeRedirect,
}

/// Where the listener lifecycle ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsResolverRunEnd {
    Unreported,
    BindFailed,
    CancelledBeforeRedirect,
    RedirectFailed,
    ServeStopped,
    ServeReturned,
    ServeFailed,
    ServePanicked,
    Panicked,
}

/// Result of the final restore or of the backstop after a failed redirect.
/// Port acceptance does not independently verify the OS configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRestoreOutcome {
    NotRequired,
    PortAccepted,
    PortRejected,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsResolverRunReport {
    pub end: DnsResolverRunEnd,
    pub restore: DnsRestoreOutcome,
    /// A prior upstream lift or refusal withdrawal received a restore error.
    /// The report does not await asynchronous confirmation or claim readiness.
    pub earlier_restore_rejected: bool,
}

impl DnsResolverRunReport {
    fn legacy_outcome(self) -> DnsResolverRunOutcome {
        match self.end {
            DnsResolverRunEnd::BindFailed => DnsResolverRunOutcome::BindFailed,
            DnsResolverRunEnd::CancelledBeforeRedirect => {
                DnsResolverRunOutcome::CancelledBeforeRedirect
            }
            DnsResolverRunEnd::RedirectFailed => DnsResolverRunOutcome::RedirectFailed,
            _ if self.restore == DnsRestoreOutcome::PortAccepted => {
                DnsResolverRunOutcome::ServedAndRestored
            }
            _ => DnsResolverRunOutcome::RestoreFailed,
        }
    }
}

struct RunEvidence {
    restore: Cell<DnsRestoreOutcome>,
    latch: OnceCell<Arc<RedirectLatch>>,
}

impl RunEvidence {
    fn new() -> Self {
        Self {
            restore: Cell::new(DnsRestoreOutcome::NotRequired),
            latch: OnceCell::new(),
        }
    }

    fn report(&self, end: DnsResolverRunEnd) -> DnsResolverRunReport {
        DnsResolverRunReport {
            end,
            restore: self.restore.get(),
            earlier_restore_rejected: self
                .latch
                .get()
                .is_some_and(|latch| latch.earlier_restore_rejected.load(Ordering::SeqCst)),
        }
    }

    fn restore(
        &self,
        port: &dyn SystemDnsRedirectPort,
        handle: &RedirectHandle,
    ) -> Result<(), nrr_platform_api::PlatformError> {
        self.restore.set(DnsRestoreOutcome::Unknown);
        let result = port.restore(handle);
        self.restore.set(if result.is_ok() {
            DnsRestoreOutcome::PortAccepted
        } else {
            DnsRestoreOutcome::PortRejected
        });
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsResolverCompletion {
    /// Identity local to the resolver controller that started this thread.
    pub instance_id: u64,
    pub report: DnsResolverRunReport,
}

/// How often the guard checks the configured redirect and, when policy may
/// protect DNS, asks separately whether the OS is still using it.
const REDIRECT_GUARD_INTERVAL: Duration = Duration::from_secs(30);

/// How long the claims may go unread while a change feed is wired. The feed
/// carries every change it can see; this bounds what a missed one costs (a
/// domain policy rewriting the search list, a feed that stopped).
pub const CLAIMS_SAFETY_RECHECK_INTERVAL: Duration = Duration::from_secs(300);

/// A link coming up is a burst of events; the claims are read once it settles.
const RECHECK_SETTLE: Duration = Duration::from_millis(250);

/// How long a namespace stays exempt after a read stops reporting it. Our own
/// write of the suffix list is a DNS settings change: the read it wakes can
/// come back short while the OS re-reads its adapters and servers, and lifting
/// the exemption on that read sent a corporate VPN's names to the public
/// upstream until the next change, minutes later.
const RELEASE_AFTER: Duration = Duration::from_secs(30);

/// Raised when something happened that can change which namespaces are claimed
/// or how short names are completed — a link or route change, a DNS settings
/// write, the user's own short-name domain.
///
/// A VPN that connects hands its own DNS suffix to the machine, and until we
/// step out of that namespace its names resolve through us and fail. Waiting
/// for the next guard tick costs up to [`REDIRECT_GUARD_INTERVAL`], and the
/// client then caches our answer for [`crate::dns_wire::NEGATIVE_TTL_SECS`] on
/// top — so a link that comes up between ticks can leave a corporate name
/// unresolvable for a minute and a half after it was ready.
pub type NamespaceRecheck = Arc<AtomicBool>;

/// Which namespaces the product should stay out of, asked afresh each time.
///
/// A closure rather than a stored list: connections come and go, and the
/// answer at arm time is stale by the first reconnect. The caller decides
/// what qualifies; this module only carries the answer to the port.
pub type DnsNamespaceExemptionsFn = Arc<dyn Fn() -> Vec<DnsNamespaceExemption> + Send + Sync>;

/// Suffixes the user named for completing short names, asked afresh each tick.
pub type ShortNameSuffixesFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// The claims as the arm or the last guard tick read them, for the query path:
/// on Windows a read enumerates the adapters and walks the registry, which
/// has no place inside a DNS answer's budget. Empty until the arm publishes,
/// which completes nothing, exactly as with no source wired.
#[derive(Clone, Default)]
pub(crate) struct ClaimsSnapshot(Arc<RwLock<Arc<[DnsNamespaceExemption]>>>);

impl ClaimsSnapshot {
    /// The lock is held only for the pointer copy, never across a lookup.
    pub(crate) fn current(&self) -> Arc<[DnsNamespaceExemption]> {
        Arc::clone(&self.0.read().unwrap_or_else(|p| p.into_inner()))
    }

    pub(crate) fn publish(&self, claims: Arc<[DnsNamespaceExemption]>) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = claims;
    }
}

/// Where the claims come from, and where the query path reads them.
#[derive(Clone, Default)]
struct NamespaceClaims {
    /// `None` claims every name, which is what the product did before it
    /// learned to step aside.
    source: Option<DnsNamespaceExemptionsFn>,
    published: ClaimsSnapshot,
    /// `None` re-reads on every guard tick: with nothing to say what changed,
    /// only a look can tell.
    feed: Option<ChangeFeed>,
    held: Arc<Mutex<HeldClaims>>,
}

/// The namespaces handed out last, and since when each one missing from the
/// reads has been missing.
struct HeldClaims {
    last: Vec<DnsNamespaceExemption>,
    missing_since: Vec<(String, BootInstant)>,
    release_after: Duration,
}

impl Default for HeldClaims {
    fn default() -> Self {
        Self::releasing_after(RELEASE_AFTER)
    }
}

impl HeldClaims {
    fn releasing_after(release_after: Duration) -> Self {
        Self {
            last: Vec::new(),
            missing_since: Vec::new(),
            release_after,
        }
    }

    /// What to hand out after `read`: a new or changed namespace at once, one
    /// gone from the read only after `RELEASE_AFTER` of absence.
    fn settle(
        &mut self,
        read: Vec<DnsNamespaceExemption>,
        now: BootInstant,
    ) -> Vec<DnsNamespaceExemption> {
        let in_read = |suffix: &str| read.iter().any(|e| e.suffix == suffix);
        let mut kept: Vec<DnsNamespaceExemption> = Vec::new();
        let mut missing: Vec<(String, BootInstant)> = Vec::new();
        for previous in &self.last {
            if in_read(&previous.suffix) {
                continue;
            }
            let since = self
                .missing_since
                .iter()
                .find(|(suffix, _)| *suffix == previous.suffix)
                .map_or(now, |(_, since)| *since);
            if now.saturating_duration_since(since) < self.release_after {
                kept.push(previous.clone());
                missing.push((previous.suffix.clone(), since));
            }
        }
        let mut out = read;
        out.extend(kept);
        out.sort_by(|a, b| a.suffix.cmp(&b.suffix));
        self.last.clone_from(&out);
        self.missing_since = missing;
        out
    }

    /// Whether a held namespace is due to be let go.
    fn release_due(&self, now: BootInstant) -> bool {
        self.missing_since
            .iter()
            .any(|(_, since)| now.saturating_duration_since(*since) >= self.release_after)
    }
}

/// Says when the claims changed, so a quiet tick reads nothing: on Windows a
/// read enumerates the adapters and walks the registry, on Linux it can start
/// a child process.
#[derive(Clone)]
struct ChangeFeed {
    raised: NamespaceRecheck,
    safety_interval: Duration,
}

impl NamespaceClaims {
    /// Read once for every consumer, and published for the listener.
    fn refresh(&self) -> Arc<[DnsNamespaceExemption]> {
        let read = self.source.as_ref().map(|s| s()).unwrap_or_default();
        let claims: Arc<[DnsNamespaceExemption]> = self
            .held
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .settle(read, BootInstant::now())
            .into();
        self.published.publish(Arc::clone(&claims));
        claims
    }

    /// Take the raised flag, if any.
    fn take_raised(&self) -> bool {
        self.feed
            .as_ref()
            .is_some_and(|f| f.raised.swap(false, Ordering::SeqCst))
    }

    /// Whether this tick must read: always without a feed, otherwise when it
    /// was raised or the safety interval ran out.
    fn due(&self, raised: bool, last_read: BootInstant) -> bool {
        let release = self
            .held
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .release_due(BootInstant::now());
        release
            || self
                .feed
                .as_ref()
                .is_none_or(|f| raised || last_read.elapsed() >= f.safety_interval)
    }
}

/// The user's short-name suffixes, and how the last attempt to keep short
/// names went — carried from the arm into the guard, so a failure is logged
/// once and retried until it clears.
#[derive(Clone, Default)]
struct ShortNameUpkeep {
    user_suffixes: Option<ShortNameSuffixesFn>,
    last_error: Option<String>,
}

impl ShortNameUpkeep {
    /// Ask the port to keep short names resolvable with `claimed`: the
    /// machine's suffixes change with its connections, and the port writes
    /// only on change.
    fn keep(
        &mut self,
        redirect: &Arc<dyn SystemDnsRedirectPort>,
        claimed: &[DnsNamespaceExemption],
    ) {
        let source = self.user_suffixes.as_ref();
        let extra = || source.map(|s| s()).unwrap_or_default();
        match redirect.keep_short_names(claimed, &extra) {
            Ok(()) => self.last_error = None,
            Err(error) => {
                let text = error.to_string();
                if self.last_error.as_deref() != Some(text.as_str()) {
                    tracing::warn!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-short-names-failed",
                        error = %text,
                        "Mode B: could not keep short names resolvable; single-label names may not resolve",
                    );
                    self.last_error = Some(text);
                }
            }
        }
    }

    fn failing(&self) -> bool {
        self.last_error.is_some()
    }
}

/// Owns the Mode-B intercept listener plus the system-DNS redirect port and
/// drives their combined lifecycle in one blocking call.
pub struct DnsResolverService {
    readiness: Arc<Mutex<ResolverPulse>>,
    listener: Arc<DnsInterceptListener>,
    redirect: Arc<dyn SystemDnsRedirectPort>,
    listen_addr: SocketAddr,
    guard_interval: Duration,
    lift_after_dark: Duration,
    protected_dns: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    local_https_principal: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    claims: NamespaceClaims,
    short_names: ShortNameUpkeep,
    /// Where the serve loop and its guard report their liveness.
    liveness: Option<Arc<TaskLiveness>>,
}

/// How long no upstream may answer before the redirect is lifted. A router
/// that drops out for a moment and comes back is ridden out: lifting and
/// returning costs a rewrite and a cache flush each way.
const LIFT_AFTER_DARK: Duration = Duration::from_secs(15);

/// The serve loop touches its pulse at least once per socket timeout; this
/// much silence means the thread is stuck, not idle.
const SERVE_LOOP_SILENCE: Duration = Duration::from_secs(60);

impl DnsResolverService {
    pub fn new(
        listener: DnsInterceptListener,
        redirect: Arc<dyn SystemDnsRedirectPort>,
        listen_addr: SocketAddr,
    ) -> Self {
        Self {
            readiness: Arc::new(Mutex::new(ResolverPulse::default())),
            listener: Arc::new(listener),
            redirect,
            listen_addr,
            guard_interval: REDIRECT_GUARD_INTERVAL,
            lift_after_dark: LIFT_AFTER_DARK,
            protected_dns: None,
            local_https_principal: None,
            claims: NamespaceClaims::default(),
            short_names: ShortNameUpkeep::default(),
            liveness: None,
        }
    }

    /// Report the serve loop and the redirect guard to `liveness`.
    #[must_use]
    pub fn with_liveness(mut self, liveness: Option<Arc<TaskLiveness>>) -> Self {
        self.liveness = liveness;
        self
    }

    /// The OS DNS client does not identify the originating user to HTTP.sys.
    /// Only a stable, single served policy may participate in this lab ingress.
    #[must_use]
    pub(crate) fn with_local_https_principal(
        mut self,
        principal: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        self.local_https_principal = Some(principal);
        self
    }

    /// Wire the user's own short-name suffixes. The machine's suffixes are the
    /// port's to know; these are added to them.
    #[must_use]
    pub fn with_short_name_suffixes(mut self, source: ShortNameSuffixesFn) -> Self {
        self.short_names.user_suffixes = Some(source);
        self
    }

    /// Wire the source of namespaces to stay out of. Re-read by the guard (see
    /// [`Self::with_change_feed`]), so a VPN that connects later is honoured
    /// without a restart.
    ///
    /// The listener completes short names with what the last read found: a short
    /// name reaches us with no suffix, and a claimed namespace is what the OS
    /// would have completed it with.
    #[must_use]
    pub fn with_namespace_exemptions(mut self, source: DnsNamespaceExemptionsFn) -> Self {
        // The resolver owns the listener exclusively until its run begins.
        Arc::get_mut(&mut self.listener)
            .unwrap_or_else(|| panic!("resolver listener shared before configuration"))
            .set_claimed_namespaces(self.claims.published.clone());
        self.claims.source = Some(source);
        self
    }

    /// Wire the flag the change feed raises. The claims are then read when it
    /// is raised — at once, see [`NamespaceRecheck`] — or after
    /// `safety_interval` without it, and never on a quiet tick. Wire it only
    /// when the feed is actually subscribed.
    #[must_use]
    pub fn with_change_feed(mut self, raised: NamespaceRecheck, safety_interval: Duration) -> Self {
        self.claims.feed = Some(ChangeFeed {
            raised,
            safety_interval,
        });
        self
    }

    /// Hand the current set to the port, and say so only when it changed.
    /// `true` when a changed set was written: the caller owes the OS cache a
    /// flush, or a name asked before the change keeps its old answer.
    ///
    /// Runs on every read of the claims, so an unconditional line would write
    /// one entry per read for a machine that never changes. No source wired
    /// claims every name, and nothing is handed over.
    fn apply_exemptions(
        redirect: &Arc<dyn SystemDnsRedirectPort>,
        claims: &NamespaceClaims,
        current: &[DnsNamespaceExemption],
        last: &mut Vec<DnsNamespaceExemption>,
    ) -> bool {
        if claims.source.is_none() || current == last.as_slice() {
            return false;
        }
        match redirect.exempt_namespaces(current) {
            Ok(_) => {
                let names: Vec<&str> = current.iter().map(|e| e.suffix.as_str()).collect();
                tracing::info!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-namespaces-exempted",
                    namespaces = %names.join(", "),
                    "Mode B: these namespaces are answered by the connections that claim them",
                );
                *last = current.to_vec();
                true
            }
            // Keep the previous set as the last-known state so the next tick
            // retries instead of believing the failed write took effect.
            Err(error) => {
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-exempt-namespaces-failed",
                    error = %error,
                    "Mode B: could not step out of the claimed namespaces; names inside them keep resolving through us",
                );
                false
            }
        }
    }

    /// Guard cadence override for tests.
    pub fn with_guard_interval(mut self, interval: Duration) -> Self {
        self.guard_interval = interval;
        self
    }

    /// [`LIFT_AFTER_DARK`] override for tests.
    pub fn with_lift_after_dark(mut self, hold: Duration) -> Self {
        self.lift_after_dark = hold;
        self
    }

    /// Keep a live intercept while policy requires it, including when the
    /// ordinary upstream pool stops answering.
    #[must_use]
    pub fn with_protected_dns(mut self, required: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.protected_dns = Some(required);
        self
    }

    /// Sleep `interval` in `slice` steps. `true` when the feed was raised,
    /// which cuts the wait short: the namespaces a new link may claim are the
    /// whole reason the guard exists.
    fn wait_tick(claims: &NamespaceClaims, interval: Duration, stop: &AtomicBool) -> bool {
        let slice = Duration::from_millis(50).min(interval);
        let mut waited = Duration::ZERO;
        while waited < interval && !stop.load(Ordering::SeqCst) {
            if claims.take_raised() {
                // One read for the whole burst a link change raises.
                let mut settled = Duration::ZERO;
                while settled < RECHECK_SETTLE && !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(slice);
                    settled += slice;
                }
                claims.take_raised();
                return true;
            }
            std::thread::sleep(slice);
            waited += slice;
        }
        false
    }

    /// Re-installs the redirect whenever `inspect` finds it missing or the
    /// table damaged, until `stop`. Runs beside the serve loop. While no
    /// upstream answers, an unprotected redirect may be lifted. Protected
    /// DNS keeps the intercept so the OS cannot send those names around it.
    #[allow(clippy::too_many_arguments)]
    fn guard(
        redirect: Arc<dyn SystemDnsRedirectPort>,
        handle: RedirectHandle,
        interval: Duration,
        stop: Arc<AtomicBool>,
        claims: NamespaceClaims,
        mut applied: Vec<DnsNamespaceExemption>,
        mut short_names: ShortNameUpkeep,
        lease: Option<ThreadLease>,
        links: GuardLinks,
    ) {
        // The arm has just read the claims.
        let mut last_read = BootInstant::now();
        let mut last_effective_check = last_read;
        let mut protected_retry_after = last_read;
        // Something that undoes the redirect on every check is said once, not
        // every tick; a check that finds it in place ends the streak.
        let mut missing_streak = false;
        let mut last_reinstall_error: Option<String> = None;
        let mut lifted = false;
        // The OS refused the last install; it is tried again each interval.
        let mut refused = false;
        // Since when no upstream answers, while the redirect still stands.
        let mut dark_since: Option<BootInstant> = None;
        loop {
            let tick = if lifted || dark_since.is_some() {
                interval.min(LIFTED_RECHECK)
            } else {
                interval
            };
            let raised = Self::wait_tick(&claims, tick, &stop);
            if stop.load(Ordering::SeqCst) {
                links.say_upstream(None);
                if let Some(lease) = lease {
                    lease.finish(ThreadExit::Stopped);
                }
                return;
            }
            let _tick = lease.as_ref().map(ThreadLease::work);
            if links.latch.refused.swap(false, Ordering::SeqCst) {
                refused = true;
                applied.clear();
            }
            // A connection that appeared may claim a namespace of its own, and
            // one that went away stops claiming it. Checked before the redirect
            // itself: re-installing the catch-all without the exemptions beside
            // it would capture those names for a whole interval.
            let due = claims.due(raised, last_read);
            let current = if due {
                last_read = BootInstant::now();
                claims.refresh()
            } else {
                claims.published.current()
            };
            // A lifted redirect comes back when upstream answers or policy
            // starts requiring protection again, whichever happens first.
            if lifted {
                let Some(pool) = links.pool.as_ref() else {
                    continue;
                };
                let protected_dns = links.latch.protected_dns_required();
                if !protected_dns && pool.reprobe().is_none() {
                    links.say_upstream(pool.upstream_dark_cause());
                    continue;
                }
                let _held = links.latch.hold();
                if links.latch.is_restored() {
                    continue;
                }
                match redirect.redirect_to(handle.listener) {
                    Ok(_) => {
                        lifted = false;
                        refused = false;
                        let generation = links.latch.next_generation();
                        links.say_upstream(None);
                        Self::apply_exemptions(&redirect, &claims, &current, &mut applied);
                        short_names.keep(&redirect, &current);
                        let _ = redirect.flush_cache();
                        confirm_in_background(
                            Arc::clone(&redirect),
                            handle.clone(),
                            Arc::clone(&links.latch),
                            RedirectConfirmation::Install(generation),
                        );
                        if protected_dns {
                            tracing::info!(
                                target: "nrr::dns-resolver",
                                "Mode B: protected DNS is active — system DNS redirected to the resolver",
                            );
                        } else {
                            tracing::info!(
                                target: "nrr::dns-resolver",
                                msg_key = "dns-resolver-redirect-back-upstream-answers",
                                "Mode B: an upstream DNS server answers again — system DNS redirected to the resolver",
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-reinstall-failed",
                        error = %error,
                        "Mode B: re-installing the system-DNS redirect failed; \
                         names resolve past the resolver until the next check",
                    ),
                }
                continue;
            }
            let protected_retry_due = links.latch.protected_retry.load(Ordering::SeqCst)
                && BootInstant::now() >= protected_retry_after
                && links.latch.protected_dns_required();
            if refused || protected_retry_due {
                let _held = links.latch.hold();
                if links.latch.is_restored() {
                    continue;
                }
                // A background verdict may have confirmed effective policy
                // and cancelled the retry before this turn was acquired.
                let protected_retry =
                    protected_retry_due && links.latch.protected_retry.load(Ordering::SeqCst);
                if !refused && !protected_retry {
                    continue;
                }
                if protected_retry {
                    protected_retry_after = BootInstant::now() + interval;
                }
                match redirect.redirect_to(handle.listener) {
                    Ok(_) => {
                        refused = false;
                        links.latch.protected_retry.store(false, Ordering::SeqCst);
                        applied.clear();
                        let generation = links.latch.next_generation();
                        Self::apply_exemptions(&redirect, &claims, &current, &mut applied);
                        short_names.keep(&redirect, &current);
                        let _ = redirect.flush_cache();
                        confirm_in_background(
                            Arc::clone(&redirect),
                            handle.clone(),
                            Arc::clone(&links.latch),
                            RedirectConfirmation::Install(generation),
                        );
                    }
                    Err(error) => {
                        if protected_retry {
                            last_effective_check = BootInstant::now();
                            confirm_in_background(
                                Arc::clone(&redirect),
                                handle.clone(),
                                Arc::clone(&links.latch),
                                RedirectConfirmation::Periodic,
                            );
                        }
                        tracing::debug!(
                            target: "nrr::dns-resolver",
                            error = %error,
                            "Mode B: trying the refused redirect again failed",
                        );
                    }
                }
                continue;
            }
            // Unchanged claims cost a comparison; a write that failed is
            // retried with what was read, without reading again. A changed set
            // flushes the OS cache: a "no such name" asked through us before a
            // namespace was handed back is otherwise kept for the upstream's
            // negative TTL, minutes on Windows.
            if Self::apply_exemptions(&redirect, &claims, &current, &mut applied) {
                let _ = redirect.flush_cache();
            }
            if due || short_names.failing() {
                short_names.keep(&redirect, &current);
            }
            // An unprotected redirect may be lifted after the whole hold.
            // Take the latch so it cannot undo the restore at stop.
            if let Some(pool) = links.pool.as_ref() {
                let dark = pool.upstream_dark() && pool.reprobe().is_none();
                let held_for = if dark {
                    dark_since.get_or_insert_with(BootInstant::now).elapsed()
                } else {
                    dark_since = None;
                    Duration::ZERO
                };
                if dark
                    && held_for >= links.lift_after_dark
                    && !links.latch.protected_dns_required()
                {
                    dark_since = None;
                    links.say_upstream(pool.upstream_dark_cause());
                    let _held = links.latch.hold();
                    if links.latch.is_restored() {
                        continue;
                    }
                    match redirect.restore(&handle) {
                        Ok(()) => {
                            let _ = redirect.flush_cache();
                            links.latch.next_generation();
                            lifted = true;
                            applied.clear();
                            if pool.upstream_dark_cause()
                                == Some(crate::dns_upstream::UpstreamDarkCause::OnlyForeignAnswers)
                            {
                                tracing::warn!(
                                    target: "nrr::dns-resolver",
                                    msg_key = "dns-resolver-redirect-lifted-only-foreign",
                                    "Mode B: only another VPN's DNS server answers — the system's DNS is handed back to the OS and name-based routing is off until a resolver of ours answers",
                                );
                            } else {
                                tracing::warn!(
                                    target: "nrr::dns-resolver",
                                    msg_key = "dns-resolver-redirect-lifted-no-upstream",
                                    "Mode B: no upstream DNS server answers — the system's DNS is handed back to the OS until one does",
                                );
                            }
                        }
                        Err(error) => {
                            links
                                .latch
                                .earlier_restore_rejected
                                .store(true, Ordering::SeqCst);
                            tracing::warn!(
                                target: "nrr::dns-resolver",
                                msg_key = "dns-resolver-restore-failed",
                                error = %error,
                                "Mode B: no upstream answers and the redirect could not be lifted; names fail until one answers",
                            );
                        }
                    }
                    continue;
                }
            }
            match redirect.inspect(&handle) {
                Ok(RedirectState::Active) => {
                    missing_streak = false;
                    last_reinstall_error = None;
                    // Registry integrity cannot confirm effective NRPT. Feed
                    // wakeups do not accelerate the periodic effective read.
                    let generation = links.latch.generation.load(Ordering::SeqCst);
                    if generation != links.latch.last_install_check.load(Ordering::SeqCst) {
                        // A prior worker can still be finishing when the
                        // next generation first asks for confirmation.
                        confirm_in_background(
                            Arc::clone(&redirect),
                            handle.clone(),
                            Arc::clone(&links.latch),
                            RedirectConfirmation::Install(generation),
                        );
                    } else if links.latch.protected_dns.is_some()
                        && last_effective_check.elapsed() >= interval
                    {
                        last_effective_check = BootInstant::now();
                        confirm_in_background(
                            Arc::clone(&redirect),
                            handle.clone(),
                            Arc::clone(&links.latch),
                            RedirectConfirmation::Periodic,
                        );
                    }
                }
                Ok(RedirectState::Inactive) => {
                    let repeat = std::mem::replace(&mut missing_streak, true);
                    if repeat {
                        tracing::debug!(
                            target: "nrr::dns-resolver",
                            "Mode B: the system-DNS redirect went missing again; re-installing it",
                        );
                    } else {
                        tracing::warn!(
                            target: "nrr::dns-resolver",
                            msg_key = "dns-resolver-redirect-missing",
                            "Mode B: the system-DNS redirect is no longer configured as written — \
                             re-installing it",
                        );
                    }
                    // Never past the restore: a re-install after it would
                    // leave the OS pointed at a listener that is gone.
                    let _held = links.latch.hold();
                    if links.latch.is_restored() {
                        continue;
                    }
                    match redirect.redirect_to(handle.listener) {
                        Ok(_) => {
                            // The catch-all was just rewritten; the exemptions
                            // must be put back beside it, and the remembered set
                            // no longer describes the table.
                            applied.clear();
                            let generation = links.latch.next_generation();
                            Self::apply_exemptions(&redirect, &claims, &current, &mut applied);
                            let _ = redirect.flush_cache();
                            confirm_in_background(
                                Arc::clone(&redirect),
                                handle.clone(),
                                Arc::clone(&links.latch),
                                RedirectConfirmation::Install(generation),
                            );
                            last_reinstall_error = None;
                            if !repeat {
                                tracing::info!(
                                    target: "nrr::dns-resolver",
                                    msg_key = "dns-resolver-redirect-reinstalled",
                                    "Mode B: system-DNS redirect re-installed",
                                );
                            }
                        }
                        Err(error) => {
                            let text = error.to_string();
                            if last_reinstall_error.as_deref() != Some(text.as_str()) {
                                tracing::warn!(
                                    target: "nrr::dns-resolver",
                                    msg_key = "dns-resolver-reinstall-failed",
                                    error = %text,
                                    "Mode B: re-installing the system-DNS redirect failed; \
                                     names resolve past the resolver until the next check",
                                );
                                last_reinstall_error = Some(text);
                            }
                        }
                    }
                }
                Err(error) => tracing::debug!(
                    target: "nrr::dns-resolver",
                    "Mode B: redirect self-check unavailable ({error})",
                ),
            }
        }
    }

    /// Blocking lifecycle: bind → redirect → flush → serve (until `stop`) →
    /// restore → flush. A restore failure is reported separately from a stopped
    /// resolver whose restore was accepted.
    ///
    /// Invariants:
    /// - The redirect is installed only AFTER the socket is bound, so the OS is
    ///   never pointed at a listener that does not exist.
    /// - The restore guard attempts cleanup both on the normal path and during
    ///   unwinding. At a stop it runs before the queued datagrams are dealt
    ///   with, so a burst cannot delay it.
    pub fn run(&self, stop: &AtomicBool) -> DnsResolverRunOutcome {
        let evidence = RunEvidence::new();
        evidence
            .report(self.run_with_evidence(stop, &evidence))
            .legacy_outcome()
    }

    /// Run the listener and retain the terminal result after cleanup, including
    /// an unwind that reached this boundary.
    pub fn run_observed(&self, stop: &AtomicBool) -> DnsResolverRunReport {
        let evidence = RunEvidence::new();
        let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run_with_evidence(stop, &evidence)
        }))
        .unwrap_or(DnsResolverRunEnd::Panicked);
        evidence.report(end)
    }

    fn run_with_evidence(&self, stop: &AtomicBool, evidence: &RunEvidence) -> DnsResolverRunEnd {
        let lease = self.liveness.as_ref().map(|liveness| {
            liveness.lease(
                ServiceTaskKind::DnsResolver,
                None,
                Watch::Beats(SERVE_LOOP_SILENCE),
            )
        });
        let (end, exit) = self.run_leased(stop, lease.as_ref(), evidence);
        if let Some(lease) = lease {
            lease.finish(exit);
        }
        end
    }

    /// [`Self::run`] with the lease to beat on; says how the run ended.
    fn run_leased(
        &self,
        stop: &AtomicBool,
        lease: Option<&ThreadLease>,
        evidence: &RunEvidence,
    ) -> (DnsResolverRunEnd, ThreadExit) {
        let socket = match UdpSocket::bind(self.listen_addr) {
            Ok(socket) => socket,
            Err(error) => {
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-bind-failed",
                    addr = %self.listen_addr,
                    error = %error,
                    "Mode B: could not bind the DNS listener; resolver disabled, \
                     system DNS untouched",
                );
                return (
                    DnsResolverRunEnd::BindFailed,
                    ThreadExit::Ended(format!("could not bind the DNS listener: {error}")),
                );
            }
        };
        // Read timeout so the serve loop polls `stop` even with no DNS traffic.
        let _ = socket.set_read_timeout(Some(SOCKET_READ_TIMEOUT));
        // The OS retries a truncated answer over TCP on the same address.
        // Without it the UDP side still serves; the large answers are lost.
        let tcp = match socket.local_addr().and_then(TcpListener::bind) {
            Ok(tcp) => Some(tcp),
            Err(error) => {
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-tcp-bind-failed",
                    addr = %self.listen_addr,
                    error = %error,
                    "Mode B: could not bind the DNS listener for TCP; answers too large for a datagram will not resolve",
                );
                None
            }
        };

        // cancel BEFORE touching system DNS if a disarm
        // already fired during the bind. Arming holds no lock across the
        // (slow) NRPT redirect, so a `set(Reactive)` racing a `set(Resolver)`
        // could otherwise complete the full install→restore cycle even though
        // the user already switched back to mode A — stranding DNS on the
        // loopback listener for the round-trip. Checking `stop` here makes an
        // arm that is already superseded a no-op that never redirects.
        if stop.load(Ordering::SeqCst) {
            tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-arm-cancelled",
                "Mode B: arm cancelled during bind (mode switched back before redirect); \
                 system DNS untouched",
            );
            return (
                DnsResolverRunEnd::CancelledBeforeRedirect,
                ThreadExit::Stopped,
            );
        }

        evidence.restore.set(DnsRestoreOutcome::Unknown);
        let handle = match self.redirect.redirect_to(self.listen_addr) {
            Ok(handle) => handle,
            Err(error) => {
                // Backstop for a redirect that applied part of itself. Every
                // `restore` is idempotent and ignores the handle's fields.
                let backstop = RedirectHandle {
                    marker: String::new(),
                    listener: self.listen_addr,
                };
                match evidence.restore(self.redirect.as_ref(), &backstop) {
                    Ok(()) => tracing::warn!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-redirect-failed",
                        addr = %self.listen_addr,
                        error = %error,
                        "Mode B: system-DNS redirect failed; resolver disabled, \
                         system DNS untouched",
                    ),
                    Err(restore_error) => tracing::error!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-restore-failed",
                        error = %restore_error,
                        redirect_error = %error,
                        "Mode B: system-DNS redirect failed and the rollback also \
                         failed; if name resolution is broken, remove the \
                         NetRuleRouter NRPT rule manually (Get-DnsClientNrptRule / \
                         Remove-DnsClientNrptRule)",
                    ),
                }
                return (
                    DnsResolverRunEnd::RedirectFailed,
                    ThreadExit::Ended("the system-DNS redirect could not be installed".to_owned()),
                );
            }
        };
        // From here on the restore is owed, whatever happens.
        {
            let mut pulse = self.readiness.lock().unwrap_or_else(|p| p.into_inner());
            pulse.handle = Some(handle.clone());
            pulse.beat = Some(BootInstant::now());
        }
        let latch = evidence.latch.get_or_init(|| {
            Arc::new(RedirectLatch {
                protected_dns: self.protected_dns.clone(),
                ..RedirectLatch::default()
            })
        });
        let generation = latch.next_generation();
        let restore = RestoreGuard {
            redirect: Arc::clone(&self.redirect),
            handle: handle.clone(),
            latch: Arc::clone(latch),
            outcome: Mutex::new(None),
            evidence,
        };
        // Before the flush, so a name inside a claimed namespace is never
        // answered by us even once: the flush is what sends every cached name
        // back through the table we just wrote. Also published for the
        // listener before it serves, so no query waits for the first tick.
        let mut applied: Vec<DnsNamespaceExemption> = Vec::new();
        // This read covers every change raised before it.
        self.claims.take_raised();
        let claims = self.claims.refresh();
        Self::apply_exemptions(&self.redirect, &self.claims, &claims, &mut applied);
        let mut short_names = self.short_names.clone();
        short_names.keep(&self.redirect, &claims);
        // A warm OS cache would otherwise bypass us on first contact.
        // Best-effort: a flush failure is logged, not fatal.
        if let Err(error) = self.redirect.flush_cache() {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-cache-flush-failed",
                error = %error,
                "Mode B: DNS cache flush on activation failed; warm entries may \
                 bypass the resolver until they expire",
            );
        }
        confirm_in_background(
            Arc::clone(&self.redirect),
            handle.clone(),
            Arc::clone(latch),
            RedirectConfirmation::Install(generation),
        );
        tracing::info!(
            target: "nrr::dns-resolver",
            msg_key = "dns-resolver-active",
            addr = %self.listen_addr,
            "Mode B: DNS resolver active — system DNS redirected to the loopback listener",
        );

        let guard_stop = Arc::new(AtomicBool::new(false));
        let guard = std::thread::Builder::new()
            .name("nrr-dns-redirect-guard".to_string())
            .spawn({
                let redirect = Arc::clone(&self.redirect);
                let handle = handle.clone();
                let interval = self.guard_interval;
                let stop = Arc::clone(&guard_stop);
                let claims = self.claims.clone();
                // The set arm time installed: the guard starts from it so an
                // unchanged machine writes nothing on its first tick.
                let applied = applied.clone();
                let lease = self.liveness.as_ref().map(|liveness| {
                    liveness.lease(
                        ServiceTaskKind::DnsRedirectGuard,
                        None,
                        Watch::Work(self.guard_interval.saturating_mul(4)),
                    )
                });
                let links = GuardLinks {
                    latch: Arc::clone(latch),
                    pool: Some(Arc::clone(self.listener.upstream_pool())),
                    liveness: self.liveness.clone(),
                    lift_after_dark: self.lift_after_dark,
                };
                move || {
                    Self::guard(
                        redirect,
                        handle,
                        interval,
                        stop,
                        claims,
                        applied,
                        short_names,
                        lease,
                        links,
                    )
                }
            })
            .ok();

        // A panic in the serve loop must still reach the restore: the
        // alternative is the machine's DNS pointed at a listener that is gone,
        // with the guard re-installing that redirect every interval. The drop
        // guard covers it; catching here only keeps the outcome readable.
        let beat = || {
            self.readiness
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .beat = Some(BootInstant::now());
            if let Some(lease) = lease {
                lease.beat();
            }
        };
        // At stop the restore runs first, from the receive thread, before the
        // queued datagrams are even looked at.
        let on_stop = || {
            let _ = restore.restore_now();
        };
        let _https_lease = self.local_https_principal.as_ref().and_then(|principal| {
            let expected = principal()?;
            let answer = |system: bool| -> nrr_platform_api::dns_redirect::DnsWireAnswer {
                let principal = Arc::clone(principal);
                let expected = expected.clone();
                let listener = Arc::clone(&self.listener);
                Arc::new(move |query| {
                    if principal().as_deref() != Some(expected.as_str()) {
                        return None;
                    }
                    let reply = if system {
                        listener.answer_system_https_wire(query)?
                    } else {
                        listener.answer_https_wire(query)?
                    };
                    (principal().as_deref() == Some(expected.as_str())).then_some(reply)
                })
            };
            let lease = match self.redirect.attach_system_https(answer(true)) {
                Ok(None) => self.redirect.attach_local_https(answer(false)),
                other => other,
            };
            match lease {
                Ok(lease) => lease,
                Err(error) => {
                    tracing::warn!(target: "nrr::dns-resolver", %error, "Local HTTPS DNS ingress did not start");
                    None
                }
            }
        });
        let (end, serve_result) =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.listener
                    .serve_observed(&socket, tcp.as_ref(), stop, &beat, &on_stop)
            })) {
                Ok(Ok(())) if stop.load(Ordering::SeqCst) => {
                    (DnsResolverRunEnd::ServeStopped, Ok(()))
                }
                Ok(Ok(())) => (DnsResolverRunEnd::ServeReturned, Ok(())),
                Ok(Err(error)) => (DnsResolverRunEnd::ServeFailed, Err(error.to_string())),
                Err(_) => (
                    DnsResolverRunEnd::ServePanicked,
                    Err("the serve loop panicked".to_owned()),
                ),
            };

        // Fail-safe teardown: restore no matter how the serve loop ended. The
        // latch keeps the guard from re-installing what this removes.
        let restored = restore.restore_now();
        guard_stop.store(true, Ordering::SeqCst);
        if let Some(guard) = guard {
            let _ = guard.join();
        }
        match &restored {
            Err(error) => tracing::error!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-restore-failed",
                error = %error,
                "Mode B: FAILED to restore system DNS; if name resolution is \
                 broken, remove the NetRuleRouter NRPT rule manually \
                 (Get-DnsClientNrptRule / Remove-DnsClientNrptRule)",
            ),
            Ok(()) => tracing::info!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-stopped-restored",
                "Mode B: DNS resolver stopped — system DNS restored",
            ),
        }
        if let Err(error) = &serve_result {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-serve-loop-error",
                error = %error,
                "Mode B: DNS serve loop ended with an error",
            );
        }
        // The one exit that leaves the machine worse than before the arm is
        // reported at least Degraded, with the text the clients key their hint on.
        let exit = match (restored, serve_result, stop.load(Ordering::SeqCst)) {
            (Err(error), _, _) => ThreadExit::Broken(format!(
                "{}: {error}",
                nrr_shared::ipc_payloads::SYSTEM_DNS_NOT_RESTORED
            )),
            (Ok(()), Err(error), _) => ThreadExit::Ended(format!("serve loop ended: {error}")),
            (Ok(()), Ok(()), true) => ThreadExit::Stopped,
            (Ok(()), Ok(()), false) => {
                ThreadExit::Ended("serve loop returned without a stop".to_owned())
            }
        };
        (end, exit)
    }
}

/// How often the guard asks whether an upstream answers while the redirect is
/// lifted for want of one. Each ask is a probe sweep, floored by the pool.
const LIFTED_RECHECK: Duration = Duration::from_secs(5);

/// Who may touch the redirect: the guard's re-installs and the restore take
/// turns, and once the restore has run nothing re-installs.
#[derive(Default)]
struct RedirectLatch {
    turn: Mutex<()>,
    restored: AtomicBool,
    /// Bumped, under the turn, by every install and lift: a verdict asked
    /// about one install never withdraws the next.
    generation: std::sync::atomic::AtomicU64,
    /// The OS refused an install and it was withdrawn; the guard tries again.
    refused: AtomicBool,
    /// The refusal was said; again only after an install is honoured.
    refusal_told: AtomicBool,
    /// An ineffective protected redirect still needs repair. Failed writes
    /// leave this pending. A write or effective confirmation clears it.
    protected_retry: AtomicBool,
    protected_dns: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    confirmation: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The latest install generation for which a worker was started.
    last_install_check: std::sync::atomic::AtomicU64,
    earlier_restore_rejected: AtomicBool,
}

impl RedirectLatch {
    fn hold(&self) -> std::sync::MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn is_restored(&self) -> bool {
        self.restored.load(Ordering::SeqCst)
    }

    fn protected_dns_required(&self) -> bool {
        self.protected_dns
            .as_ref()
            .is_some_and(|required| required())
    }

    /// Call with the turn held, after an install or a lift.
    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }
}

enum RedirectConfirmation {
    Install(u64),
    Periodic,
}

/// Ask whether the OS honours this generation, off the serving path. Stop
/// does not wait on the read. An ineffective redirect for protected DNS is
/// left configured while the guard attempts one repair for this refusal.
fn confirm_in_background(
    redirect: Arc<dyn SystemDnsRedirectPort>,
    handle: RedirectHandle,
    latch: Arc<RedirectLatch>,
    check: RedirectConfirmation,
) {
    let mut worker = latch.confirmation.lock().unwrap_or_else(|p| p.into_inner());
    if latch.is_restored() || worker.as_ref().is_some_and(|worker| !worker.is_finished()) {
        return;
    }
    let flight = Arc::clone(&latch);
    let periodic = matches!(check, RedirectConfirmation::Periodic);
    let generation = match check {
        RedirectConfirmation::Install(generation) => generation,
        RedirectConfirmation::Periodic => latch.generation.load(Ordering::SeqCst),
    };
    let ask = move || {
        if periodic && !flight.protected_dns_required() {
            return;
        }
        let state = match redirect.confirm(&handle) {
            Ok(state) => state,
            Err(error) => {
                tracing::debug!(target: "nrr::dns-resolver", error = %error, "redirect verdict unavailable");
                return;
            }
        };
        let protected = state == RedirectState::Inactive && flight.protected_dns_required();
        let _held = flight.hold();
        if flight.is_restored() || flight.generation.load(Ordering::SeqCst) != generation {
            return;
        }
        if state == RedirectState::Active {
            flight.refusal_told.store(false, Ordering::SeqCst);
            flight.protected_retry.store(false, Ordering::SeqCst);
            return;
        }
        if protected {
            if !flight.refusal_told.swap(true, Ordering::SeqCst) {
                flight.protected_retry.store(true, Ordering::SeqCst);
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-protected-redirect-ineffective",
                    "Mode B: effective redirect is absent for protected DNS; keeping the configuration and scheduling a retry",
                );
            }
            return;
        }
        if periodic {
            return;
        }
        match redirect.restore(&handle) {
            Ok(()) => {
                let _ = redirect.flush_cache();
                flight.next_generation();
                flight.refused.store(true, Ordering::SeqCst);
                if !flight.refusal_told.swap(true, Ordering::SeqCst) {
                    tracing::warn!(
                        target: "nrr::dns-resolver",
                        msg_key = "dns-resolver-redirect-refused",
                        "Mode B: the system took the DNS redirect and then refused it; it was withdrawn, names resolve past the resolver, and it is tried again",
                    );
                }
            }
            Err(error) => {
                flight
                    .earlier_restore_rejected
                    .store(true, Ordering::SeqCst);
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-restore-failed",
                    error = %error,
                    "Mode B: the system refused the DNS redirect and it could not be withdrawn",
                );
            }
        }
    };
    match std::thread::Builder::new()
        .name("nrr-dns-redirect-confirm".to_string())
        .spawn(ask)
    {
        Ok(new_worker) => {
            *worker = Some(new_worker);
            if !periodic {
                latch.last_install_check.store(generation, Ordering::SeqCst);
            }
        }
        Err(error) => {
            tracing::debug!(target: "nrr::dns-resolver", error = %error, "could not ask for the redirect verdict");
        }
    }
}

/// What the guard shares with the rest of the run. The default is a guard on
/// its own: no pool to watch, a latch nobody else holds.
#[derive(Default)]
struct GuardLinks {
    latch: Arc<RedirectLatch>,
    pool: Option<Arc<crate::dns_upstream::UpstreamDnsPool>>,
    liveness: Option<Arc<TaskLiveness>>,
    /// [`LIFT_AFTER_DARK`]; zero lifts at the first dark check.
    lift_after_dark: Duration,
}

impl GuardLinks {
    /// Health says so when the only answering resolver is another VPN's;
    /// every other cause (offline, say) is not a standing fault.
    fn say_upstream(&self, cause: Option<crate::dns_upstream::UpstreamDarkCause>) {
        let Some(liveness) = self.liveness.as_ref() else {
            return;
        };
        let trouble = (cause == Some(crate::dns_upstream::UpstreamDarkCause::OnlyForeignAnswers))
            .then(|| {
                format!(
                    "{}; name-based routing is off until a resolver of ours answers",
                    nrr_shared::ipc_payloads::DNS_ONLY_FOREIGN_RESOLVER
                )
            });
        liveness.say_dns_upstream(trouble.as_deref());
    }
}

/// Attempts to restore the system's DNS once, on the first call or on drop.
struct RestoreGuard<'a> {
    redirect: Arc<dyn SystemDnsRedirectPort>,
    handle: RedirectHandle,
    latch: Arc<RedirectLatch>,
    outcome: Mutex<Option<Result<(), String>>>,
    evidence: &'a RunEvidence,
}

impl RestoreGuard<'_> {
    /// Restore now; a later call (or the drop) answers with the first result.
    fn restore_now(&self) -> Result<(), String> {
        let _turn = self.latch.hold();
        let mut outcome = self.outcome.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(done) = outcome.as_ref() {
            return done.clone();
        }
        // The port may have changed system DNS before it panicked. Keep the
        // guard latched and the port outcome unknown instead of calling again.
        if self.latch.restored.swap(true, Ordering::SeqCst) {
            return Err("the system-DNS restore did not complete normally".to_owned());
        }
        let result = self
            .evidence
            .restore(self.redirect.as_ref(), &self.handle)
            .map_err(|error| error.to_string());
        *outcome = Some(result.clone());
        if result.is_ok() {
            let _ = self.redirect.flush_cache();
        }
        result
    }
}

impl Drop for RestoreGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.restore_now()))
            {
                // A panic payload can also panic on drop. Let the original
                // unwind reach its boundary without another panic.
                std::mem::forget(payload);
            }
        } else {
            let _ = self.restore_now();
        }
    }
}

/// Why a factory declined to build a resolver. Either way the controller stays
/// reactive and the OS DNS is untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmRefusal {
    /// Nobody is signed in. The sign-in event arms it; retrying earlier only
    /// repeats the refusal.
    AwaitingSignIn,
    /// No upstream answered. The OS DNS configuration remains untouched.
    NoUpstream,
    /// Something the arm needs is missing: no upstream answered, or the
    /// listener could not be prepared. Worth retrying with backoff.
    Unavailable,
}

/// Builds a fresh [`DnsResolverService`] on each start, re-capturing the
/// upstream so a start after a network change is correct. The OS construction
/// is injected by the platform service crate.
pub type DnsResolverFactory = Arc<dyn Fn() -> Result<DnsResolverService, ArmRefusal> + Send + Sync>;

/// Runtime start/stop controller for the Mode-B resolver, so switching
/// [`EnforcementMode`] takes effect WITHOUT a service restart. Owns the
/// resolver thread + its stop flag behind a `Mutex`; `apply` / `start` / `stop`
/// are idempotent, so a redundant Save (same mode) never flaps system DNS.
///
/// Shared via `Arc` between the boot path (initial arm + shutdown stop) and the
/// service-stability IPC writer (live apply on `enforcement_mode` change),
/// mirroring how `SecondaryLivenessTracker` is shared for the liveness window.
/// Both `start` and `stop` hold the lock for their full duration (including the
/// join), so a live `apply` sequence is fully serialised — a fresh resolver can
/// never bind `:53` before a prior one has released it and restored the OS DNS.
#[derive(Default)]
pub struct DnsResolverController {
    inner: Mutex<ControllerInner>,
    /// Raised by [`Self::shutdown`] before it waits for the lock: an arm that
    /// holds the lock while it probes the upstreams (seconds) must not start a
    /// resolver once teardown has begun, or its redirect outlives the process
    /// when the teardown budget runs out first.
    shutting_down: AtomicBool,
}

#[derive(Default)]
struct ResolverPulse {
    handle: Option<RedirectHandle>,
    beat: Option<BootInstant>,
}

#[derive(Clone)]
struct ResolverInspection {
    instance_id: u64,
    pulse: Arc<Mutex<ResolverPulse>>,
    redirect: Arc<dyn SystemDnsRedirectPort>,
    upstream: Arc<crate::dns_upstream::UpstreamDnsPool>,
    listener: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsArmOutcome {
    MissingFactory,
    Refused(ArmRefusal),
    InterruptedByShutdown,
    ThreadSpawned,
    SpawnFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsWatchdogAction {
    Busy,
    Shutdown,
    Disabled,
    WaitingForSignIn,
    Backoff,
    AlreadyRunning,
    Arming(DnsArmOutcome),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsResolverStartObservation {
    pub action: DnsWatchdogAction,
    /// Present when this call selected a spawned resolver.
    pub instance_id: Option<u64>,
}

impl DnsResolverStartObservation {
    fn capture(action: DnsWatchdogAction, inner: &ControllerInner) -> Self {
        let instance_id = inner.running.as_ref().map(|running| running.instance_id);
        Self {
            action,
            instance_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsResolverApplyObservation {
    Resolver(DnsResolverStartObservation),
    Reactive(Option<DnsResolverCompletion>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DnsReadinessStatus {
    NotRequired,
    Ready,
    Unavailable,
    #[default]
    Unchecked,
}

impl DnsReadinessStatus {
    fn as_slug(self) -> &'static str {
        match self {
            Self::NotRequired => "not-required",
            Self::Ready => "ready",
            Self::Unavailable => "unavailable",
            Self::Unchecked => "unchecked",
        }
    }
}

/// Cheap observations of the instance selected by a watchdog operation.
/// A recorded handle and a recent heartbeat do not check redirect or listener readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsWatchdogSnapshot {
    /// Identity local to this controller, available for the captured live thread.
    pub instance_id: Option<u64>,
    pub resolver_desired: bool,
    pub serve_thread_live: bool,
    pub heartbeat_recent: bool,
    pub redirect_handle_recorded: bool,
    /// Recent answer evidence for the current upstream selection.
    pub upstream: DnsReadinessStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsWatchdogObservation {
    pub action: DnsWatchdogAction,
    /// No state was read when `try_tick_observed` returned Busy.
    pub snapshot: Option<DnsWatchdogSnapshot>,
    /// The instance reaped by this tick, separate from the current snapshot.
    pub completed: Option<DnsResolverCompletion>,
}

impl DnsWatchdogObservation {
    /// Keep routine ticks quiet, including calls from the resolver itself.
    pub fn log_arming(self, trigger: &'static str) {
        if let DnsWatchdogAction::Arming(outcome) = self.action {
            tracing::debug!(
                target: "nrr::dns-resolver",
                trigger,
                outcome = ?outcome,
                snapshot = ?self.snapshot,
                "DNS watchdog arming returned",
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsReadinessSnapshot {
    pub instance_id: Option<u64>,
    pub listener: DnsReadinessStatus,
    pub redirect: DnsReadinessStatus,
    pub upstream: DnsReadinessStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsReadinessObservation {
    Current(DnsReadinessSnapshot),
    Superseded { instance_id: u64 },
}

impl DnsReadinessObservation {
    pub fn listener_status(self) -> DnsReadinessStatus {
        match self {
            Self::Current(snapshot) => snapshot.listener,
            Self::Superseded { .. } => DnsReadinessStatus::Unchecked,
        }
    }

    pub fn into_dto(self) -> nrr_shared::ipc_payloads::DnsResolverReadinessDto {
        let snapshot = match self {
            Self::Current(snapshot) => snapshot,
            Self::Superseded { .. } => DnsReadinessSnapshot {
                instance_id: None,
                listener: DnsReadinessStatus::Unchecked,
                redirect: DnsReadinessStatus::Unchecked,
                upstream: DnsReadinessStatus::Unchecked,
            },
        };
        nrr_shared::ipc_payloads::DnsResolverReadinessDto {
            listener: snapshot.listener.as_slug().to_owned(),
            redirect: snapshot.redirect.as_slug().to_owned(),
            upstream: snapshot.upstream.as_slug().to_owned(),
            system_path: Default::default(),
        }
    }
}

struct RunningResolver {
    instance_id: u64,
    stop: Arc<AtomicBool>,
    join: JoinHandle<DnsResolverRunReport>,
}

impl RunningResolver {
    fn completion(self) -> DnsResolverCompletion {
        let report = self.join.join().unwrap_or(DnsResolverRunReport {
            end: DnsResolverRunEnd::Panicked,
            restore: DnsRestoreOutcome::Unknown,
            earlier_restore_rejected: false,
        });
        DnsResolverCompletion {
            instance_id: self.instance_id,
            report,
        }
    }
}

#[derive(Default)]
struct ControllerInner {
    cold_start: Option<cold_start::ColdStart>,
    mode_epoch: u64,
    inspection: Option<ResolverInspection>,
    /// Identity of each resolver built by this controller. Not a factory version.
    last_instance_id: u64,
    factory: Option<DnsResolverFactory>,
    running: Option<RunningResolver>,
    last_completion: Option<DnsResolverCompletion>,
    /// Terminal latch set by [`DnsResolverController::shutdown`] on service
    /// teardown. Once set, `start` is a permanent no-op — so an IPC
    /// enforcement-mode `set` racing the shutdown can never re-arm a resolver
    /// whose `:53` bind + NRPT redirect would then outlive the process.
    disarmed: bool,
    /// the mode the user last asked for: `true` = Resolver
    /// (Mode B) should be serving. The [`DnsResolverController::tick`] watchdog
    /// re-arms the thread when this is `true` but the serve loop has exited
    /// unexpectedly (defense-in-depth beyond the per-datagram 10054 fix), so a
    /// resolver that dies on some other fatal error self-heals instead of
    /// silently staying down until the next mode toggle.
    desired: bool,
    /// Ticks remaining before the watchdog re-attempts a re-arm, so a persistently
    /// failing start backs off instead of busy-spinning (see
    /// [`RESOLVER_RESTART_BACKOFF_TICKS`]).
    restart_cooldown: u32,
    /// Whether an upstream was reachable the last time the caller reported it.
    /// Only the false→true edge clears the backoff — see
    /// [`DnsResolverController::note_upstream_present`].
    upstream_present: bool,
    /// The last arm was refused because nobody is signed in: the watchdog
    /// leaves it to the sign-in event, which comes through `start`.
    awaiting_sign_in: bool,
    /// "Is anyone signed in?" — the question the arm was refused on, asked
    /// again without building a resolver.
    sign_in_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// No sign-in event will come (no observer, or it failed to register):
    /// the watchdog asks the probe instead.
    poll_sign_in: bool,
}

impl ControllerInner {
    fn has_live_thread(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| !running.join.is_finished())
    }
}

const RESOLVER_HEARTBEAT_WINDOW: Duration = Duration::from_secs(5);

fn upstream_readiness(pool: &crate::dns_upstream::UpstreamDnsPool) -> DnsReadinessStatus {
    use DnsReadinessStatus::{Ready, Unavailable, Unchecked};
    let secondary = pool.recent_secondary_answer();
    if secondary == Some(false) || pool.upstream_dark() {
        Unavailable
    } else if crate::dns_egress::global_dns_via_secondary().load(Ordering::Relaxed) {
        if secondary == Some(true) {
            Ready
        } else {
            Unchecked
        }
    } else if pool.has_recent_answer() {
        Ready
    } else {
        Unchecked
    }
}

fn listener_answers(listener: SocketAddr) -> bool {
    use crate::dns_wire::{
        build_address_query, parse_address_response, AddressResponseOutcome, QTYPE_A,
    };
    let id = crate::dns_resolver_ports::next_query_id();
    let Some(query) = build_address_query(id, crate::dns_resolver::DOH_CANARY_DOMAIN, QTYPE_A)
    else {
        return false;
    };
    let bind: SocketAddr = match listener {
        SocketAddr::V4(_) => ([127, 0, 0, 1], 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::LOCALHOST, 0).into(),
    };
    let Ok(socket) = UdpSocket::bind(bind) else {
        return false;
    };
    if socket.connect(listener).is_err()
        || socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .is_err()
        || socket
            .set_write_timeout(Some(Duration::from_millis(250)))
            .is_err()
        || socket.send(&query).is_err()
    {
        return false;
    }
    let mut reply = [0_u8; 4096];
    let Ok(size) = socket.recv(&mut reply) else {
        return false;
    };
    matches!(
        parse_address_response(
            id,
            crate::dns_resolver::DOH_CANARY_DOMAIN,
            QTYPE_A,
            &reply[..size]
        ),
        AddressResponseOutcome::NoRecords
    )
}

impl DnsResolverController {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControllerInner> {
        // Poison recovery: the guarded state is a factory handle + a thread
        // handle; a panic elsewhere never leaves it logically corrupt, so
        // recovering the inner value is safe and avoids an unwrap (workspace
        // lint denies `unwrap_used`).
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Installs the platform factory used to (re)build a resolver on each start.
    /// Called once during boot wiring, before any live `apply`.
    pub fn set_factory(&self, factory: DnsResolverFactory) {
        let mut inner = self.lock();
        inner.cold_start = None;
        inner.factory = Some(factory);
    }

    /// Installs the cheap "is anyone signed in" check an arm waiting for a
    /// sign-in is retried on.
    pub fn set_sign_in_probe(&self, probe: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.lock().sign_in_probe = Some(probe);
    }

    /// No sign-in event reaches this controller: let the watchdog tick arm
    /// a waiting resolver once the probe sees a user.
    pub fn poll_for_sign_in(&self) {
        self.lock().poll_sign_in = true;
    }

    /// Arm a resolver that is waiting for a sign-in, if a user is signed in
    /// now. For the moment an event source comes up: a sign-in that landed
    /// before it was listening would otherwise never arrive.
    pub fn arm_if_signed_in(&self) {
        let _ = self.arm_if_signed_in_observed();
    }

    pub fn arm_if_signed_in_observed(&self) -> Option<DnsResolverStartObservation> {
        let mut inner = self.lock();
        self.arm_on_sign_in_locked(&mut inner)
            .map(|action| DnsResolverStartObservation::capture(action, &inner))
    }

    /// Clear the sign-in wait and arm when the probe sees a user. `None`
    /// when not waiting, or still nobody.
    fn arm_on_sign_in_locked(&self, inner: &mut ControllerInner) -> Option<DnsWatchdogAction> {
        if inner.disarmed || !inner.desired || !inner.awaiting_sign_in {
            return None;
        }
        if !inner.sign_in_probe.as_ref().is_some_and(|probe| probe()) {
            return None;
        }
        tracing::info!(
            target: "nrr::dns-resolver",
            msg_key = "dns-resolver-signed-in-arm",
            "Mode B: a user is signed in — arming the resolver that was waiting for one",
        );
        inner.awaiting_sign_in = false;
        inner.restart_cooldown = 0;
        Some(self.start_locked(inner))
    }

    /// Idempotently reconcile the running resolver to `mode`: `Resolver` → ensure
    /// started; `Reactive` → ensure stopped (and system DNS restored).
    pub fn apply(&self, mode: EnforcementMode) {
        self.apply_observed(mode);
    }

    pub fn apply_observed(&self, mode: EnforcementMode) -> DnsResolverApplyObservation {
        match mode {
            EnforcementMode::Resolver => {
                DnsResolverApplyObservation::Resolver(self.start_observed())
            }
            EnforcementMode::Reactive => {
                DnsResolverApplyObservation::Reactive(self.stop_observed())
            }
        }
    }

    /// Keeps slow start/stop out of the IPC reply. The queued worker selects
    /// the desired mode at execution time; queueing does not acknowledge a restore.
    pub fn apply_async(self: &Arc<Self>, mode: EnforcementMode) {
        {
            let mut inner = self.lock();
            Self::record_mode(&mut inner, mode == EnforcementMode::Resolver);
        }
        let this = Arc::clone(self);
        std::thread::spawn(move || {
            let outcome = this.apply_queued_with(|| {});
            tracing::debug!(target: "nrr::dns-resolver", outcome = ?outcome,
                "DNS asynchronous apply returned");
        });
    }

    pub(crate) fn mode_epoch(&self) -> u64 {
        self.lock().mode_epoch
    }

    pub(crate) fn apply_mode_snapshot(
        &self,
        epoch: u64,
        mode: EnforcementMode,
    ) -> Option<DnsResolverApplyObservation> {
        let mut inner = self.lock();
        if epoch != inner.mode_epoch || inner.disarmed || self.shutting_down.load(Ordering::SeqCst)
        {
            return None;
        }
        Self::record_mode(&mut inner, mode == EnforcementMode::Resolver);
        Some(self.apply_requested_locked(&mut inner))
    }

    fn record_mode(inner: &mut ControllerInner, desired: bool) {
        if !desired {
            if let Some(retry) = &mut inner.cold_start {
                retry.reset();
            }
        }
        inner.mode_epoch = inner.mode_epoch.wrapping_add(1);
        inner.desired = desired;
    }

    /// The hook models a worker delayed before committing its selected action.
    fn apply_queued_with(&self, before_apply: impl FnOnce()) -> DnsResolverApplyObservation {
        before_apply();
        let mut inner = self.lock();
        self.apply_requested_locked(&mut inner)
    }

    fn apply_requested_locked(&self, inner: &mut ControllerInner) -> DnsResolverApplyObservation {
        if inner.desired {
            DnsResolverApplyObservation::Resolver(self.start_requested_locked(inner))
        } else {
            DnsResolverApplyObservation::Reactive(Self::stop_locked(inner))
        }
    }

    #[cfg(test)]
    pub(crate) fn desired_mode(&self) -> EnforcementMode {
        if self.lock().desired {
            EnforcementMode::Resolver
        } else {
            EnforcementMode::Reactive
        }
    }

    /// True while a resolver thread is live (and hasn't self-exited).
    pub fn is_running(&self) -> bool {
        let mut inner = self.lock();
        Self::reap_finished(&mut inner);
        inner.running.is_some()
    }

    /// Last resolver thread reaped or joined by this controller, if available.
    pub fn last_completion(&self) -> Option<DnsResolverCompletion> {
        self.lock().last_completion
    }

    pub fn application_recovery(
        &self,
        routes: impl FnOnce() -> nrr_shared::application_recovery::ApplicationRecoveryComponentOutcome,
    ) -> nrr_shared::application_recovery::ApplicationRecoveryCard {
        use nrr_shared::application_recovery::{
            ApplicationRecoveryAction as Action, ApplicationRecoveryAttempt as Attempt,
            ApplicationRecoveryCard, ApplicationRecoveryComponentOutcome as Component,
            ApplicationRecoveryComponents, ApplicationRecoveryOutcome as Outcome,
        };
        let epoch = self.mode_epoch();
        let routes = routes();
        let inner = self.lock();
        if epoch != inner.mode_epoch {
            return ApplicationRecoveryCard {
                outcome: Outcome::Stale,
                components: ApplicationRecoveryComponents {
                    routes: Component::Stale,
                    ..Default::default()
                },
                ..Default::default()
            };
        }
        let restoring = !inner.desired || inner.disarmed;
        let completed = inner.last_completion.filter(|completion| {
            restoring && inner.running.is_none() && completion.instance_id == inner.last_instance_id
        });
        // Restore acceptance does not verify the resulting OS DNS configuration.
        let dns = match completed.map(|c| c.report.restore) {
            Some(DnsRestoreOutcome::PortRejected | DnsRestoreOutcome::Unknown) => {
                Component::Incomplete
            }
            Some(DnsRestoreOutcome::NotRequired) => Component::NotRequired,
            _ => Component::Unknown,
        };
        ApplicationRecoveryCard {
            outcome: if dns == Component::Incomplete {
                Outcome::Incomplete
            } else if routes == Component::Stale {
                Outcome::Stale
            } else if routes == Component::InProgress {
                Outcome::InProgress
            } else {
                Outcome::Unknown
            },
            attempt: if completed.is_some() {
                Some(Attempt::Restore)
            } else if routes != Component::Unknown {
                Some(Attempt::Apply)
            } else {
                None
            },
            components: ApplicationRecoveryComponents {
                filters: Component::Unknown,
                routes,
                dns,
            },
            recovery_action: if dns == Component::Incomplete {
                Action::RestoreNetwork
            } else {
                Action::None
            },
        }
    }

    /// Observe existing mechanisms without changing the selected enforcement mode.
    pub fn inspect_readiness(&self) -> nrr_shared::ipc_payloads::DnsResolverReadinessDto {
        self.inspect_readiness_observed().into_dto()
    }

    /// Probe the captured resolver, then check that the same instance is still current.
    pub fn inspect_readiness_observed(&self) -> DnsReadinessObservation {
        use DnsReadinessStatus::{NotRequired, Ready, Unavailable, Unchecked};
        let (desired, running, inspection) = {
            let mut inner = self.lock();
            Self::reap_finished(&mut inner);
            (
                inner.desired,
                inner.running.is_some(),
                inner.inspection.clone(),
            )
        };
        let same = |status| {
            DnsReadinessObservation::Current(DnsReadinessSnapshot {
                instance_id: None,
                listener: status,
                redirect: status,
                upstream: status,
            })
        };
        if !desired {
            return same(NotRequired);
        }
        if !running {
            return same(Unavailable);
        }
        let Some(inspection) = inspection else {
            return same(Unchecked);
        };
        let (handle, responsive) = {
            let pulse = inspection.pulse.lock().unwrap_or_else(|p| p.into_inner());
            (
                pulse.handle.clone(),
                pulse
                    .beat
                    .as_ref()
                    .is_some_and(|beat| beat.elapsed() < RESOLVER_HEARTBEAT_WINDOW),
            )
        };
        let redirect = match handle {
            Some(handle) => match inspection.redirect.verify(&handle) {
                Ok(RedirectState::Active) => match inspection.redirect.confirm(&handle) {
                    Ok(RedirectState::Active) => Ready,
                    Ok(RedirectState::Inactive) => Unavailable,
                    Err(_) => Unchecked,
                },
                Ok(RedirectState::Inactive) => Unavailable,
                Err(_) => Unchecked,
            },
            None => Unchecked,
        };
        let snapshot = DnsReadinessSnapshot {
            instance_id: Some(inspection.instance_id),
            listener: if responsive && listener_answers(inspection.listener) {
                Ready
            } else {
                Unavailable
            },
            redirect,
            upstream: upstream_readiness(&inspection.upstream),
        };
        let current = self.lock();
        if current.desired
            && !current.disarmed
            && !self.shutting_down.load(Ordering::SeqCst)
            && current.has_live_thread()
            && current
                .inspection
                .as_ref()
                .is_some_and(|active| active.instance_id == inspection.instance_id)
        {
            DnsReadinessObservation::Current(snapshot)
        } else {
            DnsReadinessObservation::Superseded {
                instance_id: inspection.instance_id,
            }
        }
    }

    /// Reap a thread that already exited on its own (e.g. `BindFailed` — `:53`
    /// already taken → `run` returns immediately) so a later `start` spawns a
    /// fresh one instead of seeing a stale "running" handle.
    fn reap_finished(inner: &mut ControllerInner) {
        if inner
            .running
            .as_ref()
            .is_some_and(|running| running.join.is_finished())
        {
            if let Some(running) = inner.running.take() {
                let completed = running.completion();
                tracing::debug!(
                    target: "nrr::dns-resolver",
                    instance_id = completed.instance_id,
                    report = ?completed.report,
                    "DNS resolver thread reaped",
                );
                inner.last_completion = Some(completed);
            }
        }
    }

    /// Start the resolver if not already running. Builds a fresh service via the
    /// factory (fail-open: a missing factory or a `None` build leaves the OS DNS
    /// untouched and the service reactive).
    pub fn start(&self) {
        self.start_observed();
    }

    pub fn start_observed(&self) -> DnsResolverStartObservation {
        let mut inner = self.lock();
        Self::record_mode(&mut inner, true);
        self.start_requested_locked(&mut inner)
    }

    fn start_requested_locked(&self, inner: &mut ControllerInner) -> DnsResolverStartObservation {
        inner.restart_cooldown = 0;
        inner.awaiting_sign_in = false;
        let action = self.start_locked(inner);
        DnsResolverStartObservation::capture(action, inner)
    }

    /// Report whether an upstream DNS server is reachable right now.
    ///
    /// A cold boot arms Mode B before the router has finished coming up, so the
    /// first attempts fail with "no upstream" and the watchdog then waits out
    /// its full backoff — on a power-cut restart that left name resolution down
    /// for over two minutes after the link was already back. The upstream
    /// appearing is the event that arm was waiting for, so clear the backoff on
    /// that edge and let the next tick retry at once. Only the edge counts: a
    /// steady "yes" must not defeat the backoff that protects against a
    /// genuinely failing start (`:53` already taken).
    pub fn note_upstream_present(&self, present: bool) {
        let mut inner = self.lock();
        let appeared = present && !inner.upstream_present;
        inner.upstream_present = present;
        if appeared {
            inner.restart_cooldown = 0;
        }
    }

    /// Watchdog tick — call periodically (e.g. from the reconcile safety tick).
    /// Re-arms the resolver when Mode B is the desired mode but the serve thread
    /// has exited unexpectedly (the per-datagram 10054 fix covers the common case;
    /// this catches anything else). No-op when disarmed, when Reactive is desired,
    /// or while backing off after a failed re-arm. Idempotent and cheap.
    pub fn tick(&self) {
        let mut inner = self.lock();
        self.tick_locked(&mut inner);
    }

    pub fn tick_observed(&self) -> DnsWatchdogObservation {
        self.tick_observed_locked(self.lock())
    }

    /// [`Self::tick`] that gives way when a start or stop holds the controller:
    /// for callers that may run on a thread such a stop is joining.
    pub fn try_tick(&self) {
        if let Some(mut inner) = self.try_lock() {
            self.tick_locked(&mut inner);
        }
    }

    pub fn try_tick_observed(&self) -> DnsWatchdogObservation {
        self.try_lock().map_or(
            DnsWatchdogObservation {
                action: DnsWatchdogAction::Busy,
                snapshot: None,
                completed: None,
            },
            |inner| self.tick_observed_locked(inner),
        )
    }

    fn try_lock(&self) -> Option<std::sync::MutexGuard<'_, ControllerInner>> {
        match self.inner.try_lock() {
            Ok(inner) => Some(inner),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    fn tick_observed_locked(
        &self,
        mut inner: std::sync::MutexGuard<'_, ControllerInner>,
    ) -> DnsWatchdogObservation {
        let previous_completion = inner.last_completion;
        let action = self.tick_locked(&mut inner);
        let completed = inner
            .last_completion
            .filter(|completed| Some(*completed) != previous_completion);
        let resolver_desired = inner.desired;
        let serve_thread_live = inner.has_live_thread();
        let inspection = if serve_thread_live {
            inner.inspection.clone()
        } else {
            None
        };
        // The chosen instance is fixed by the decision above. Do not hold the
        // controller across its independently updated pulse and upstream facts.
        drop(inner);
        let (heartbeat_recent, redirect_handle_recorded) =
            inspection.as_ref().map_or((false, false), |inspection| {
                let pulse = inspection.pulse.lock().unwrap_or_else(|p| p.into_inner());
                (
                    pulse
                        .beat
                        .as_ref()
                        .is_some_and(|beat| beat.elapsed() < RESOLVER_HEARTBEAT_WINDOW),
                    pulse.handle.is_some(),
                )
            });
        let upstream = if !resolver_desired {
            DnsReadinessStatus::NotRequired
        } else if !serve_thread_live {
            DnsReadinessStatus::Unavailable
        } else {
            inspection
                .as_ref()
                .map_or(DnsReadinessStatus::Unchecked, |inspection| {
                    upstream_readiness(&inspection.upstream)
                })
        };
        DnsWatchdogObservation {
            action,
            completed,
            snapshot: Some(DnsWatchdogSnapshot {
                instance_id: inspection.map(|inspection| inspection.instance_id),
                resolver_desired,
                serve_thread_live,
                heartbeat_recent,
                redirect_handle_recorded,
                upstream,
            }),
        }
    }

    fn tick_locked(&self, inner: &mut ControllerInner) -> DnsWatchdogAction {
        if inner.disarmed {
            return DnsWatchdogAction::Shutdown;
        }
        if !inner.desired {
            return DnsWatchdogAction::Disabled;
        }
        if inner.awaiting_sign_in {
            if inner.poll_sign_in {
                if let Some(action) = self.arm_on_sign_in_locked(inner) {
                    return action;
                }
            }
            return DnsWatchdogAction::WaitingForSignIn;
        }
        Self::reap_finished(inner);
        if inner.running.is_some() {
            inner.restart_cooldown = 0; // healthy — clear any backoff
            return DnsWatchdogAction::AlreadyRunning;
        }
        if inner.restart_cooldown > 0 {
            inner.restart_cooldown -= 1;
            return DnsWatchdogAction::Backoff;
        }
        tracing::warn!(
            target: "nrr::dns-resolver",
            msg_key = "dns-resolver-watchdog-rearm",
            "Mode B: resolver is enabled but not running — attempting to start (watchdog)",
        );
        inner.restart_cooldown = RESOLVER_RESTART_BACKOFF_TICKS;
        let action = self.start_locked(inner);
        if matches!(
            action,
            DnsWatchdogAction::Arming(DnsArmOutcome::Refused(ArmRefusal::NoUpstream))
        ) {
            // A missing upstream can recover without an adapter change. Probe
            // again on the next pass; the upstream pool limits repeated sweeps.
            inner.restart_cooldown = 0;
        }
        action
    }

    fn start_locked(&self, inner: &mut ControllerInner) -> DnsWatchdogAction {
        if inner.disarmed {
            // Terminally shut down (service teardown). Never re-arm — an IPC
            // set racing the shutdown must not resurrect the resolver.
            return DnsWatchdogAction::Shutdown;
        }
        Self::reap_finished(inner);
        if inner.running.is_some() {
            return DnsWatchdogAction::AlreadyRunning; // no flap
        }
        let Some(factory) = inner.factory.clone() else {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-no-factory",
                "Mode B: start requested but no resolver factory is wired; staying reactive",
            );
            return DnsWatchdogAction::Arming(DnsArmOutcome::MissingFactory);
        };
        // Re-captures the current upstream DNS (the network may have changed
        // since boot). A failure to arm is fail-open — general DNS keeps working.
        let result = factory();
        if let Some(retry) = &mut inner.cold_start {
            retry.observe(matches!(&result, Err(ArmRefusal::NoUpstream)));
        }
        let service = match result {
            Ok(service) => service,
            Err(ArmRefusal::AwaitingSignIn) => {
                inner.awaiting_sign_in = true;
                return DnsWatchdogAction::Arming(DnsArmOutcome::Refused(
                    ArmRefusal::AwaitingSignIn,
                ));
            }
            Err(ArmRefusal::NoUpstream) => {
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-stack-modeb-no-upstream-answered",
                    "Mode B requested but no upstream DNS server answered a probe; staying reactive"
                );
                return DnsWatchdogAction::Arming(DnsArmOutcome::Refused(ArmRefusal::NoUpstream));
            }
            Err(ArmRefusal::Unavailable) => {
                tracing::warn!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-arm-failed",
                    "Mode B: resolver could not be armed (no upstream / deps); staying reactive",
                );
                return DnsWatchdogAction::Arming(DnsArmOutcome::Refused(ArmRefusal::Unavailable));
            }
        };
        if self.shutting_down.load(Ordering::SeqCst) {
            // Built while teardown began: never redirected, dropped here.
            return DnsWatchdogAction::Arming(DnsArmOutcome::InterruptedByShutdown);
        }
        inner.last_instance_id = inner.last_instance_id.wrapping_add(1);
        let instance_id = inner.last_instance_id;
        inner.inspection = Some(ResolverInspection {
            instance_id,
            pulse: Arc::clone(&service.readiness),
            redirect: Arc::clone(&service.redirect),
            upstream: Arc::clone(service.listener.upstream_pool()),
            listener: service.listen_addr,
        });
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let outcome = match std::thread::Builder::new()
            .name("nrr-dns-resolver".to_string())
            .spawn(move || service.run_observed(&thread_stop))
        {
            Ok(join) => {
                tracing::info!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-thread-started",
                    "Mode B: DNS resolver thread started",
                );
                inner.running = Some(RunningResolver {
                    instance_id,
                    stop,
                    join,
                });
                DnsArmOutcome::ThreadSpawned
            }
            Err(e) => {
                tracing::error!(
                    target: "nrr::dns-resolver",
                    msg_key = "dns-resolver-spawn-failed",
                    error = %e,
                    "Mode B: failed to spawn DNS resolver thread; staying reactive",
                );
                DnsArmOutcome::SpawnFailed
            }
        };
        DnsWatchdogAction::Arming(outcome)
    }

    /// Stop the resolver if running: flip the stop flag and join the thread.
    /// The lock keeps a concurrent start from binding until cleanup has finished.
    pub fn stop(&self) {
        self.stop_observed();
    }

    /// Completion of the thread joined by this stop, if any.
    pub fn stop_observed(&self) -> Option<DnsResolverCompletion> {
        let mut inner = self.lock();
        Self::record_mode(&mut inner, false);
        Self::stop_locked(&mut inner)
    }

    /// Terminal shutdown for the service teardown path: stop the resolver AND
    /// latch the controller so any later `apply` / `start` — e.g. an IPC
    /// enforcement-mode `set` still in flight when the service stops (the writer
    /// calls `apply` after dropping the DB lock, and IPC workers are drained only
    /// later) — becomes a permanent no-op. The lock makes this correct in EITHER
    /// order: a racing `start` that ran just before this call is stopped+joined
    /// here; one that arrives just after sees `disarmed` and no-ops. Without the
    /// latch such a re-arm would spawn a resolver whose `:53` bind + NRPT redirect
    /// outlive the process, stranding system DNS at a dead listener until the next
    /// boot's `clear_orphan_redirect`.
    pub fn shutdown(&self) {
        self.shutdown_observed();
    }

    /// Completion of the thread joined by this shutdown, if any.
    pub fn shutdown_observed(&self) -> Option<DnsResolverCompletion> {
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut inner = self.lock();
        inner.mode_epoch = inner.mode_epoch.wrapping_add(1);
        inner.disarmed = true;
        Self::stop_locked(&mut inner)
    }

    fn stop_locked(inner: &mut ControllerInner) -> Option<DnsResolverCompletion> {
        let running = inner.running.take()?;
        running.stop.store(true, Ordering::SeqCst);
        let completed = running.completion();
        if completed.report.end == DnsResolverRunEnd::Panicked {
            tracing::warn!(
                target: "nrr::dns-resolver",
                msg_key = "dns-resolver-thread-panicked",
                "Mode B: DNS resolver thread panicked during stop",
            );
        }
        inner.last_completion = Some(completed);
        Some(completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_resolver::{
        FactSink, ReconcileOutcome, ResolveError, ResolvedAddresses, RuleHostOracle,
        SyncReconciler, UpstreamResolver,
    };
    use nrr_platform_api::dns::AddressFamily;
    use nrr_platform_api::dns_redirect::{RedirectHandle, RedirectState};
    use nrr_platform_api::PlatformError;
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;
    use std::time::Instant;

    // ── Trivial listener ports — never invoked when `stop` is preset, so they
    // only need to satisfy the trait bounds. ────────────────────────────────
    struct NoHost;
    impl RuleHostOracle for NoHost {
        fn is_rule_host(&self, _hostname: &str) -> bool {
            false
        }
    }
    struct DeadUpstream;
    impl UpstreamResolver for DeadUpstream {
        fn resolve_within(
            &self,
            _hostname: &str,
            _family: AddressFamily,
            _budget: Duration,
        ) -> Result<ResolvedAddresses, ResolveError> {
            Err(ResolveError::NoRecords)
        }
    }
    struct NoopSink;
    impl FactSink for NoopSink {
        fn record(&self, _hostname: &str, _resolved: &ResolvedAddresses) {}
    }
    struct OkReconciler;
    impl SyncReconciler for OkReconciler {
        fn reconcile_now(&self, _deadline: Duration) -> ReconcileOutcome {
            ReconcileOutcome::Installed
        }
    }

    /// Records the ordered redirect calls so the teardown ordering is asserted.
    /// `flip_stop`, when set, is flipped to `true` the moment `redirect_to`
    /// runs — simulating a disarm that arrives just AFTER the redirect installs,
    /// so the serve loop exits on its first poll and the ordering
    /// (redirect → restore) is observable without real timing.
    #[derive(Default)]
    struct RecordingRedirect {
        calls: Mutex<Vec<&'static str>>,
        flip_stop: Option<Arc<AtomicBool>>,
        fail_restore: bool,
        /// Where the listener was bound, as `redirect_to` was told.
        bound: Mutex<Option<SocketAddr>>,
        /// When the first restore ran.
        restored_at: Mutex<Option<Instant>>,
        /// How many self-checks answer "gone" before the redirect reads as
        /// intact again — the guard's re-install is what the count buys.
        damaged_checks: std::sync::atomic::AtomicUsize,
        /// Every exemption set handed to the port, in order — so a test can
        /// assert both what was claimed and that an unchanged machine is not
        /// re-written on every guard tick.
        exempted: Mutex<Vec<Vec<String>>>,
        /// Set once the guard has re-installed the redirect at least once, so
        /// a test can stop the serve loop at that moment.
        reinstalled: Option<Arc<AtomicBool>>,
        /// Every set of user suffixes the port asked for, as the Windows
        /// port does; `false` leaves them unasked, as the default does.
        asks_user_suffixes: bool,
        short_names: Mutex<Vec<Vec<String>>>,
        /// The claims each keep-short-names call was handed.
        short_name_claims: Mutex<Vec<Vec<String>>>,
        /// How many keep-short-names calls fail before one holds.
        short_names_fail: std::sync::atomic::AtomicUsize,
        /// How many confirmations answer that the OS refused the redirect.
        refusals: std::sync::atomic::AtomicUsize,
        /// A later check can see the effective policy disappear while the
        /// configured rule stays intact.
        effective_loss_on_check: Option<usize>,
        fail_first_reapply: bool,
        /// A confirmation waits here until the test lets it answer.
        confirm_gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl SystemDnsRedirectPort for RecordingRedirect {
        fn confirm(&self, _handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
            let check = {
                let mut calls = self.calls.lock().unwrap();
                calls.push("confirm");
                calls.iter().filter(|call| **call == "confirm").count()
            };
            let gate = self.confirm_gate.lock().unwrap().take();
            if let Some(gate) = gate {
                let _ = gate.recv();
            }
            if self.effective_loss_on_check == Some(check) {
                return Ok(RedirectState::Inactive);
            }
            let left = self.refusals.load(Ordering::SeqCst);
            if left > 0 {
                self.refusals.store(left - 1, Ordering::SeqCst);
                return Ok(RedirectState::Inactive);
            }
            Ok(RedirectState::Active)
        }
        fn redirect_to(&self, listener: SocketAddr) -> Result<RedirectHandle, PlatformError> {
            *self.bound.lock().unwrap() = Some(listener);
            let mut calls = self.calls.lock().unwrap();
            calls.push("redirect_to");
            let attempt = calls.iter().filter(|c| **c == "redirect_to").count();
            if attempt == 2 && self.fail_first_reapply {
                return Err(PlatformError::Transient {
                    operation: "test",
                    detail: "NRPT write temporarily unavailable".into(),
                });
            }
            if attempt > 1 {
                if let Some(flag) = self.reinstalled.as_ref() {
                    flag.store(true, Ordering::SeqCst);
                }
            }
            drop(calls);
            if let Some(stop) = self.flip_stop.as_ref() {
                stop.store(true, Ordering::SeqCst);
            }
            Ok(RedirectHandle {
                marker: "test".to_string(),
                listener,
            })
        }
        fn inspect(&self, _handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
            self.calls.lock().unwrap().push("inspect");
            let left = self.damaged_checks.load(Ordering::SeqCst);
            if left > 0 {
                self.damaged_checks.store(left - 1, Ordering::SeqCst);
                return Ok(RedirectState::Inactive);
            }
            Ok(RedirectState::Active)
        }
        fn restore(&self, _handle: &RedirectHandle) -> Result<(), PlatformError> {
            self.restored_at
                .lock()
                .unwrap()
                .get_or_insert_with(Instant::now);
            self.calls.lock().unwrap().push("restore");
            if self.fail_restore {
                Err(PlatformError::Transient {
                    operation: "test",
                    detail: "restore rejected".to_string(),
                })
            } else {
                Ok(())
            }
        }
        fn verify(&self, _handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
            Ok(RedirectState::Inactive)
        }
        fn flush_cache(&self) -> Result<(), PlatformError> {
            self.calls.lock().unwrap().push("flush");
            Ok(())
        }
        fn exempt_namespaces(
            &self,
            exemptions: &[DnsNamespaceExemption],
        ) -> Result<usize, PlatformError> {
            self.calls.lock().unwrap().push("exempt");
            self.exempted
                .lock()
                .unwrap()
                .push(exemptions.iter().map(|e| e.suffix.clone()).collect());
            Ok(exemptions.len())
        }
        fn keep_short_names(
            &self,
            claimed: &[DnsNamespaceExemption],
            extra: &dyn Fn() -> Vec<String>,
        ) -> Result<(), PlatformError> {
            self.calls.lock().unwrap().push("short_names");
            self.short_name_claims
                .lock()
                .unwrap()
                .push(claimed.iter().map(|e| e.suffix.clone()).collect());
            if self.asks_user_suffixes {
                self.short_names.lock().unwrap().push(extra());
            }
            let left = self.short_names_fail.load(Ordering::SeqCst);
            if left > 0 {
                self.short_names_fail.store(left - 1, Ordering::SeqCst);
                return Err(PlatformError::Transient {
                    operation: "test",
                    detail: "search list refused".to_string(),
                });
            }
            Ok(())
        }
    }

    fn listener() -> DnsInterceptListener {
        DnsInterceptListener::new(
            Arc::new(NoHost),
            Arc::new(DeadUpstream),
            Arc::new(NoopSink),
            Arc::new(OkReconciler),
            "127.0.0.1:5353".parse().unwrap(),
            Duration::from_millis(150),
            Duration::from_millis(500),
        )
    }

    #[test]
    fn busy_watchdog_reports_that_it_observed_no_resolver_state() {
        let controller = DnsResolverController::new();
        let _held = controller.lock();
        assert_eq!(
            controller.try_tick_observed(),
            DnsWatchdogObservation {
                action: DnsWatchdogAction::Busy,
                snapshot: None,
                completed: None,
            }
        );
    }

    fn idle_resolver_thread(instance_id: u64) -> (RunningResolver, std::sync::mpsc::Sender<()>) {
        let (stop, stopped) = std::sync::mpsc::channel();
        let join = std::thread::spawn(move || {
            let _ = stopped.recv_timeout(Duration::from_secs(5));
            DnsResolverRunReport {
                end: DnsResolverRunEnd::Unreported,
                restore: DnsRestoreOutcome::Unknown,
                earlier_restore_rejected: false,
            }
        });
        let running = RunningResolver {
            instance_id,
            stop: Arc::new(AtomicBool::new(false)),
            join,
        };
        (running, stop)
    }

    fn attach_idle_resolver_thread(
        controller: &DnsResolverController,
    ) -> std::sync::mpsc::Sender<()> {
        let (running, stop) = idle_resolver_thread(1);
        let mut inner = controller.lock();
        inner.desired = true;
        inner.running = Some(running);
        stop
    }

    #[test]
    fn watchdog_distinguishes_factory_refusal_backoff_and_a_running_thread() {
        let controller = DnsResolverController::new();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        controller.set_factory(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Err(ArmRefusal::Unavailable)
        }));
        controller.lock().desired = true;

        let refusal = controller.tick_observed();
        assert_eq!(
            refusal.action,
            DnsWatchdogAction::Arming(DnsArmOutcome::Refused(ArmRefusal::Unavailable))
        );
        assert!(!refusal.snapshot.expect("captured state").serve_thread_live);
        assert_eq!(
            controller.tick_observed().action,
            DnsWatchdogAction::Backoff
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let stop = attach_idle_resolver_thread(&controller);
        let running = controller.try_tick_observed();
        stop.send(()).expect("stop fixture");
        assert_eq!(running.action, DnsWatchdogAction::AlreadyRunning);
        assert!(running.snapshot.expect("captured state").serve_thread_live);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_recovered_upstream_is_retried_on_the_next_pass_without_a_network_change() {
        let controller = DnsResolverController::new();
        let available = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        controller.set_factory(Arc::new({
            let available = Arc::clone(&available);
            let redirect = Arc::clone(&redirect);
            move || {
                if !available.load(Ordering::SeqCst) {
                    return Err(ArmRefusal::NoUpstream);
                }
                Ok(DnsResolverService::new(
                    listener(),
                    redirect.clone(),
                    "127.0.0.1:0".parse().expect("loopback"),
                ))
            }
        }));
        controller.lock().desired = true;
        let initial = controller.tick_observed().action;
        let redirected_while_unavailable = redirect.bound.lock().unwrap().is_some();
        available.store(true, Ordering::SeqCst);
        let recovered = controller.tick_observed().action;
        controller.shutdown();
        assert_eq!(
            initial,
            DnsWatchdogAction::Arming(DnsArmOutcome::Refused(ArmRefusal::NoUpstream))
        );
        assert!(
            !redirected_while_unavailable,
            "system DNS must remain untouched"
        );
        assert_eq!(
            recovered,
            DnsWatchdogAction::Arming(DnsArmOutcome::ThreadSpawned),
            "an upstream that returned without an adapter change must be retried on the next pass"
        );
    }

    #[test]
    fn readiness_does_not_report_success_from_a_superseded_resolver() {
        struct SwapOnVerify(std::sync::Weak<DnsResolverController>);

        impl SystemDnsRedirectPort for SwapOnVerify {
            fn redirect_to(&self, _: SocketAddr) -> Result<RedirectHandle, PlatformError> {
                panic!("an inspection must not redirect DNS");
            }

            fn restore(&self, _: &RedirectHandle) -> Result<(), PlatformError> {
                panic!("an inspection must not restore DNS");
            }

            fn verify(&self, _: &RedirectHandle) -> Result<RedirectState, PlatformError> {
                let controller = self.0.upgrade().expect("test controller");
                let mut inner = controller.lock();
                let mut replacement = inner.inspection.clone().expect("old instance");
                replacement.instance_id = 2;
                inner.inspection = Some(replacement);
                Ok(RedirectState::Active)
            }
        }

        let controller = Arc::new(DnsResolverController::new());
        let stop = attach_idle_resolver_thread(&controller);
        let listener = "127.0.0.1:0".parse().expect("listener address");
        controller.lock().inspection = Some(ResolverInspection {
            instance_id: 1,
            pulse: Arc::new(Mutex::new(ResolverPulse {
                handle: Some(RedirectHandle {
                    marker: "test-only".to_owned(),
                    listener,
                }),
                beat: None,
            })),
            redirect: Arc::new(SwapOnVerify(Arc::downgrade(&controller))),
            upstream: Arc::new(crate::dns_upstream::UpstreamDnsPool::fixed(listener)),
            listener,
        });

        let readiness = controller.inspect_readiness_observed();
        stop.send(()).expect("stop fixture");
        assert_eq!(
            readiness,
            DnsReadinessObservation::Superseded { instance_id: 1 }
        );
        assert_eq!(readiness.into_dto().redirect, "unchecked");
    }

    #[test]
    fn a_working_primary_resolver_cannot_hide_a_failed_required_secondary_query() {
        let pool = Arc::new(crate::dns_upstream::UpstreamDnsPool::fixed(
            "127.0.0.1:5353".parse().expect("upstream"),
        ));
        pool.note_success();
        pool.note_secondary_answer(false);
        let (running, stop) = idle_resolver_thread(1);
        let controller = DnsResolverController::default();
        {
            let mut inner = controller.lock();
            inner.desired = true;
            inner.running = Some(running);
            inner.inspection = Some(ResolverInspection {
                instance_id: 1,
                pulse: Arc::new(Mutex::new(ResolverPulse {
                    handle: None,
                    beat: Some(BootInstant::now()),
                })),
                redirect: Arc::new(RecordingRedirect::default()),
                upstream: pool,
                listener: "127.0.0.1:0".parse().expect("listener"),
            });
        }
        let readiness = controller.inspect_readiness();
        stop.send(()).expect("stop fixture");
        controller.stop();
        assert_eq!(
            readiness.upstream, "unavailable",
            "a primary DNS answer says nothing about the failed rule-host DNS path"
        );
    }

    #[test]
    fn the_guard_reinstalls_a_redirect_that_went_missing() {
        // The first self-check finds the redirect gone; the re-install it
        // triggers is the moment the test stops the serve loop.
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            damaged_checks: std::sync::atomic::AtomicUsize::new(1),
            reinstalled: Some(Arc::clone(&stop)),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap())
                .with_guard_interval(Duration::from_millis(20));
        assert_eq!(service.run(&stop), DnsResolverRunOutcome::ServedAndRestored);

        let calls = redirect.calls.lock().unwrap().clone();
        let installs: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == "redirect_to")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(installs.len(), 2, "one arm, one re-install: {calls:?}");
        let restore = calls
            .iter()
            .position(|c| *c == "restore")
            .expect("restored");
        assert!(
            installs[1] < restore,
            "the re-install happens while serving, never after the restore: {calls:?}"
        );
    }

    fn exemption(suffix: &str) -> DnsNamespaceExemption {
        DnsNamespaceExemption {
            suffix: suffix.to_string(),
            servers: vec!["192.168.0.53".parse().expect("ip")],
        }
    }

    /// The field case: the read woken by our own suffix-list write came back
    /// empty, and the corporate namespace went to the public upstream until
    /// the next change, minutes later.
    #[test]
    fn one_short_read_keeps_a_corporate_namespace_exempt() {
        let start = BootInstant::now();
        let mut held = HeldClaims::default();
        let corp = vec![exemption("corp.example")];
        assert_eq!(held.settle(corp.clone(), start), corp);
        let short = held.settle(Vec::new(), start + Duration::from_millis(600));
        assert_eq!(short, corp, "kept through one short read");
        assert!(!held.release_due(start + Duration::from_secs(10)));
        assert_eq!(
            held.settle(corp.clone(), start + Duration::from_secs(10)),
            corp
        );
        assert!(
            !held.release_due(start + Duration::from_secs(60)),
            "back, nothing pending"
        );
    }

    #[test]
    fn a_namespace_gone_for_the_whole_wait_is_let_go() {
        let start = BootInstant::now();
        let mut held = HeldClaims::default();
        held.settle(vec![exemption("corp.example")], start);
        let missing_from = start + Duration::from_secs(1);
        assert_eq!(held.settle(Vec::new(), missing_from).len(), 1);
        assert!(!held.release_due(missing_from + (RELEASE_AFTER - Duration::from_secs(1))));
        assert!(held.release_due(missing_from + RELEASE_AFTER));
        assert!(held
            .settle(Vec::new(), missing_from + RELEASE_AFTER)
            .is_empty());
        assert!(!held.release_due(missing_from + RELEASE_AFTER * 2));
    }

    #[test]
    fn a_new_namespace_is_exempt_at_once_beside_a_held_one() {
        let start = BootInstant::now();
        let mut held = HeldClaims::default();
        held.settle(vec![exemption("old.corp.example")], start);
        let both = held.settle(
            vec![exemption("new.corp.example")],
            start + Duration::from_secs(1),
        );
        let suffixes: Vec<&str> = both.iter().map(|e| e.suffix.as_str()).collect();
        assert_eq!(suffixes, ["new.corp.example", "old.corp.example"]);
    }

    /// The field case: a corporate VPN claims its own namespace, and we step
    /// out of it BEFORE the cache flush. The flush is what sends every warm
    /// name back through the table, so an exemption written after it would
    /// let us answer those names once.
    #[test]
    fn claimed_namespaces_are_left_alone_before_the_cache_is_flushed() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            flip_stop: Some(Arc::clone(&stop)),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap())
                .with_namespace_exemptions(Arc::new(|| vec![exemption("branch.corp.example")]));

        assert_eq!(service.run(&stop), DnsResolverRunOutcome::ServedAndRestored);

        let calls = redirect.calls.lock().unwrap().clone();
        let exempt_at = calls.iter().position(|c| *c == "exempt").expect("exempted");
        let flush_at = calls.iter().position(|c| *c == "flush").expect("flushed");
        let redirect_at = calls.iter().position(|c| *c == "redirect_to").unwrap();
        assert!(redirect_at < exempt_at, "{calls:?}");
        assert!(exempt_at < flush_at, "{calls:?}");
        assert_eq!(
            redirect.exempted.lock().unwrap().clone(),
            vec![vec!["branch.corp.example".to_string()]],
        );
    }

    /// The OS completes a short name before any resolver sees it, so the
    /// suffixes must be in place before the flush sends names back through.
    /// Asked even with no suffix of the user's: the machine's own are the
    /// port's to restore.
    #[test]
    fn short_names_are_kept_before_the_cache_is_flushed() {
        for (user, expected) in [
            (Some("lab.example"), vec!["lab.example".to_string()]),
            (None, Vec::new()),
        ] {
            let stop = Arc::new(AtomicBool::new(false));
            let redirect = Arc::new(RecordingRedirect {
                flip_stop: Some(Arc::clone(&stop)),
                asks_user_suffixes: true,
                ..Default::default()
            });
            let service = DnsResolverService::new(
                listener(),
                redirect.clone(),
                "127.0.0.1:0".parse().unwrap(),
            )
            .with_short_name_suffixes(Arc::new(move || {
                user.map(str::to_string).into_iter().collect()
            }));
            assert_eq!(service.run(&stop), DnsResolverRunOutcome::ServedAndRestored);

            let calls = redirect.calls.lock().unwrap().clone();
            let kept_at = calls
                .iter()
                .position(|c| *c == "short_names")
                .expect("asked");
            let flush_at = calls.iter().position(|c| *c == "flush").expect("flushed");
            assert!(kept_at < flush_at, "{calls:?}");
            assert_eq!(redirect.short_names.lock().unwrap()[0], expected);
        }
    }

    /// The guard running alone, counting each read of the claims (with when
    /// it happened) and of the user's suffixes.
    struct GuardRun {
        redirect: Arc<RecordingRedirect>,
        claim_reads: Arc<Mutex<Vec<std::time::Instant>>>,
        users_read: Arc<std::sync::atomic::AtomicUsize>,
        raised: NamespaceRecheck,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl GuardRun {
        /// `safety`: the change feed's safety interval; `None` runs without a
        /// feed, re-reading on every tick.
        fn start(redirect: Arc<RecordingRedirect>, safety: Option<Duration>) -> Self {
            use std::sync::atomic::AtomicUsize;
            let claim_reads = Arc::new(Mutex::new(Vec::new()));
            let users_read = Arc::new(AtomicUsize::new(0));
            let raised: NamespaceRecheck = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let claims = NamespaceClaims {
                source: Some({
                    let reads = Arc::clone(&claim_reads);
                    Arc::new(move || {
                        reads.lock().expect("reads").push(std::time::Instant::now());
                        vec![exemption("branch.corp.example")]
                    })
                }),
                published: ClaimsSnapshot::default(),
                held: Arc::new(Mutex::new(HeldClaims::releasing_after(Duration::ZERO))),
                feed: safety.map(|safety_interval| ChangeFeed {
                    raised: Arc::clone(&raised),
                    safety_interval,
                }),
            };
            let short_names = ShortNameUpkeep {
                user_suffixes: Some({
                    let count = Arc::clone(&users_read);
                    Arc::new(move || {
                        count.fetch_add(1, Ordering::SeqCst);
                        vec!["lab.example".to_string()]
                    })
                }),
                last_error: None,
            };
            let thread = std::thread::spawn({
                let redirect: Arc<dyn SystemDnsRedirectPort> = redirect.clone();
                let stop = Arc::clone(&stop);
                move || {
                    DnsResolverService::guard(
                        redirect,
                        RedirectHandle {
                            marker: "test".to_string(),
                            listener: "127.0.0.1:0".parse().expect("addr"),
                        },
                        Duration::from_millis(5),
                        stop,
                        claims,
                        Vec::new(),
                        short_names,
                        None,
                        GuardLinks::default(),
                    );
                }
            });
            Self {
                redirect,
                claim_reads,
                users_read,
                raised,
                stop,
                thread: Some(thread),
            }
        }

        fn calls(&self, name: &str) -> usize {
            let calls = self.redirect.calls.lock().expect("calls");
            calls.iter().filter(|c| **c == name).count()
        }

        fn ticks(&self) -> usize {
            self.calls("inspect")
        }

        fn claim_reads(&self) -> Vec<std::time::Instant> {
            self.claim_reads.lock().expect("reads").clone()
        }

        fn users_read(&self) -> usize {
            self.users_read.load(Ordering::SeqCst)
        }

        fn wait_until(&self, done: impl Fn(&Self) -> bool) -> bool {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done(self) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            done(self)
        }

        fn wait_ticks(&self, more: usize) {
            let target = self.ticks() + more;
            assert!(self.wait_until(|r| r.ticks() >= target), "the guard ticked");
        }

        /// Stop and join, so every count is final.
        fn stop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for GuardRun {
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// Without a change feed only a look can tell what changed: the claims
    /// are read on every tick, once for both consumers.
    #[test]
    fn without_a_feed_a_tick_reads_the_claims_once_for_both_consumers() {
        let mut run = GuardRun::start(
            Arc::new(RecordingRedirect {
                asks_user_suffixes: true,
                ..Default::default()
            }),
            None,
        );
        run.wait_ticks(3);
        run.stop();
        let (reads, ticks) = (run.claim_reads().len(), run.ticks());
        // The stop can land between a read and its inspection.
        assert!(
            reads == ticks || reads == ticks + 1,
            "{reads} reads, {ticks} ticks"
        );
        assert_eq!(run.users_read(), reads, "asked once per read");
        assert!(run
            .redirect
            .short_name_claims
            .lock()
            .expect("lock")
            .iter()
            .all(|c| c == &["branch.corp.example".to_string()]));
    }

    /// A port that completes nothing never costs a settings read.
    #[test]
    fn a_port_without_short_name_upkeep_never_reads_the_users_suffixes() {
        let run = GuardRun::start(Arc::new(RecordingRedirect::default()), None);
        run.wait_ticks(3);
        assert!(!run.claim_reads().is_empty());
        assert_eq!(run.users_read(), 0);
    }

    fn fed_run(safety: Duration) -> GuardRun {
        GuardRun::start(
            Arc::new(RecordingRedirect {
                asks_user_suffixes: true,
                ..Default::default()
            }),
            Some(safety),
        )
    }

    /// The point of the feed: a machine where nothing changes costs the guard
    /// no adapter enumeration, no registry walk and no settings read.
    #[test]
    fn quiet_ticks_read_nothing() {
        let run = fed_run(Duration::from_secs(3600));
        run.wait_ticks(20);
        assert!(
            run.claim_reads().is_empty(),
            "no claims read on a quiet tick"
        );
        assert_eq!(run.users_read(), 0, "no settings read on a quiet tick");
        assert_eq!(run.calls("short_names"), 0);
        assert_eq!(run.calls("exempt"), 0, "nothing changed, nothing written");
    }

    #[test]
    fn a_raised_feed_costs_exactly_one_read() {
        let run = fed_run(Duration::from_secs(3600));
        run.wait_ticks(3);
        run.raised.store(true, Ordering::SeqCst);
        assert!(
            run.wait_until(|r| !r.claim_reads().is_empty()),
            "the event was read"
        );
        run.wait_ticks(10);
        assert_eq!(run.claim_reads().len(), 1);
        assert_eq!(run.users_read(), 1);
        assert_eq!(run.calls("short_names"), 1);
        assert_eq!(
            *run.redirect.exempted.lock().expect("exempted"),
            vec![vec!["branch.corp.example".to_string()]],
            "what the read found was applied"
        );
    }

    /// A link coming up raises the feed many times within a moment.
    #[test]
    fn a_burst_of_events_is_read_once() {
        let run = fed_run(Duration::from_secs(3600));
        run.wait_ticks(3);
        for _ in 0..5 {
            run.raised.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(run.wait_until(|r| !r.claim_reads().is_empty()));
        run.wait_ticks(10);
        assert_eq!(run.claim_reads().len(), 1);
    }

    /// With no event at all the claims are still read once per safety
    /// interval, never sooner.
    #[test]
    fn the_safety_interval_reads_once_per_interval() {
        let safety = Duration::from_millis(300);
        let started = std::time::Instant::now();
        let mut run = fed_run(safety);
        assert!(
            run.wait_until(|r| r.claim_reads().len() >= 2),
            "two intervals passed"
        );
        run.stop();
        let reads = run.claim_reads();
        assert!(
            reads[0] - started >= safety,
            "not before the first interval"
        );
        for pair in reads.windows(2) {
            // The interval runs from just before the previous read.
            assert!(pair[1] - pair[0] >= safety - Duration::from_millis(10));
        }
        assert_eq!(run.users_read(), reads.len());
    }

    /// A failed search-list write is retried on the next tick from what was
    /// read, without reading the claims again.
    #[test]
    fn a_failing_short_name_upkeep_is_retried_without_a_new_read() {
        let run = GuardRun::start(
            Arc::new(RecordingRedirect {
                short_names_fail: std::sync::atomic::AtomicUsize::new(2),
                ..Default::default()
            }),
            Some(Duration::from_secs(3600)),
        );
        run.raised.store(true, Ordering::SeqCst);
        assert!(
            run.wait_until(|r| r.calls("short_names") >= 3),
            "retried until it held"
        );
        run.wait_ticks(5);
        assert_eq!(run.calls("short_names"), 3, "no retry once it held");
        assert_eq!(run.claim_reads().len(), 1);
    }

    /// The trait's own default is what every Linux mechanism inherits.
    #[test]
    fn the_default_short_name_upkeep_asks_for_nothing() {
        struct Bare;
        impl SystemDnsRedirectPort for Bare {
            fn redirect_to(&self, listener: SocketAddr) -> Result<RedirectHandle, PlatformError> {
                Ok(RedirectHandle {
                    marker: String::new(),
                    listener,
                })
            }
            fn restore(&self, _handle: &RedirectHandle) -> Result<(), PlatformError> {
                Ok(())
            }
            fn verify(&self, _handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
                Ok(RedirectState::Active)
            }
        }
        let asked = AtomicBool::new(false);
        Bare.keep_short_names(&[exemption("branch.corp.example")], &|| {
            asked.store(true, Ordering::SeqCst);
            Vec::new()
        })
        .expect("default");
        assert!(!asked.load(Ordering::SeqCst));
    }

    /// One source feeds both: the namespaces we step out of are the ones a
    /// short name is completed with. Wired separately, the listener's half was
    /// never wired at all.
    #[test]
    fn the_listener_completes_short_names_with_the_claimed_namespaces() {
        let redirect = Arc::new(RecordingRedirect::default());
        let bare =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap());
        assert!(!bare.listener.completes_short_names());
        let wired =
            bare.with_namespace_exemptions(Arc::new(|| vec![exemption("branch.corp.example")]));
        assert!(wired.listener.completes_short_names());
    }

    /// The arm reads the claims before the listener serves its first query,
    /// so a short name never waits for the first guard tick.
    #[test]
    fn the_arm_publishes_the_claims_for_the_listener() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            flip_stop: Some(Arc::clone(&stop)),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect, "127.0.0.1:0".parse().expect("addr"))
                .with_namespace_exemptions(Arc::new(|| vec![exemption("branch.corp.example")]));
        assert!(service.claims.published.current().is_empty());
        assert_eq!(service.run(&stop), DnsResolverRunOutcome::ServedAndRestored);
        assert_eq!(
            &*service.claims.published.current(),
            &[exemption("branch.corp.example")]
        );
    }

    /// Knows `scanner` under two namespaces with a different address each, so
    /// an answer tells which claims completed it.
    fn two_namespace_resolver() -> u16 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("resolver socket");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let q = &buf[..n];
                let Some(name) = crate::dns_wire::parse_question(q).map(|p| p.qname) else {
                    continue;
                };
                let host = match name.trim_end_matches('.') {
                    "scanner.old.corp.example" => 41,
                    "scanner.new.corp.example" => 42,
                    _ => continue,
                };
                let address = std::net::Ipv4Addr::new(192, 0, 2, host);
                if let Some(reply) = crate::dns_wire::build_a_response(q, &[address], 60) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        port
    }

    /// A single-label answer costs no enumeration: the listener reads what
    /// the guard tick published, and the next tick's claims are what the
    /// next query completes with.
    #[test]
    fn a_short_name_answer_reads_the_claims_the_guard_published() {
        use crate::dns_wire::{parse_address_response, AddressResponseOutcome, QTYPE_A};
        use std::sync::atomic::AtomicUsize;

        let reads = Arc::new(AtomicUsize::new(0));
        let namespace = Arc::new(Mutex::new("old.corp.example"));
        let recheck: NamespaceRecheck = Arc::new(AtomicBool::new(false));
        let claims = NamespaceClaims {
            source: Some({
                let reads = Arc::clone(&reads);
                let namespace = Arc::clone(&namespace);
                Arc::new(move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                    vec![DnsNamespaceExemption {
                        suffix: namespace.lock().expect("lock").to_string(),
                        servers: vec![std::net::Ipv4Addr::LOCALHOST],
                    }]
                })
            }),
            published: ClaimsSnapshot::default(),
            held: Arc::new(Mutex::new(HeldClaims::releasing_after(Duration::ZERO))),
            feed: Some(ChangeFeed {
                raised: Arc::clone(&recheck),
                safety_interval: Duration::from_secs(3600),
            }),
        };
        let listener = listener()
            .with_claimed_namespaces(claims.published.clone())
            .with_resolver_port(two_namespace_resolver());
        let query = crate::dns_wire::build_address_query(0x2a2a, "scanner", QTYPE_A).expect("q");
        let answer = || {
            let reply =
                listener.complete_single_label(&query, "scanner", Duration::from_secs(2))?;
            match parse_address_response(0x2a2a, "scanner", QTYPE_A, &reply) {
                AddressResponseOutcome::Answers { addresses, .. } => addresses.first().copied(),
                _ => None,
            }
        };
        let published_under = |suffix: &str| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if claims
                    .published
                    .current()
                    .iter()
                    .any(|c| c.suffix == suffix)
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        };

        // Nothing published yet: completes nothing, as with no source wired.
        for _ in 0..10 {
            assert_eq!(answer(), None);
        }
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        let stop = Arc::new(AtomicBool::new(false));
        let guard = std::thread::spawn({
            let redirect: Arc<dyn SystemDnsRedirectPort> = Arc::new(RecordingRedirect::default());
            let stop = Arc::clone(&stop);
            let claims = claims.clone();
            move || {
                DnsResolverService::guard(
                    redirect,
                    RedirectHandle {
                        marker: "test".to_string(),
                        listener: "127.0.0.1:0".parse().expect("addr"),
                    },
                    Duration::from_secs(3600),
                    stop,
                    claims,
                    Vec::new(),
                    ShortNameUpkeep::default(),
                    None,
                    GuardLinks::default(),
                );
            }
        });

        recheck.store(true, Ordering::SeqCst);
        assert!(published_under("old.corp.example"));
        for _ in 0..10 {
            assert_eq!(answer(), Some("192.0.2.41".parse().expect("ip")));
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "one read per tick, none per query"
        );

        *namespace.lock().expect("lock") = "new.corp.example";
        recheck.store(true, Ordering::SeqCst);
        assert!(published_under("new.corp.example"));
        assert_eq!(answer(), Some("192.0.2.42".parse().expect("ip")));
        assert_eq!(reads.load(Ordering::SeqCst), 2);

        stop.store(true, Ordering::SeqCst);
        let _ = guard.join();
    }

    /// A link that appears between guard ticks claims its namespace at once.
    ///
    /// Without the wake the names inside it resolve through us for up to a
    /// guard interval, and the client then caches that answer for the negative
    /// TTL on top — a corporate host stays unreachable long after its VPN was
    /// ready.
    #[test]
    fn a_link_that_appears_between_ticks_is_honoured_at_once() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        let recheck: NamespaceRecheck = Arc::new(AtomicBool::new(false));
        let claimed = Arc::new(AtomicBool::new(false));

        let source: DnsNamespaceExemptionsFn = {
            let claimed = Arc::clone(&claimed);
            Arc::new(move || {
                if claimed.load(Ordering::SeqCst) {
                    vec![exemption("branch.corp.example")]
                } else {
                    Vec::new()
                }
            })
        };

        let mut applied = Vec::new();
        // A guard interval far longer than the test: only the wake can end it.
        let guard = std::thread::spawn({
            let redirect: Arc<dyn SystemDnsRedirectPort> = redirect.clone();
            let stop = Arc::clone(&stop);
            let raised = Arc::clone(&recheck);
            move || {
                DnsResolverService::guard(
                    redirect,
                    RedirectHandle {
                        marker: "test".to_string(),
                        listener: "127.0.0.1:0".parse().expect("addr"),
                    },
                    Duration::from_secs(3600),
                    stop,
                    NamespaceClaims {
                        source: Some(source),
                        published: ClaimsSnapshot::default(),
                        held: Arc::new(Mutex::new(HeldClaims::releasing_after(Duration::ZERO))),
                        feed: Some(ChangeFeed {
                            raised,
                            safety_interval: Duration::from_secs(3600),
                        }),
                    },
                    std::mem::take(&mut applied),
                    ShortNameUpkeep::default(),
                    None,
                    GuardLinks::default(),
                );
            }
        });

        claimed.store(true, Ordering::SeqCst);
        recheck.store(true, Ordering::SeqCst);

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if !redirect.exempted.lock().expect("lock").is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::SeqCst);
        let _ = guard.join();

        assert_eq!(
            redirect.exempted.lock().expect("lock").clone(),
            vec![vec!["branch.corp.example".to_string()]],
            "the wake must not wait out the guard interval"
        );
    }

    /// Every change of the exempted set flushes the OS cache, and only a change
    /// does. A corporate name asked through us before its namespace was handed
    /// back would otherwise keep our "no such name" for the upstream's negative
    /// TTL — up to fifteen minutes on Windows.
    #[test]
    fn each_change_of_the_exempted_set_flushes_the_cache_and_a_quiet_read_does_not() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        let recheck: NamespaceRecheck = Arc::new(AtomicBool::new(false));
        let claimed = Arc::new(AtomicBool::new(false));
        let source: DnsNamespaceExemptionsFn = {
            let claimed = Arc::clone(&claimed);
            Arc::new(move || {
                if claimed.load(Ordering::SeqCst) {
                    vec![exemption("branch.corp.example")]
                } else {
                    Vec::new()
                }
            })
        };
        let guard = std::thread::spawn({
            let redirect: Arc<dyn SystemDnsRedirectPort> = redirect.clone();
            let stop = Arc::clone(&stop);
            let raised = Arc::clone(&recheck);
            move || {
                DnsResolverService::guard(
                    redirect,
                    RedirectHandle {
                        marker: "test".to_string(),
                        listener: "127.0.0.1:0".parse().expect("addr"),
                    },
                    Duration::from_secs(3600),
                    stop,
                    NamespaceClaims {
                        source: Some(source),
                        published: ClaimsSnapshot::default(),
                        held: Arc::new(Mutex::new(HeldClaims::releasing_after(Duration::ZERO))),
                        feed: Some(ChangeFeed {
                            raised,
                            safety_interval: Duration::from_secs(3600),
                        }),
                    },
                    Vec::new(),
                    ShortNameUpkeep::default(),
                    None,
                    GuardLinks::default(),
                );
            }
        });
        let count = |what: &str| {
            redirect
                .calls
                .lock()
                .expect("lock")
                .iter()
                .filter(|c| **c == what)
                .count()
        };
        let wait_for = |what: &str, n: usize| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline && count(what) < n {
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        claimed.store(true, Ordering::SeqCst);
        recheck.store(true, Ordering::SeqCst);
        wait_for("flush", 1);
        assert_eq!(
            (count("exempt"), count("flush")),
            (1, 1),
            "the namespace appeared"
        );

        // Raised with nothing changed: read, compared, nothing written.
        recheck.store(true, Ordering::SeqCst);
        wait_for("inspect", 2);
        assert_eq!((count("exempt"), count("flush")), (1, 1), "a quiet read");

        claimed.store(false, Ordering::SeqCst);
        recheck.store(true, Ordering::SeqCst);
        wait_for("flush", 2);
        stop.store(true, Ordering::SeqCst);
        let _ = guard.join();
        assert_eq!(
            (count("exempt"), count("flush")),
            (2, 2),
            "the namespace went away"
        );
        let calls = redirect.calls.lock().expect("lock").clone();
        let exempts: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == "exempt")
            .map(|(i, _)| i)
            .collect();
        for at in exempts {
            assert_eq!(
                calls.get(at + 1),
                Some(&"flush"),
                "a write is followed by its flush: {calls:?}"
            );
        }
    }

    /// Nothing claimed is the ordinary machine, and it must cost nothing: no
    /// call at all, so a table that needs no narrowing is never rewritten.
    #[test]
    fn a_machine_where_nothing_is_claimed_is_never_narrowed() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            flip_stop: Some(Arc::clone(&stop)),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap())
                .with_namespace_exemptions(Arc::new(Vec::new));

        assert_eq!(service.run(&stop), DnsResolverRunOutcome::ServedAndRestored);
        let calls = redirect.calls.lock().unwrap().clone();
        assert!(!calls.contains(&"exempt"), "{calls:?}");
    }

    /// Without a source wired every name is claimed, unfiltered — the control
    /// that keeps the two tests above honest about what the source is doing.
    #[test]
    fn an_unwired_source_claims_every_name_as_before() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            flip_stop: Some(Arc::clone(&stop)),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap());
        assert_eq!(service.run(&stop), DnsResolverRunOutcome::ServedAndRestored);
        assert!(redirect.exempted.lock().unwrap().is_empty());
    }

    #[test]
    fn binds_redirects_then_restores_in_order() {
        // `stop` starts false (a genuine arm), and the redirect fake flips it to
        // true the instant the redirect installs, so the serve loop exits on its
        // first poll — exercising the full install → serve → restore path.
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            flip_stop: Some(Arc::clone(&stop)),
            ..Default::default()
        });
        // Ephemeral loopback port — no privilege, no clash with a real :53.
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap());
        let outcome = service.run(&stop);
        assert_eq!(outcome, DnsResolverRunOutcome::ServedAndRestored);
        let calls = redirect.calls.lock().unwrap().clone();
        // redirect_to happens-before restore; the activation flush is between.
        let redirect_at = calls.iter().position(|c| *c == "redirect_to").unwrap();
        let restore_at = calls.iter().position(|c| *c == "restore").unwrap();
        assert!(
            redirect_at < restore_at,
            "redirect must precede restore: {calls:?}"
        );
        assert!(calls.contains(&"flush"), "cache must be flushed: {calls:?}");
    }

    #[test]
    fn cancel_during_bind_skips_redirect_entirely() {
        // `stop` already set before `run` reaches the redirect
        // (a mode set A racing a set B): the resolver must NOT touch system DNS.
        let redirect = Arc::new(RecordingRedirect::default());
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap());
        let stop = AtomicBool::new(true);
        let outcome = service.run(&stop);
        assert_eq!(outcome, DnsResolverRunOutcome::CancelledBeforeRedirect);
        let calls = redirect.calls.lock().unwrap().clone();
        assert!(
            calls.is_empty(),
            "a cancelled arm must never redirect, flush, or restore: {calls:?}"
        );
    }

    #[test]
    fn redirect_failure_calls_restore_as_a_backstop() {
        // `redirect_to` can fail after applying part of a multi-step change;
        // `run` must call `restore` as a backstop even though it holds no
        // handle from a successful `redirect_to`.
        struct FailRedirect {
            restore_calls: Mutex<u32>,
        }
        impl SystemDnsRedirectPort for FailRedirect {
            fn redirect_to(&self, _l: SocketAddr) -> Result<RedirectHandle, PlatformError> {
                Err(PlatformError::Transient {
                    operation: "test",
                    detail: "boom".to_string(),
                })
            }
            fn restore(&self, _h: &RedirectHandle) -> Result<(), PlatformError> {
                *self.restore_calls.lock().unwrap() += 1;
                Ok(())
            }
            fn verify(&self, _h: &RedirectHandle) -> Result<RedirectState, PlatformError> {
                Ok(RedirectState::Inactive)
            }
        }
        let redirect = Arc::new(FailRedirect {
            restore_calls: Mutex::new(0),
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap());
        // `stop` false so `run` reaches the (failing) redirect; a preset stop
        // would instead short-circuit as CancelledBeforeRedirect and never
        // exercise the redirect-failure path this test covers.
        let stop = AtomicBool::new(false);
        assert_eq!(service.run(&stop), DnsResolverRunOutcome::RedirectFailed);
        assert_eq!(
            *redirect.restore_calls.lock().unwrap(),
            1,
            "restore must run as a backstop after a failed redirect_to"
        );
        assert!(!stop.load(Ordering::SeqCst));
    }

    #[test]
    fn redirect_failure_survives_a_failing_restore_without_panicking() {
        // The backstop `restore` itself can fail (the same broken mechanism
        // that made `redirect_to` fail); `run` must still return cleanly
        // rather than propagate or ignore the double failure.
        struct DoubleFailRedirect;
        impl SystemDnsRedirectPort for DoubleFailRedirect {
            fn redirect_to(&self, _l: SocketAddr) -> Result<RedirectHandle, PlatformError> {
                Err(PlatformError::Transient {
                    operation: "test",
                    detail: "boom".to_string(),
                })
            }
            fn restore(&self, _h: &RedirectHandle) -> Result<(), PlatformError> {
                Err(PlatformError::Transient {
                    operation: "test",
                    detail: "restore also boom".to_string(),
                })
            }
            fn verify(&self, _h: &RedirectHandle) -> Result<RedirectState, PlatformError> {
                Ok(RedirectState::Inactive)
            }
        }
        let service = DnsResolverService::new(
            listener(),
            Arc::new(DoubleFailRedirect),
            "127.0.0.1:0".parse().unwrap(),
        );
        let stop = AtomicBool::new(false);
        assert_eq!(service.run(&stop), DnsResolverRunOutcome::RedirectFailed);
        assert_eq!(
            service.run_observed(&stop),
            DnsResolverRunReport {
                end: DnsResolverRunEnd::RedirectFailed,
                restore: DnsRestoreOutcome::PortRejected,
                earlier_restore_rejected: false,
            }
        );
    }

    // ── DnsResolverController (live re-arm) ───────────────────────────────────

    #[test]
    fn an_old_queued_resolver_request_cannot_overwrite_a_new_reactive_mode() {
        let controller = DnsResolverController::new();
        let factories = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        controller.set_factory(Arc::new({
            let factories = Arc::clone(&factories);
            move || {
                factories.fetch_add(1, Ordering::SeqCst);
                Err(ArmRefusal::Unavailable)
            }
        }));
        controller.lock().desired = true;
        let outcome = controller.apply_queued_with(|| {
            controller.apply_observed(EnforcementMode::Reactive);
        });
        assert_eq!(
            controller.desired_mode(),
            EnforcementMode::Reactive,
            "the delayed worker must respect the newer completed mode change"
        );
        assert_eq!(
            factories.load(Ordering::SeqCst),
            0,
            "the old request must not arm DNS"
        );
        assert_eq!(outcome, DnsResolverApplyObservation::Reactive(None));
    }

    #[test]
    fn a_delayed_sign_in_snapshot_cannot_override_a_newer_mode_request() {
        let controller = DnsResolverController::new();
        let factories = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        controller.set_factory(Arc::new({
            let factories = Arc::clone(&factories);
            move || {
                factories.fetch_add(1, Ordering::SeqCst);
                Err(ArmRefusal::Unavailable)
            }
        }));
        let initial = controller.mode_epoch();
        assert!(
            controller
                .apply_mode_snapshot(initial, EnforcementMode::Resolver)
                .is_some(),
            "a fresh persisted-mode read must still be applied"
        );
        let delayed_read = controller.mode_epoch();
        controller.apply_observed(EnforcementMode::Reactive);
        let before = factories.load(Ordering::SeqCst);
        let outcome = controller.apply_mode_snapshot(delayed_read, EnforcementMode::Resolver);
        assert!(
            outcome.is_none(),
            "a sign-in read from before the new request is stale"
        );
        assert_eq!(controller.desired_mode(), EnforcementMode::Reactive);
        assert_eq!(
            factories.load(Ordering::SeqCst),
            before,
            "no stale arm may be attempted"
        );
    }

    #[test]
    fn an_old_queued_reactive_request_cannot_stop_a_new_resolver() {
        let controller = DnsResolverController::new();
        let redirect = Arc::new(RecordingRedirect::default());
        controller.set_factory(Arc::new({
            let redirect = Arc::clone(&redirect);
            move || {
                Ok(DnsResolverService::new(
                    listener(),
                    redirect.clone(),
                    "127.0.0.1:0".parse().expect("loopback"),
                ))
            }
        }));
        let outcome = controller.apply_queued_with(|| {
            controller.start_observed();
        });
        let desired = controller.desired_mode();
        let running = controller.is_running();
        controller.shutdown();
        assert_eq!(
            desired,
            EnforcementMode::Resolver,
            "the delayed stop must not overwrite a newer start"
        );
        assert!(
            running,
            "the resolver selected by the newer request must survive"
        );
        assert!(matches!(
            outcome,
            DnsResolverApplyObservation::Resolver(DnsResolverStartObservation {
                action: DnsWatchdogAction::AlreadyRunning,
                instance_id: Some(_),
            })
        ));
    }

    #[test]
    fn controller_stop_reports_a_rejected_restore_for_the_started_instance() {
        let redirect = Arc::new(RecordingRedirect {
            fail_restore: true,
            ..RecordingRedirect::default()
        });
        let controller = DnsResolverController::new();
        controller.set_factory(Arc::new({
            let redirect = Arc::clone(&redirect);
            move || {
                Ok(DnsResolverService::new(
                    listener(),
                    redirect.clone(),
                    "127.0.0.1:0".parse().expect("loopback"),
                ))
            }
        }));
        let started = controller.start_observed();
        assert_eq!(
            started.action,
            DnsWatchdogAction::Arming(DnsArmOutcome::ThreadSpawned)
        );
        wait_for("the resolver to install its redirect", || {
            redirect.bound.lock().unwrap().is_some()
        });
        let completion = DnsResolverCompletion {
            instance_id: started.instance_id.expect("spawned instance"),
            report: DnsResolverRunReport {
                end: DnsResolverRunEnd::ServeStopped,
                restore: DnsRestoreOutcome::PortRejected,
                earlier_restore_rejected: false,
            },
        };
        assert_eq!(controller.stop_observed(), Some(completion));
        assert_eq!(controller.stop_observed(), None);
        assert_eq!(controller.last_completion(), Some(completion));
    }

    fn set_recovery_completion(controller: &DnsResolverController, restore: DnsRestoreOutcome) {
        let mut inner = controller.lock();
        inner.desired = false;
        inner.last_instance_id = 1;
        inner.last_completion = Some(DnsResolverCompletion {
            instance_id: 1,
            report: DnsResolverRunReport {
                end: DnsResolverRunEnd::ServeStopped,
                restore,
                earlier_restore_rejected: false,
            },
        });
    }

    #[test]
    fn recovery_card_does_not_reuse_an_old_instances_restore_failure() {
        use nrr_shared::application_recovery::{
            ApplicationRecoveryAction as Action, ApplicationRecoveryComponentOutcome as Component,
        };
        let controller = DnsResolverController::new();
        set_recovery_completion(&controller, DnsRestoreOutcome::PortRejected);
        controller.lock().last_instance_id = 2;
        let card = controller.application_recovery(|| Component::Unknown);
        assert_eq!(card.components.dns, Component::Unknown);
        assert_eq!(card.recovery_action, Action::None);
    }

    #[test]
    fn recovery_card_does_not_call_port_acceptance_verified_dns_recovery() {
        use nrr_shared::application_recovery::ApplicationRecoveryComponentOutcome as Component;
        let controller = DnsResolverController::new();
        set_recovery_completion(&controller, DnsRestoreOutcome::PortAccepted);
        let card = controller.application_recovery(|| Component::Unknown);
        assert_eq!(
            card.components.dns,
            Component::Unknown,
            "a port accepting restore is not a read-back of system DNS"
        );
    }

    #[test]
    fn recovery_card_discards_a_route_result_after_an_intervening_mode_request() {
        use nrr_shared::application_recovery::{
            ApplicationRecoveryAction as Action, ApplicationRecoveryComponentOutcome as Component,
            ApplicationRecoveryOutcome as Outcome,
        };
        let controller = DnsResolverController::new();
        let card = controller.application_recovery(|| {
            controller.apply_observed(EnforcementMode::Reactive);
            Component::Applied
        });
        assert_eq!(card.outcome, Outcome::Stale);
        assert_eq!(card.recovery_action, Action::None);
    }

    #[test]
    fn recovery_card_keeps_a_current_rejected_restore_actionable() {
        use nrr_shared::application_recovery::{
            ApplicationRecoveryAction as Action, ApplicationRecoveryComponentOutcome as Component,
            ApplicationRecoveryOutcome as Outcome,
        };
        let controller = DnsResolverController::new();
        set_recovery_completion(&controller, DnsRestoreOutcome::PortRejected);
        let card = controller.application_recovery(|| Component::Unknown);
        assert_eq!(card.outcome, Outcome::Incomplete);
        assert_eq!(card.recovery_action, Action::RestoreNetwork);
    }

    #[test]
    fn controller_reap_retains_the_bind_failure_for_its_instance() {
        let occupied = UdpSocket::bind("127.0.0.1:0").expect("occupy the listener");
        let addr = occupied.local_addr().expect("occupied address");
        let redirect = Arc::new(RecordingRedirect::default());
        let controller = DnsResolverController::new();
        controller.set_factory(Arc::new({
            let redirect = Arc::clone(&redirect);
            move || Ok(DnsResolverService::new(listener(), redirect.clone(), addr))
        }));
        let started = controller.start_observed();
        assert_eq!(
            started.action,
            DnsWatchdogAction::Arming(DnsArmOutcome::ThreadSpawned)
        );
        wait_for("the resolver to exit after its failed bind", || {
            !controller.is_running()
        });
        assert_eq!(
            controller.last_completion(),
            Some(DnsResolverCompletion {
                instance_id: started.instance_id.expect("spawned instance"),
                report: DnsResolverRunReport {
                    end: DnsResolverRunEnd::BindFailed,
                    restore: DnsRestoreOutcome::NotRequired,
                    earlier_restore_rejected: false,
                },
            })
        );
        assert!(redirect.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn controller_apply_is_noop_without_factory() {
        // No factory wired (e.g. deps missing) → apply must fail-open, never
        // pretend to be running.
        let controller = DnsResolverController::new();
        controller.apply(EnforcementMode::Resolver);
        assert!(!controller.is_running());
        controller.apply(EnforcementMode::Reactive);
        assert!(!controller.is_running());
    }

    #[test]
    fn controller_start_is_fail_open_when_factory_returns_none() {
        // A factory that refuses to arm (no upstream) leaves the resolver off.
        let controller = DnsResolverController::new();
        controller.set_factory(Arc::new(|| Err(ArmRefusal::Unavailable)));
        controller.apply(EnforcementMode::Resolver);
        assert!(!controller.is_running());
    }

    #[test]
    fn controller_start_then_stop_restores_and_is_idempotent() {
        let redirect = Arc::new(RecordingRedirect::default());
        let redirect_for_factory = Arc::clone(&redirect);
        let controller = DnsResolverController::new();
        // Ephemeral loopback port — no privilege, no clash with a real :53.
        controller.set_factory(Arc::new(move || {
            Ok(DnsResolverService::new(
                listener(),
                Arc::clone(&redirect_for_factory) as Arc<dyn SystemDnsRedirectPort>,
                "127.0.0.1:0".parse().unwrap(),
            ))
        }));

        assert!(!controller.is_running());
        controller.apply(EnforcementMode::Resolver);
        assert!(
            controller.is_running(),
            "Resolver mode must start the thread"
        );
        // Redundant re-apply of the same mode must NOT flap (idempotent).
        controller.apply(EnforcementMode::Resolver);
        assert!(controller.is_running());

        // Wait until the arm has actually installed the redirect before
        // switching back. A real mode switch happens after the resolver is up,
        // not within microseconds of the spawn; a stop that beats the redirect
        // legitimately cancels the arm, so racing the stop here would flakily
        // skip the redirect this test asserts.
        for _ in 0..200 {
            if redirect.calls.lock().unwrap().contains(&"redirect_to") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // Reactive stops + JOINS the thread → the redirect is restored.
        controller.apply(EnforcementMode::Reactive);
        assert!(
            !controller.is_running(),
            "Reactive mode must stop the thread"
        );
        controller.apply(EnforcementMode::Reactive); // idempotent no-op

        let calls = redirect.calls.lock().unwrap().clone();
        assert!(
            calls.contains(&"redirect_to"),
            "resolver must have redirected: {calls:?}"
        );
        assert!(
            calls.contains(&"restore"),
            "stop must restore system DNS: {calls:?}"
        );
    }

    #[test]
    fn controller_shutdown_latches_against_rearm() {
        // Regression: an IPC set(Resolver) racing service teardown must NOT be
        // able to re-arm the resolver after the terminal shutdown, or the fresh
        // NRPT redirect + :53 bind would outlive the process.
        let redirect = Arc::new(RecordingRedirect::default());
        let redirect_for_factory = Arc::clone(&redirect);
        let controller = DnsResolverController::new();
        controller.set_factory(Arc::new(move || {
            Ok(DnsResolverService::new(
                listener(),
                Arc::clone(&redirect_for_factory) as Arc<dyn SystemDnsRedirectPort>,
                "127.0.0.1:0".parse().unwrap(),
            ))
        }));
        controller.apply(EnforcementMode::Resolver);
        assert!(controller.is_running());

        // Terminal shutdown stops (restores DNS) AND latches against re-arm.
        controller.shutdown();
        assert!(!controller.is_running());
        // A racing set(Resolver) / start() after shutdown must be a no-op.
        controller.apply(EnforcementMode::Resolver);
        controller.start();
        assert!(
            !controller.is_running(),
            "shutdown must permanently latch against re-arm"
        );
    }

    /// An arm still probing the upstreams under the controller lock when the
    /// shutdown begins starts nothing once the probe returns: a teardown that
    /// gives up waiting for the lock leaves no redirect behind it.
    #[test]
    fn an_arm_still_probing_when_shutdown_begins_starts_nothing() {
        use tracing_subscriber::layer::SubscriberExt;
        let redirect = Arc::new(RecordingRedirect::default());
        let redirect_for_factory = Arc::clone(&redirect);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = Mutex::new(entered_tx);
        let release_rx = Mutex::new(release_rx);
        let controller = Arc::new(DnsResolverController::new());
        controller.set_factory(Arc::new(move || {
            let _ = entered_tx.lock().unwrap().send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            Ok(DnsResolverService::new(
                listener(),
                Arc::clone(&redirect_for_factory) as Arc<dyn SystemDnsRedirectPort>,
                "127.0.0.1:0".parse().unwrap(),
            ))
        }));
        let teardown = std::thread::spawn({
            let controller = Arc::clone(&controller);
            move || {
                entered_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("the arm is probing");
                let shutting = std::thread::spawn(move || controller.shutdown());
                std::thread::sleep(Duration::from_millis(200));
                release_tx.send(()).expect("release the probe");
                shutting.join().expect("shutdown");
            }
        });

        let dir = tempfile::TempDir::new().expect("temp dir");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        tracing::subscriber::with_default(subscriber, || controller.start());
        teardown.join().expect("teardown");

        let mut started = 0;
        for entry in std::fs::read_dir(dir.path()).expect("logs dir") {
            let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read");
            started += text
                .lines()
                .filter(|l| l.contains("diag.event.dns-resolver-thread-started"))
                .count();
        }
        assert_eq!(
            started, 0,
            "the arm finished after the shutdown began and started a resolver"
        );
        assert!(!controller.is_running());
        assert!(
            redirect.calls.lock().unwrap().is_empty(),
            "the system's DNS was never touched"
        );
    }

    #[test]
    fn watchdog_tick_rearms_a_dead_resolver_but_respects_shutdown() {
        // the Mode-B serve loop can exit unexpectedly (the
        // per-datagram 10054 fix covers the common case; this watchdog covers
        // anything else). `tick()` must re-arm a resolver that is DESIRED but not
        // running — yet must NEVER re-arm after a terminal shutdown.
        let redirect = Arc::new(RecordingRedirect::default());
        let redirect_for_factory = Arc::clone(&redirect);
        let controller = DnsResolverController::new();

        // Desire Resolver mode while arming is impossible (factory yields None):
        // `desired == true`, but nothing is running.
        controller.set_factory(Arc::new(|| Err(ArmRefusal::Unavailable)));
        controller.apply(EnforcementMode::Resolver);
        assert!(!controller.is_running(), "a None factory cannot arm");

        // A real factory is now available; the watchdog tick must re-arm.
        controller.set_factory(Arc::new(move || {
            Ok(DnsResolverService::new(
                listener(),
                Arc::clone(&redirect_for_factory) as Arc<dyn SystemDnsRedirectPort>,
                "127.0.0.1:0".parse().unwrap(),
            ))
        }));
        controller.tick();
        assert!(
            controller.is_running(),
            "watchdog must re-arm a desired-but-dead resolver"
        );

        // After terminal shutdown the watchdog must NOT resurrect it.
        controller.shutdown();
        assert!(!controller.is_running());
        controller.tick();
        assert!(
            !controller.is_running(),
            "watchdog must respect the shutdown latch"
        );
    }

    #[test]
    fn watchdog_leaves_an_unsigned_machine_to_the_sign_in_event() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let controller = DnsResolverController::new();
        controller.set_factory(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Err(ArmRefusal::AwaitingSignIn)
        }));
        controller.apply(EnforcementMode::Resolver);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        for _ in 0..(RESOLVER_RESTART_BACKOFF_TICKS * 3 + 3) {
            controller.tick();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "before sign-in the watchdog must not retry"
        );

        controller.start();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "sign-in arms again");
    }

    /// A controller refusing for "nobody signed in" whose probe answers
    /// `signed`, with the factory call count.
    fn waiting_for_sign_in(
        signed: &Arc<AtomicBool>,
    ) -> (DnsResolverController, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let controller = DnsResolverController::new();
        controller.set_factory(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Err(ArmRefusal::AwaitingSignIn)
        }));
        let probe = Arc::clone(signed);
        controller.set_sign_in_probe(Arc::new(move || probe.load(Ordering::SeqCst)));
        controller.apply(EnforcementMode::Resolver);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        (controller, calls)
    }

    /// A sign-in that lands before the event source is listening is never
    /// reported; the moment the source comes up asks once instead.
    #[test]
    fn a_sign_in_before_the_observer_listens_still_arms() {
        let signed = Arc::new(AtomicBool::new(false));
        let (controller, calls) = waiting_for_sign_in(&signed);
        controller.arm_if_signed_in();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "nobody yet: no arm");

        signed.store(true, Ordering::SeqCst);
        controller.arm_if_signed_in();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the missed sign-in armed nothing"
        );
    }

    /// With no sign-in event coming, the watchdog asks the probe: it retries
    /// once a user is there, and never before.
    #[test]
    fn without_a_sign_in_event_the_watchdog_arms_once_a_user_is_there() {
        let signed = Arc::new(AtomicBool::new(false));
        let (controller, calls) = waiting_for_sign_in(&signed);
        controller.tick();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "no polling unless asked");

        controller.poll_for_sign_in();
        for _ in 0..3 {
            controller.try_tick();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "armed with nobody signed in"
        );

        signed.store(true, Ordering::SeqCst);
        controller.try_tick();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "the watchdog never armed");
    }

    // ── Restore first, whatever the queue holds ──────────────────────────────

    struct AnyHost;
    impl RuleHostOracle for AnyHost {
        fn is_rule_host(&self, _hostname: &str) -> bool {
            true
        }
    }

    /// Takes `0` per answer: the shape of a slow upstream under a burst.
    struct SlowUpstream(Duration);
    impl UpstreamResolver for SlowUpstream {
        fn resolve_within(
            &self,
            _hostname: &str,
            _family: AddressFamily,
            _budget: Duration,
        ) -> Result<ResolvedAddresses, ResolveError> {
            std::thread::sleep(self.0);
            Ok(ResolvedAddresses {
                addresses: vec!["100.64.0.9".parse().expect("ip")],
                ttl_seconds: 60,
            })
        }
    }

    /// The budget only bounds a hang: a loaded guest stalls the guard thread
    /// for seconds, and a pass costs no more for it.
    fn wait_for(what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !condition() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A stop that arrives under a burst of slow queries restores the system's
    /// DNS at once; the queued datagrams are thrown away, not worked through.
    #[test]
    fn a_stop_under_a_burst_restores_dns_before_the_queue_is_drained() {
        let listener = DnsInterceptListener::new(
            Arc::new(AnyHost),
            Arc::new(SlowUpstream(Duration::from_millis(300))),
            Arc::new(NoopSink),
            Arc::new(OkReconciler),
            "127.0.0.1:5353".parse().expect("addr"),
            Duration::from_millis(150),
            Duration::from_millis(500),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        let service =
            DnsResolverService::new(listener, redirect.clone(), "127.0.0.1:0".parse().unwrap());
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        wait_for("the listener to bind", || {
            redirect.bound.lock().unwrap().is_some()
        });
        let addr = redirect.bound.lock().unwrap().expect("bound");
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        let query =
            crate::dns_wire::build_address_query(7, "slow.example", crate::dns_wire::QTYPE_A)
                .expect("query");
        // Far more than the workers clear in the time the stop is given.
        for _ in 0..200 {
            let _ = client.send_to(&query, addr);
        }
        std::thread::sleep(Duration::from_millis(100));
        let stopped_at = Instant::now();
        stop.store(true, Ordering::SeqCst);
        assert_eq!(
            run.join().expect("run"),
            DnsResolverRunOutcome::ServedAndRestored
        );
        let restored_at = redirect.restored_at.lock().unwrap().expect("restored");
        assert!(
            restored_at.duration_since(stopped_at) < Duration::from_secs(1),
            "the restore waited on the queue: {:?}",
            restored_at.duration_since(stopped_at)
        );
        assert!(
            stopped_at.elapsed() < Duration::from_secs(2),
            "the run drained the queue instead of discarding it: {:?}",
            stopped_at.elapsed()
        );
    }

    /// The restore is owed from the moment the redirect is installed, and a
    /// panic anywhere after that still pays it.
    #[test]
    fn a_panic_after_the_redirect_still_restores_through_the_drop_guard() {
        let redirect = Arc::new(RecordingRedirect::default());
        let latch = Arc::new(RedirectLatch::default());
        let evidence = RunEvidence::new();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = RestoreGuard {
                redirect: redirect.clone(),
                handle: RedirectHandle {
                    marker: "test".to_string(),
                    listener: "127.0.0.1:0".parse().expect("addr"),
                },
                latch: Arc::clone(&latch),
                outcome: Mutex::new(None),
                evidence: &evidence,
            };
            panic!("somewhere inside the serve loop");
        }));
        assert!(unwound.is_err());
        assert_eq!(
            redirect.calls.lock().unwrap().as_slice(),
            ["restore", "flush"]
        );
        assert!(
            latch.is_restored(),
            "and the guard thread may re-install nothing"
        );
    }

    #[test]
    fn observed_run_retains_the_drop_guard_result_after_a_panic() {
        let redirect = Arc::new(RecordingRedirect::default());
        let service = DnsResolverService::new(
            listener(),
            redirect.clone(),
            "127.0.0.1:0".parse().expect("loopback"),
        )
        .with_namespace_exemptions(Arc::new(|| panic!("namespace source panicked")));
        let report = service.run_observed(&AtomicBool::new(false));
        assert_eq!(
            report,
            DnsResolverRunReport {
                end: DnsResolverRunEnd::Panicked,
                restore: DnsRestoreOutcome::PortAccepted,
                earlier_restore_rejected: false,
            }
        );
        assert!(redirect.calls.lock().unwrap().contains(&"restore"));
    }

    #[test]
    fn a_panicking_restore_during_unwind_keeps_the_original_panic_and_reports_unknown() {
        struct PanickingRestore(std::sync::atomic::AtomicUsize);

        impl SystemDnsRedirectPort for PanickingRestore {
            fn redirect_to(&self, listener: SocketAddr) -> Result<RedirectHandle, PlatformError> {
                Ok(RedirectHandle {
                    marker: "test".to_owned(),
                    listener,
                })
            }

            fn restore(&self, _handle: &RedirectHandle) -> Result<(), PlatformError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                panic!("restore port panicked");
            }

            fn verify(&self, _handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
                Ok(RedirectState::Active)
            }
        }

        let redirect = Arc::new(PanickingRestore(std::sync::atomic::AtomicUsize::new(0)));
        let service = DnsResolverService::new(
            listener(),
            redirect.clone(),
            "127.0.0.1:0".parse().expect("loopback"),
        )
        .with_namespace_exemptions(Arc::new(|| panic!("namespace source panicked")));
        let stop = AtomicBool::new(false);
        let report = service.run_observed(&stop);
        assert_eq!(report.end, DnsResolverRunEnd::Panicked);
        assert_eq!(report.restore, DnsRestoreOutcome::Unknown);
        assert_eq!(redirect.0.load(Ordering::SeqCst), 1);

        let original =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| service.run(&stop)))
                .expect_err("legacy run must propagate the original panic");
        assert_eq!(
            original.downcast_ref::<&'static str>().copied(),
            Some("namespace source panicked")
        );
        assert_eq!(redirect.0.load(Ordering::SeqCst), 2);
    }

    // ── No upstream answers: hand DNS back until one does ────────────────────

    struct SwitchProbe(Mutex<bool>);
    impl crate::dns_upstream::UpstreamProbe for SwitchProbe {
        fn responds(&self, _server: SocketAddr) -> bool {
            *self.0.lock().unwrap()
        }
    }

    /// A resolver whose every upstream has stopped answering is worse than no
    /// resolver: the redirect is lifted while that lasts and put back, with
    /// its exemptions, once a server answers a probe again.
    #[test]
    fn a_pool_with_no_answering_upstream_lifts_the_redirect_until_one_answers() {
        let probe = Arc::new(SwitchProbe(Mutex::new(false)));
        let pool = Arc::new(crate::dns_upstream::UpstreamDnsPool::new(
            Arc::new(nrr_platform_api::dns::StaticDnsServers::new(vec![
                "192.0.2.53".parse().expect("ip"),
            ])),
            Arc::clone(&probe) as Arc<dyn crate::dns_upstream::UpstreamProbe>,
        ));
        assert_eq!(pool.refresh(), None, "nothing answers at arm time");
        assert!(pool.upstream_dark());
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        let service = DnsResolverService::new(
            listener().with_upstream_pool(pool),
            redirect.clone(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .with_guard_interval(Duration::from_millis(20))
        .with_lift_after_dark(Duration::from_millis(100))
        .with_namespace_exemptions(Arc::new(|| vec![exemption("branch.corp.example")]));
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        let count = |name: &str| {
            redirect
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| **c == name)
                .count()
        };
        wait_for("the redirect to be lifted", || count("restore") == 1);
        assert_eq!(count("redirect_to"), 1);
        *probe.0.lock().unwrap() = true;
        wait_for("the redirect to come back", || count("redirect_to") == 2);
        assert_eq!(
            count("exempt"),
            2,
            "the exemptions are written again beside the re-installed catch-all"
        );
        stop.store(true, Ordering::SeqCst);
        assert_eq!(
            run.join().expect("run"),
            DnsResolverRunOutcome::ServedAndRestored
        );
        let calls = redirect.calls.lock().unwrap().clone();
        let positions: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == "restore" || **c == "redirect_to")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            positions.len(),
            4,
            "install, lift, re-install, stop: {calls:?}"
        );
    }

    fn count_of(redirect: &RecordingRedirect, name: &str) -> usize {
        redirect
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| **c == name)
            .count()
    }

    #[test]
    fn a_dark_upstream_keeps_or_rearms_the_intercept_for_protected_dns() {
        let pool = Arc::new(crate::dns_upstream::UpstreamDnsPool::new(
            Arc::new(nrr_platform_api::dns::StaticDnsServers::new(vec![
                "192.0.2.53".parse().expect("ip"),
            ])),
            Arc::new(SwitchProbe(Mutex::new(false))),
        ));
        assert_eq!(pool.refresh(), None);
        assert!(pool.upstream_dark());
        let protected = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        let service = DnsResolverService::new(
            listener().with_upstream_pool(pool),
            redirect.clone(),
            "127.0.0.1:0".parse().expect("listener"),
        )
        .with_guard_interval(Duration::from_millis(20))
        .with_lift_after_dark(Duration::ZERO)
        .with_protected_dns({
            let protected = Arc::clone(&protected);
            Arc::new(move || protected.load(Ordering::SeqCst))
        });
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        wait_for("the guard's decision while dark", || {
            count_of(&redirect, "inspect") > 0 || count_of(&redirect, "restore") > 0
        });
        let restores_while_protected = count_of(&redirect, "restore");
        if restores_while_protected == 0 {
            protected.store(false, Ordering::SeqCst);
            wait_for("the unprotected redirect to be lifted", || {
                count_of(&redirect, "restore") == 1
            });
            protected.store(true, Ordering::SeqCst);
            wait_for("the protected redirect to return while still dark", || {
                count_of(&redirect, "redirect_to") == 2
            });
        }
        stop.store(true, Ordering::SeqCst);
        run.join().expect("run");
        assert_eq!(
            restores_while_protected, 0,
            "dark upstream opened a path around protected DNS"
        );
        assert_eq!(count_of(&redirect, "restore"), 2, "one lift and one stop");
    }

    /// A router that drops out for a moment and comes back: lifting the
    /// redirect and putting it back costs a rewrite and a cache flush each
    /// way, and every name the machine asked in between missed the rules.
    #[test]
    fn an_upstream_back_within_the_hold_keeps_the_redirect() {
        let probe = Arc::new(SwitchProbe(Mutex::new(false)));
        let pool = Arc::new(crate::dns_upstream::UpstreamDnsPool::new(
            Arc::new(nrr_platform_api::dns::StaticDnsServers::new(vec![
                "192.0.2.53".parse().expect("ip"),
            ])),
            Arc::clone(&probe) as Arc<dyn crate::dns_upstream::UpstreamProbe>,
        ));
        assert_eq!(pool.refresh(), None, "nothing answers at arm time");
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect::default());
        let service = DnsResolverService::new(
            listener().with_upstream_pool(pool),
            redirect.clone(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .with_guard_interval(Duration::from_millis(20))
        .with_lift_after_dark(Duration::from_millis(4500));
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        std::thread::sleep(Duration::from_millis(200));
        *probe.0.lock().unwrap() = true;
        std::thread::sleep(Duration::from_millis(5500));
        stop.store(true, Ordering::SeqCst);
        run.join().expect("run");
        let calls = redirect.calls.lock().unwrap().clone();
        assert_eq!(count_of(&redirect, "redirect_to"), 1, "{calls:?}");
        assert_eq!(
            count_of(&redirect, "restore"),
            1,
            "only the stop: {calls:?}"
        );
    }

    /// The OS sends names to the listener from the moment the redirect is
    /// written; the verdict on it costs a process. Asked before serving, it
    /// left every name unanswered for its length, and a stop waited on it.
    #[test]
    fn a_slow_verdict_holds_neither_the_answers_nor_the_stop() {
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            confirm_gate: Mutex::new(Some(gate)),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap());
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        // Only a serving loop sees the stop: asked before serving, the
        // verdict would hold the run until it is released.
        wait_for("the verdict to be asked", || {
            count_of(&redirect, "confirm") == 1
        });
        let stopped_at = Instant::now();
        stop.store(true, Ordering::SeqCst);
        run.join().expect("run");
        assert!(
            stopped_at.elapsed() < Duration::from_secs(2),
            "the stop waited on the verdict: {:?}",
            stopped_at.elapsed()
        );
        drop(release);
    }

    /// A redirect the OS accepted as written and then refused buys nothing:
    /// it is taken back while the listener serves, and tried again later.
    #[test]
    fn a_redirect_the_os_refuses_is_withdrawn_and_tried_again() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            refusals: std::sync::atomic::AtomicUsize::new(1),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap())
                .with_guard_interval(Duration::from_millis(20));
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        wait_for("the refused redirect to be withdrawn", || {
            count_of(&redirect, "restore") == 1
        });
        wait_for("the redirect to be tried again", || {
            count_of(&redirect, "redirect_to") == 2
        });
        wait_for("the second try to be confirmed", || {
            count_of(&redirect, "confirm") == 2
        });
        stop.store(true, Ordering::SeqCst);
        assert_eq!(
            run.join().expect("run"),
            DnsResolverRunOutcome::ServedAndRestored
        );
        assert_eq!(
            count_of(&redirect, "restore"),
            2,
            "withdrawn, then the stop"
        );
    }

    #[test]
    fn a_refused_effective_redirect_keeps_protected_dns_configured() {
        protected_redirect_recovers_without_withdrawal(1);
    }

    #[test]
    fn a_lost_effective_redirect_is_reapplied_even_when_configuration_is_intact() {
        protected_redirect_recovers_without_withdrawal(2);
    }

    #[test]
    fn a_failed_effective_redirect_reapply_is_retried_without_rewriting_after_success() {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            refusals: std::sync::atomic::AtomicUsize::new(usize::MAX),
            fail_first_reapply: true,
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap())
                .with_protected_dns(Arc::new(|| true))
                .with_guard_interval(Duration::from_millis(20));
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while (count_of(&redirect, "redirect_to") < 3 || count_of(&redirect, "confirm") < 4)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::SeqCst);
        assert_eq!(
            run.join().expect("run"),
            DnsResolverRunOutcome::ServedAndRestored
        );
        assert_eq!(
            count_of(&redirect, "redirect_to"),
            3,
            "one initial write, one failed reapply, then one successful reapply"
        );
        assert!(
            count_of(&redirect, "confirm") >= 4,
            "effective refusal continued"
        );
        assert_eq!(
            count_of(&redirect, "restore"),
            1,
            "only shutdown restores DNS"
        );
    }

    fn protected_redirect_recovers_without_withdrawal(effective_loss_on_check: usize) {
        let stop = Arc::new(AtomicBool::new(false));
        let redirect = Arc::new(RecordingRedirect {
            effective_loss_on_check: Some(effective_loss_on_check),
            ..Default::default()
        });
        let service =
            DnsResolverService::new(listener(), redirect.clone(), "127.0.0.1:0".parse().unwrap())
                .with_protected_dns(Arc::new(|| true))
                .with_guard_interval(Duration::from_millis(20));
        let run = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || service.run(&stop)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while count_of(&redirect, "redirect_to") < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let reapplied = count_of(&redirect, "redirect_to") == 2;
        let withdrawn = count_of(&redirect, "restore");
        stop.store(true, Ordering::SeqCst);
        assert_eq!(
            run.join().expect("run"),
            DnsResolverRunOutcome::ServedAndRestored
        );
        assert!(reapplied, "effective redirect loss did not trigger a retry");
        assert_eq!(withdrawn, 0, "retry removed the protected DNS redirect");
        assert_eq!(
            count_of(&redirect, "restore"),
            1,
            "normal shutdown must restore DNS"
        );
    }
}
