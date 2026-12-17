//! "Your additional route's external address is …" — the service side.
//!
//! # The problem this solves
//!
//! When the additional link comes up, the only question the user actually has
//! is *which address the outside world now sees*. Many link clients cannot
//! answer it themselves, so the user goes looking for a third-party "what is my
//! IP" page. The product already knows how to ask — one source-bound STUN
//! binding request per adapter — so it can simply say so, once, right after the
//! link connects.
//!
//! # Shape
//!
//! - **Detecting the connection** is not this module's job: it consumes a
//!   snapshot of the user's currently usable additional link (interface index,
//!   the adapter's own IPv4 and its description) produced by the route
//!   coordinator, which is the single place that decides what "usable" means,
//!   or where there is none by [`bound_secondary_link`].
//!   A change of identity — or an appearance after an absence — is a new
//!   incarnation of the link, i.e. a connection.
//! - **Deciding whether to speak** lives in `observe` and `on_probe_result`, both of which take
//!   `now: Instant` so the whole anti-spam policy is testable without sleeping.
//! - **Asking the network** happens on a detached thread, never on the caller's.
//! - **Whether to ask at all** is the user's: a per-user setting
//!   (`external_address_auto_check`), on by default as an owner's exception to
//!   "tunnel traffic is opt-in" — a couple of tiny requests per connect. A user
//!   who switched it off is never even resolved, so it costs them nothing.
//!
//! # Cost, and why the probe is detached
//!
//! The probe is a UDP round-trip with a hard budget of a few seconds. Running it
//! on the tick thread would park a supervised task for that long; joining it
//! anywhere on a pool thread is the mistake that once produced a wedged
//! datapath. So the tick spawns, forgets, and the worker reports back by calling
//! into the announcer itself. Steady state — a link that stays connected — costs
//! one map lookup per tick and nothing else: the probe runs once per
//! incarnation, not once per tick.
//!
//! # Anti-spam
//!
//! Every (re)connection is announced, including one that lands on the exit
//! address the user was told about last time: "the tunnel is up and this is
//! still what the world sees" is the confirmation the notice exists to give,
//! and withholding it read as the notice being broken. What is left is a floor
//! against flapping — at most one notice per [`ANNOUNCE_MIN_INTERVAL`] — plus
//! the settle requirement below.
//!
//! A link must have held one identity for [`LINK_SETTLE`] before it is probed,
//! so flaps shorter than that never cost a probe. The delay is short: a tunnel
//! client usually raises the adapter a beat before it installs the routes the
//! probe needs, and the answer to "not ready yet" is to ask again
//! ([`MAX_PROBE_ATTEMPTS`]), not to wait longer up front for everyone.
//!
//! A probe that comes back empty publishes nothing. "We could not tell you your
//! address" is a diagnostic (it is in the operational log), not a notification:
//! it asks the user to act on something they cannot act on.
//!
//! # Withdrawal
//!
//! An address describes one incarnation of the link. When that incarnation
//! ends — the link goes down, or comes back under another identity — the users
//! told about it hear that it no longer holds, so no client keeps showing the
//! exit of a tunnel that is gone. A reconnect inside the quiet period refills
//! the value without announcing it.
//!
//! A wake, or another network behind the same link, asks again without
//! withdrawing; only an exit that changed is announced.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nrr_shared::ipc_payloads::StatusUpdateEvent;

use crate::ipc_handlers::event_bus::EventBus;
use crate::power_resume::{process_sleeps, SleepLedger};

// ── Tunables ─────────────────────────────────────────────────────────────────

/// How long a link must hold one identity before it is probed, and how long
/// after an unanswered probe before the next attempt.
///
/// One tick's worth at the task's cadence. The user watches the tunnel come up
/// and expects the address with it, so this is deliberately near the floor; a
/// client that has not installed its routes yet is covered by the retry, not by
/// making everyone wait.
pub const LINK_SETTLE: Duration = Duration::from_secs(2);

/// Attempts per incarnation before the link is left alone. A path that cannot
/// answer after this many tries will not answer at all, and the notice is a
/// courtesy — it must not turn into a permanent poll.
pub const MAX_PROBE_ATTEMPTS: u8 = 6;

/// Floor between two notices for one user. Only guards against a flapping
/// tunnel: a reconnect is announced whether or not the address changed.
pub const ANNOUNCE_MIN_INTERVAL: Duration = Duration::from_secs(20);

/// Maximum principals tracked concurrently. Free is single-active-user, so in
/// practice this is one; the cap only stops fast-user-switching from growing the
/// map without bound. On overflow the least recently seen principal is dropped —
/// it is the one whose remembered address is most likely stale anyway.
const MAX_TRACKED_PRINCIPALS: usize = 8;

// ── Ports ────────────────────────────────────────────────────────────────────

/// Asks the network what address is seen behind `source`. `None` means the
/// question could not be answered — no route, a filtered path, a dead endpoint.
///
/// A closure over the platform probe rather than a direct call, so this module
/// stays free of transport concerns and the anti-spam policy is testable with a
/// probe that answers instantly.
pub type ExternalAddressProbeFn = Arc<dyn Fn(Ipv4Addr) -> Option<Ipv4Addr> + Send + Sync>;

/// The users the service is routing for right now.
pub type ServedSidsFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Did this user ask for the automatic check? Read on every tick, so switching
/// it takes effect without a restart.
pub type AutoCheckOptInFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// One user's currently usable additional link, `None` while there is none.
pub type SecondaryLinkOfFn = Arc<dyn Fn(&str) -> Option<SecondaryLink> + Send + Sync>;

/// The result of filing an automatic external-address observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservedExitCommitOutcome {
    /// The observation was written to the interfaces cache.
    Committed,
    /// The link or the probe attempt has been replaced.
    Stale,
    /// The sink could not establish which live adapter should receive the observation.
    Unknown,
}

/// Permission to file this probe's result. The sink resolves the live adapter
/// before calling `commit`, which serializes the write with lifecycle changes.
pub struct ObservedExitCommit<'a> {
    link: &'a SecondaryLink,
    write_if_current: &'a (dyn Fn(&mut dyn FnMut()) -> ObservedExitCommitOutcome + 'a),
}

impl<'a> ObservedExitCommit<'a> {
    pub(crate) fn link(&self) -> &'a SecondaryLink {
        self.link
    }

    pub(crate) fn commit(self, mut write: impl FnMut()) -> ObservedExitCommitOutcome {
        (self.write_if_current)(&mut write)
    }

    #[cfg(test)]
    pub(crate) fn for_test(link: &'a SecondaryLink) -> Self {
        Self {
            link,
            write_if_current: &|write| {
                write();
                ObservedExitCommitOutcome::Committed
            },
        }
    }
}

/// Files an observed exit before the push that makes clients re-read.
pub type ObservedExitSinkFn =
    Arc<dyn Fn(ObservedExitCommit<'_>, Ipv4Addr) -> ObservedExitCommitOutcome + Send + Sync>;

/// A source-bound probe is meaningful only if one live snapshot identifies a
/// unique adapter, OS name and IPv4 source. This does not attest its route.
pub(crate) fn unambiguous_probe_adapter(
    adapters: &[nrr_platform_api::adapters::AdapterInfo],
    index: u32,
) -> Option<&nrr_platform_api::adapters::AdapterInfo> {
    if index == 0 {
        return None;
    }
    let mut by_index = adapters.iter().filter(|item| item.index == index);
    let adapter = by_index.next()?;
    if by_index.next().is_some() || !adapter.oper_status.is_up() || adapter.adapter_name.is_empty()
    {
        return None;
    }
    let source = adapter.ipv4_addresses.first()?;
    if adapters
        .iter()
        .filter(|item| item.adapter_name == adapter.adapter_name)
        .count()
        != 1
        || adapters
            .iter()
            .filter(|item| item.ipv4_addresses.contains(source))
            .count()
            != 1
    {
        return None;
    }
    Some(adapter)
}

// ── Values ───────────────────────────────────────────────────────────────────

/// One user's usable additional link, as the announcer needs to see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondaryLink {
    pub sid: String,
    pub interface_index: u32,
    /// The adapter's own IPv4 — what a probe socket binds to so the answer
    /// describes THIS link.
    pub source_ipv4: Ipv4Addr,
    /// Human-readable adapter description, carried into the notice.
    pub adapter_name: String,
    /// OS adapter identity observed with the index and source address.
    pub os_adapter_id: String,
    /// The link's own next hops: a different set under the same identity is
    /// a move to another network, whose exit may differ.
    pub gateways: Vec<Ipv4Addr>,
}

impl SecondaryLink {
    /// What makes this the *same observed* link as before. The description is
    /// display-only; the OS adapter id comes from the same adapter snapshot.
    /// Equal fields cannot prove that an unobserved recreate did not occur.
    fn identity(&self) -> (u32, Ipv4Addr, String) {
        (
            self.interface_index,
            self.source_ipv4,
            self.os_adapter_id.clone(),
        )
    }
}

/// Everything the periodic tick needs, assembled at the composition root.
///
/// One field on the runtime deps: the parts are useless apart, and pairing them
/// here means a profile that cannot build one cannot spawn the tick without it.
#[derive(Clone)]
pub struct ExternalAddressWiring {
    pub announcer: Arc<ExternalAddressAnnouncer>,
    pub served: ServedSidsFn,
    pub opted_in: AutoCheckOptInFn,
    pub link_of: SecondaryLinkOfFn,
}

impl ExternalAddressWiring {
    /// The links of the served users who asked for the check.
    pub fn watched_links(&self) -> Vec<SecondaryLink> {
        let mut links = Vec::new();
        for sid in (self.served)() {
            if !(self.opted_in)(&sid) {
                // Dropping out of the snapshot would read as the link going
                // down and withdraw an address that is still true.
                self.announcer.forget(&sid);
                continue;
            }
            links.extend((self.link_of)(&sid));
        }
        links
    }

    /// One tick of the task. A user who switched the check off drops out of
    /// the snapshot, so switching it back on while connected counts as a
    /// connection and is answered once.
    pub fn tick(&self) -> Vec<SecondaryLink> {
        self.tick_at(Instant::now())
    }

    fn tick_at(&self, now: Instant) -> Vec<SecondaryLink> {
        self.announcer.tick_at(&self.watched_links(), now)
    }
}

/// The setting as stored in the user's route policy; a user without a row has
/// the default (on). A row that cannot be read reads as off: the check is
/// never sent on a guess.
pub fn stored_opt_in(state_conn: Arc<Mutex<rusqlite::Connection>>) -> AutoCheckOptInFn {
    Arc::new(move |sid: &str| {
        let guard = state_conn.lock().unwrap_or_else(|p| p.into_inner());
        nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
            .load_for_sid(sid)
            .is_ok_and(|record| record.external_address_auto_check)
    })
}

/// `sid`'s additional link as `adapters` show it: the adapter its binding
/// names, up and holding an IPv4. For a platform without a route coordinator to
/// resolve it.
pub fn bound_secondary_link(
    sid: &str,
    adapters: &[nrr_platform_api::adapters::AdapterInfo],
    bound_name: &str,
) -> Option<SecondaryLink> {
    let adapter = crate::catch_all_exemptions::bound_adapter(adapters, Some(bound_name))?;
    if adapters
        .iter()
        .filter(|item| item.friendly_name == bound_name || item.adapter_name == bound_name)
        .count()
        != 1
    {
        return None;
    }
    let adapter = unambiguous_probe_adapter(adapters, adapter.index)?;
    let source_ipv4 = adapter.ipv4_addresses.first().copied()?;
    let name = if adapter.friendly_name.is_empty() {
        &adapter.description
    } else {
        &adapter.friendly_name
    };
    Some(SecondaryLink {
        sid: sid.to_string(),
        interface_index: adapter.index,
        source_ipv4,
        adapter_name: name.clone(),
        os_adapter_id: adapter.adapter_name.clone(),
        gateways: adapter.gateways.clone(),
    })
}

/// What completing a probe did, for logging and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnnounceOutcome {
    /// The event was published.
    Announced,
    /// The probe came back without an address — nothing is shown.
    NoAddress,
    /// The previous notice is still too recent — a flapping link.
    SuppressedTooSoon,
    /// A check after a wake or a move found the exit the user already holds.
    Unchanged,
    /// The user has no tracked link any more (unbound mid-probe).
    Stale,
    /// The address could not be assigned to a live adapter.
    Unknown,
}

// ── Announcer ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct PendingProbe {
    link: SecondaryLink,
    id: u64,
}

/// Per-principal bookkeeping. The announcement timestamp outlives the link on
/// purpose — it is the floor a flapping tunnel is measured against.
#[derive(Clone, Debug)]
struct LinkState {
    /// Identity of the link as of the last tick; `None` while it is absent.
    identity: Option<(u32, Ipv4Addr, String)>,
    /// When `identity` was first seen with its current value, or when the last
    /// unanswered probe came back — both gate the next attempt.
    since: Instant,
    /// A probe has already been started for this attempt.
    probed: bool,
    /// The only probe allowed to complete this attempt.
    in_flight: Option<u64>,
    /// Most recent accepted result; invalidated on a change of path.
    accepted_result: Option<u64>,
    /// Probes started for this incarnation, answered or not.
    attempts: u8,
    announced_at: Option<Instant>,
    /// Last tick that mentioned this principal — the eviction key.
    touched: Instant,
    /// The user holds an address for the current incarnation.
    told: bool,
    /// The address they hold.
    told_address: Option<Ipv4Addr>,
    /// The link's next hops, sorted, as last seen.
    path: Vec<Ipv4Addr>,
    /// The probe due confirms the held address rather than announcing one.
    recheck: bool,
}

impl LinkState {
    fn new(now: Instant) -> Self {
        Self {
            identity: None,
            since: now,
            probed: false,
            in_flight: None,
            accepted_result: None,
            attempts: 0,
            announced_at: None,
            touched: now,
            told: false,
            told_address: None,
            path: Vec::new(),
            recheck: false,
        }
    }

    /// The incarnation the user was told about has ended. `true` when they
    /// hold an address that must now be withdrawn.
    fn end_incarnation(&mut self) -> bool {
        self.in_flight = None;
        self.accepted_result = None;
        self.told_address = None;
        self.recheck = false;
        std::mem::take(&mut self.told)
    }

    /// Probe again after the settle window, attempts counted afresh.
    fn rearm(&mut self, now: Instant) {
        self.since = now;
        self.probed = false;
        self.attempts = 0;
    }
}

fn path_of(link: &SecondaryLink) -> Vec<Ipv4Addr> {
    let mut path = link.gateways.clone();
    path.sort_unstable();
    path.dedup();
    path
}

/// Turns "the additional link connected" into at most one tray notice carrying
/// the address the outside world sees behind it.
pub struct ExternalAddressAnnouncer {
    events: Option<Arc<EventBus>>,
    probe: ExternalAddressProbeFn,
    state: Mutex<HashMap<String, LinkState>>,
    // Independent of the per-principal state, which can disappear and return.
    next_probe_id: AtomicU64,
    /// Where wakes are counted: an exit learned before a sleep is checked
    /// again after it.
    sleeps: Arc<SleepLedger>,
    wakes_seen: AtomicU64,
    observed_sink: Option<ObservedExitSinkFn>,
}

impl ExternalAddressAnnouncer {
    pub fn new(events: Arc<EventBus>, probe: ExternalAddressProbeFn) -> Self {
        Self::with_events(Some(events), probe)
    }

    /// Announcer without a push channel: it still runs the whole decision path
    /// (and logs it) but nothing is delivered. Used by tests and by profiles
    /// where no event bus is wired.
    #[must_use]
    pub fn without_events(probe: ExternalAddressProbeFn) -> Self {
        Self::with_events(None, probe)
    }

    fn with_events(events: Option<Arc<EventBus>>, probe: ExternalAddressProbeFn) -> Self {
        let sleeps = process_sleeps();
        Self {
            events,
            probe,
            state: Mutex::new(HashMap::new()),
            next_probe_id: AtomicU64::new(1),
            wakes_seen: AtomicU64::new(sleeps.wakes()),
            sleeps,
            observed_sink: None,
        }
    }

    /// File every observed exit through `sink` as well, so the interfaces
    /// screens show it without the user's own check.
    #[must_use]
    pub fn with_observed_sink(mut self, sink: ObservedExitSinkFn) -> Self {
        self.observed_sink = Some(sink);
        self
    }

    /// Count wakes in `sleeps` instead of the process's own ledger.
    #[must_use]
    pub fn with_sleeps(mut self, sleeps: Arc<SleepLedger>) -> Self {
        self.wakes_seen = AtomicU64::new(sleeps.wakes());
        self.sleeps = sleeps;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, LinkState>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One tick: fold the current snapshot into the per-principal state and
    /// start a probe for every link that has just settled.
    ///
    /// Returns the links a probe was started for, so callers that want to drive
    /// the flow synchronously (tests) can. Production ignores it — the workers
    /// report back on their own.
    pub fn tick(self: &Arc<Self>, links: &[SecondaryLink]) -> Vec<SecondaryLink> {
        self.tick_at(links, Instant::now())
    }

    fn tick_at(self: &Arc<Self>, links: &[SecondaryLink], now: Instant) -> Vec<SecondaryLink> {
        let due = self.observe(links, now);
        due.into_iter()
            .map(|probe| {
                let link = probe.link.clone();
                self.spawn_probe(probe);
                link
            })
            .collect()
    }

    /// The pure half of the tick: update the state machine and report which
    /// links are due a probe. No network, no threads, injected clock.
    fn observe(&self, links: &[SecondaryLink], now: Instant) -> Vec<PendingProbe> {
        let mut state = self.lock();
        let mut due = Vec::new();
        let mut withdrawn = Vec::new();
        let wakes = self.sleeps.wakes();
        let woke = self.wakes_seen.swap(wakes, Ordering::AcqRel) != wakes;

        for link in links {
            let entry = state
                .entry(link.sid.clone())
                .or_insert_with(|| LinkState::new(now));
            entry.touched = now;
            let identity = link.identity();
            let path = path_of(link);
            if entry.identity.as_ref() != Some(&identity) {
                // A new incarnation: a fresh connection, a re-IP, or a move to
                // a different adapter. The announcement time survives — it is
                // the floor a flapping tunnel is measured against.
                if entry.end_incarnation() {
                    withdrawn.push(link.sid.clone());
                }
                entry.identity = Some(identity);
                entry.path = path;
                entry.rearm(now);
                continue;
            }
            // Same link, but a sleep or another network behind it: the exit
            // the user holds may no longer be theirs. Not a reconnection, so
            // nothing is withdrawn while it is asked again.
            if woke || entry.path != path {
                entry.path = path;
                entry.recheck = entry.told;
                entry.accepted_result = None;
                // The old answer describes a path that may no longer exist.
                entry.in_flight = None;
                entry.rearm(now);
            }
            if entry.probed || entry.in_flight.is_some() || entry.attempts >= MAX_PROBE_ATTEMPTS {
                continue;
            }
            if now.saturating_duration_since(entry.since) < LINK_SETTLE {
                continue;
            }
            let Ok(id) =
                self.next_probe_id
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            else {
                continue;
            };
            entry.probed = true;
            entry.in_flight = Some(id);
            entry.attempts = entry.attempts.saturating_add(1);
            due.push(PendingProbe {
                link: link.clone(),
                id,
            });
        }

        // Principals whose link is gone: forget the identity so its return
        // counts as a connection, and keep everything else.
        for (sid, entry) in state.iter_mut() {
            if links.iter().any(|link| &link.sid == sid) {
                continue;
            }
            if entry.end_incarnation() {
                withdrawn.push(sid.clone());
            }
            entry.identity = None;
            entry.probed = false;
            entry.attempts = 0;
        }
        evict_overflow(&mut state);
        if let Some(bus) = self.events.as_ref() {
            for sid in &withdrawn {
                bus.enqueue_for(
                    sid.clone(),
                    StatusUpdateEvent::SecondaryExternalAddressCleared { sid: sid.clone() },
                );
            }
        }
        drop(state);
        for sid in &withdrawn {
            tracing::info!(
                target: "nrr::interfaces",
                msg_key = "secext-withdrawn",
                sid = %sid,
                "additional route went down or changed — its external address is no longer shown",
            );
        }
        if let Some(bus) = self.events.as_ref() {
            for sid in &withdrawn {
                bus.wake_for(sid);
            }
        }
        due
    }

    /// Stop tracking `sid` without telling them anything: they switched the
    /// check off, which ends nothing about the link itself.
    pub fn forget(&self, sid: &str) {
        self.lock().remove(sid);
    }

    /// Fold one probe answer into the state and publish if the anti-spam rules
    /// allow it.
    fn on_probe_result(
        &self,
        probe: &PendingProbe,
        observed: Option<Ipv4Addr>,
        now: Instant,
    ) -> AnnounceOutcome {
        let link = &probe.link;
        let mut state = self.lock();
        let Some(entry) = state.get_mut(&link.sid) else {
            return AnnounceOutcome::Stale;
        };
        // A reconnect can reuse the same interface index and source address.
        // Only the exact active attempt can consume the slot or report an exit.
        if entry.in_flight != Some(probe.id) {
            return AnnounceOutcome::Stale;
        }
        entry.in_flight = None;

        let Some(address) = observed else {
            // Usually "the client raised the adapter but has not installed its
            // routes yet", which the next attempt resolves. Re-arm rather than
            // give up: the settle gate doubles as the retry delay.
            let retry = entry.attempts < MAX_PROBE_ATTEMPTS;
            if retry {
                entry.probed = false;
                entry.since = now;
            }
            tracing::info!(
                target: "nrr::interfaces",
                msg_key = "secext-probe-no-address",
                sid = %link.sid,
                adapter = %link.adapter_name,
                attempt = entry.attempts,
                retry,
                "additional route connected but its external address could not be observed — nothing shown to the user",
            );
            return AnnounceOutcome::NoAddress;
        };
        entry.accepted_result = Some(probe.id);
        let unchanged = entry.recheck && entry.told_address == Some(address);
        let too_soon = entry
            .announced_at
            .is_some_and(|at| now.saturating_duration_since(at) < ANNOUNCE_MIN_INTERVAL);
        drop(state);

        match self.file_observed(probe, address) {
            ObservedExitCommitOutcome::Committed => {}
            rejection => {
                if let Some(entry) = self
                    .lock()
                    .get_mut(&link.sid)
                    .filter(|entry| entry.accepted_result == Some(probe.id))
                {
                    entry.accepted_result = None;
                    entry.probed = false;
                    entry.since = now;
                }
                return if rejection == ObservedExitCommitOutcome::Stale {
                    AnnounceOutcome::Stale
                } else {
                    AnnounceOutcome::Unknown
                };
            }
        }

        let mut state = self.lock();
        let Some(entry) = state
            .get_mut(&link.sid)
            .filter(|entry| entry.accepted_result == Some(probe.id))
        else {
            return AnnounceOutcome::Stale;
        };
        entry.recheck = false;
        if unchanged {
            return AnnounceOutcome::Unchanged;
        }
        entry.told = true;
        entry.told_address = Some(address);
        if !too_soon {
            entry.announced_at = Some(now);
        }
        if let Some(bus) = self.events.as_ref() {
            bus.enqueue_for(
                link.sid.clone(),
                StatusUpdateEvent::SecondaryExternalAddressObserved {
                    sid: link.sid.clone(),
                    adapter_name: link.adapter_name.clone(),
                    external_address: address.to_string(),
                    quiet: too_soon,
                },
            );
        }
        drop(state);
        if let Some(bus) = self.events.as_ref() {
            bus.wake_for(&link.sid);
        }

        if too_soon {
            // The previous address was withdrawn when the link went down, so
            // the value is still owed; only the announcement is held back.
            tracing::debug!(
                target: "nrr::interfaces",
                sid = %link.sid,
                "additional route changed its external address again within the quiet period — notice suppressed",
            );
            return AnnounceOutcome::SuppressedTooSoon;
        }

        tracing::info!(
            target: "nrr::interfaces",
            msg_key = "secext-observed",
            sid = %link.sid,
            adapter = %link.adapter_name,
            "external address of the additional route observed after it connected — telling the user",
        );
        AnnounceOutcome::Announced
    }

    fn file_observed(&self, probe: &PendingProbe, address: Ipv4Addr) -> ObservedExitCommitOutcome {
        let Some(sink) = self.observed_sink.as_ref() else {
            return ObservedExitCommitOutcome::Unknown;
        };
        // Adapter enumeration runs outside this lock. The write itself must
        // stay serialized with disconnect, reconnect, wake and path changes.
        let write_if_current = |write: &mut dyn FnMut()| {
            let state = self.lock();
            if state
                .get(&probe.link.sid)
                .is_none_or(|entry| entry.accepted_result != Some(probe.id))
            {
                return ObservedExitCommitOutcome::Stale;
            }
            write();
            ObservedExitCommitOutcome::Committed
        };
        sink(
            ObservedExitCommit {
                link: &probe.link,
                write_if_current: &write_if_current,
            },
            address,
        )
    }

    /// Run one probe off the caller's thread and report back.
    ///
    /// Detached on purpose: the worker can sit in the OS resolver or a socket
    /// call for longer than any timeout set on the socket, and a supervised tick
    /// thread must never be the one waiting. Nothing joins it; if the service is
    /// stopping when it finishes, it simply takes a mutex and finds no state
    /// worth changing.
    fn spawn_probe(self: &Arc<Self>, probe: PendingProbe) {
        let announcer = Arc::clone(self);
        let sid = probe.link.sid.clone();
        let id = probe.id;
        let spawned = thread::Builder::new()
            .name("nrr-secondary-extip".to_string())
            .spawn(move || {
                let observed = (announcer.probe)(probe.link.source_ipv4);
                announcer.on_probe_result(&probe, observed, Instant::now());
            });
        if let Err(error) = spawned {
            // Could not start the worker: release the in-flight latch so the
            // next tick can retry rather than leaving the link silent forever.
            if let Some(entry) = self
                .lock()
                .get_mut(&sid)
                .filter(|entry| entry.in_flight == Some(id))
            {
                entry.in_flight = None;
                entry.probed = false;
            }
            tracing::debug!(
                target: "nrr::interfaces",
                error = %error,
                "external-address probe worker for the additional route not started",
            );
        }
    }
}

/// Drop the least recently seen principals once the map is over the cap.
fn evict_overflow(state: &mut HashMap<String, LinkState>) {
    while state.len() > MAX_TRACKED_PRINCIPALS {
        let victim = state
            .iter()
            .min_by_key(|(_, entry)| entry.touched)
            .map(|(sid, _)| sid.clone());
        match victim {
            Some(sid) => {
                state.remove(&sid);
            }
            None => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-test";

    fn link(index: u32, source: [u8; 4]) -> SecondaryLink {
        SecondaryLink {
            sid: SID.to_string(),
            interface_index: index,
            source_ipv4: Ipv4Addr::from(source),
            adapter_name: "Test VPN Adapter".to_string(),
            os_adapter_id: format!("test-{index}"),
            gateways: Vec::new(),
        }
    }

    /// Wakes other tests record into the process's ledger stay out of these.
    fn announcer() -> ExternalAddressAnnouncer {
        test_announcer(ExternalAddressAnnouncer::without_events(Arc::new(|_| None)))
    }

    fn test_announcer(a: ExternalAddressAnnouncer) -> ExternalAddressAnnouncer {
        a.with_sleeps(Arc::default())
            .with_observed_sink(Arc::new(|commit, _| commit.commit(|| {})))
    }

    fn addr(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(203, 0, 113, last)
    }

    fn start_probe(
        a: &ExternalAddressAnnouncer,
        link: &SecondaryLink,
        at: Instant,
    ) -> PendingProbe {
        let [probe]: [PendingProbe; 1] = a
            .observe(std::slice::from_ref(link), at)
            .try_into()
            .expect("exactly one probe is due");
        assert_eq!(&probe.link, link);
        probe
    }

    fn reconnect(a: &ExternalAddressAnnouncer, link: &SecondaryLink, at: Instant) -> PendingProbe {
        let returned = at - LINK_SETTLE;
        a.observe(&[], returned);
        a.observe(std::slice::from_ref(link), returned);
        start_probe(a, link, at)
    }

    #[test]
    fn a_link_is_probed_only_after_it_settles() {
        let a = announcer();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        assert!(
            a.observe(std::slice::from_ref(&l), t0).is_empty(),
            "the tick that first sees the link must not probe it"
        );
        assert!(
            a.observe(
                std::slice::from_ref(&l),
                t0 + LINK_SETTLE - Duration::from_secs(1)
            )
            .is_empty(),
            "still inside the settle window"
        );
        start_probe(&a, &l, t0 + LINK_SETTLE);
        assert!(
            a.observe(&[l], t0 + LINK_SETTLE * 4).is_empty(),
            "one probe per incarnation, not one per tick"
        );
    }

    #[test]
    fn a_flap_shorter_than_the_settle_window_never_reaches_the_probe() {
        // The acceptance run saw the adapter drop and return twice within six
        // minutes. A cycle that completes inside the settle window must cost
        // nothing at all.
        let a = announcer();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        assert!(a.observe(std::slice::from_ref(&l), t0).is_empty());
        assert!(a.observe(&[], t0 + Duration::from_secs(5)).is_empty());
        assert!(a
            .observe(std::slice::from_ref(&l), t0 + Duration::from_secs(10))
            .is_empty());
        // The clock restarted with the reconnection, so the original settle
        // deadline proves nothing.
        assert!(a
            .observe(std::slice::from_ref(&l), t0 + LINK_SETTLE)
            .is_empty());
        start_probe(&a, &l, t0 + Duration::from_secs(10) + LINK_SETTLE);
    }

    #[test]
    fn a_reconnect_on_the_same_address_is_announced_again() {
        let a = announcer();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE),
            AnnounceOutcome::Announced
        );

        // …the tunnel drops and comes back past the quiet period, on the same
        // exit node. The user reconnected and is owed the confirmation: an
        // unchanged address is still the answer to "did it come up, and as
        // whom?".
        let later = t0 + ANNOUNCE_MIN_INTERVAL * 2;
        let probe = reconnect(&a, &l, later + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), later + LINK_SETTLE),
            AnnounceOutcome::Announced,
        );
    }

    #[test]
    fn an_unanswered_probe_is_retried_and_then_left_alone() {
        let a = announcer();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let mut at = t0;
        for _ in 0..MAX_PROBE_ATTEMPTS {
            at += LINK_SETTLE;
            let probe = start_probe(&a, &l, at);
            assert_eq!(
                a.on_probe_result(&probe, None, at),
                AnnounceOutcome::NoAddress
            );
        }
        // Spent: a path that never answered is not polled for the rest of this
        // incarnation.
        assert!(a
            .observe(std::slice::from_ref(&l), at + LINK_SETTLE * 4)
            .is_empty());
        // A reconnect is a new incarnation and starts the attempts over.
        let renewed = link(7, [10, 88, 1, 77]);
        a.observe(std::slice::from_ref(&renewed), at + LINK_SETTLE * 4);
        start_probe(&a, &renewed, at + LINK_SETTLE * 6);
    }

    #[test]
    fn a_new_address_inside_the_quiet_period_waits() {
        // A load-balanced pool hands out a different exit address on every
        // reconnect; without the floor, every flap would pop a window.
        let a = announcer();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE),
            AnnounceOutcome::Announced
        );

        let soon = t0 + ANNOUNCE_MIN_INTERVAL / 2;
        let probe = reconnect(&a, &l, soon);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(11)), soon),
            AnnounceOutcome::SuppressedTooSoon,
        );
        // Suppression does not move the time of the last announcement.
        let after = t0 + LINK_SETTLE + ANNOUNCE_MIN_INTERVAL + Duration::from_secs(1);
        let probe = reconnect(&a, &l, after);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(11)), after),
            AnnounceOutcome::Announced,
        );
    }

    #[test]
    fn a_probe_without_an_answer_shows_nothing_and_remembers_nothing() {
        let a = announcer();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, None, t0 + LINK_SETTLE),
            AnnounceOutcome::NoAddress
        );
        // Nothing was announced, so the very next answer — whatever it is — is
        // still news and is not held back by a floor that never started.
        let retry = t0 + LINK_SETTLE * 2;
        let probe = start_probe(&a, &l, retry);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), retry),
            AnnounceOutcome::Announced,
        );
    }

    #[test]
    fn a_re_ip_without_a_disconnect_counts_as_a_new_connection() {
        // The adapter never left, but the tunnel renewed its inner address:
        // the exit address may well have changed with it.
        let a = announcer();
        let t0 = Instant::now();
        let first = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&first), t0);
        let probe = start_probe(&a, &first, t0 + LINK_SETTLE);
        a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE);

        let renewed = link(7, [10, 88, 2, 9]);
        let t1 = t0 + LINK_SETTLE + Duration::from_secs(1);
        assert!(a.observe(std::slice::from_ref(&renewed), t1).is_empty());
        start_probe(&a, &renewed, t1 + LINK_SETTLE);
    }

    #[test]
    fn one_probe_per_incarnation_stays_in_the_air() {
        // The worker is detached, so the state machine — not a join — is what
        // keeps a settled link from being probed twice over.
        let a = announcer();
        let t0 = Instant::now();
        let only = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&only), t0);
        start_probe(&a, &only, t0 + LINK_SETTLE);
        assert!(
            a.observe(std::slice::from_ref(&only), t0 + LINK_SETTLE * 2)
                .is_empty(),
            "the probe of this incarnation has not reported yet"
        );
    }

    #[test]
    fn a_re_ip_while_a_probe_is_out_probes_anew_and_discards_the_old_answer() {
        // The old probe measured the exit of a connection that no longer
        // exists. Waiting for it left the live one unprobed, and folding its
        // answer in published the previous exit as the current one.
        let a = announcer();
        let t0 = Instant::now();
        let first = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&first), t0);
        let old_probe = start_probe(&a, &first, t0 + LINK_SETTLE);

        let renewed = link(7, [10, 88, 2, 9]);
        let t1 = t0 + LINK_SETTLE + Duration::from_secs(1);
        a.observe(std::slice::from_ref(&renewed), t1);
        let new_probe = start_probe(&a, &renewed, t1 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&old_probe, Some(addr(10)), t1 + LINK_SETTLE),
            AnnounceOutcome::Stale,
            "an answer about the previous connection is not the current address"
        );
        // And the live probe still owns its slot: its own answer lands.
        assert_eq!(
            a.on_probe_result(&new_probe, Some(addr(11)), t1 + LINK_SETTLE * 2),
            AnnounceOutcome::Announced
        );
    }

    #[test]
    fn a_probe_from_before_a_gateway_change_cannot_publish() {
        let a = announcer();
        let t0 = Instant::now();
        let old = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&old), t0);
        let pending = start_probe(&a, &old, t0 + LINK_SETTLE);
        let mut changed = old.clone();
        changed.gateways = vec![Ipv4Addr::new(10, 88, 1, 1)];
        let changed_at = t0 + LINK_SETTLE + Duration::from_secs(1);
        a.observe(std::slice::from_ref(&changed), changed_at);
        assert_eq!(
            a.on_probe_result(&pending, Some(addr(10)), changed_at),
            AnnounceOutcome::Stale
        );
        assert_eq!(
            a.observe(std::slice::from_ref(&changed), changed_at + LINK_SETTLE)
                .len(),
            1
        );
    }

    #[test]
    fn a_reused_index_and_source_with_a_different_os_identity_rejects_old_probe() {
        let a = announcer();
        let t0 = Instant::now();
        let original = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&original), t0);
        let old_probe = start_probe(&a, &original, t0 + LINK_SETTLE);
        let replacement = SecondaryLink {
            os_adapter_id: "replacement-interface".into(),
            ..original.clone()
        };
        let changed_at = t0 + LINK_SETTLE + Duration::from_secs(1);
        a.observe(std::slice::from_ref(&replacement), changed_at);
        assert_eq!(
            a.on_probe_result(&old_probe, Some(addr(10)), changed_at),
            AnnounceOutcome::Stale
        );
        assert_eq!(
            a.observe(std::slice::from_ref(&replacement), changed_at + LINK_SETTLE)
                .len(),
            1
        );
    }

    #[test]
    fn a_disconnected_probe_cannot_publish_after_the_same_link_reconnects() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let current = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&current), t0);
        let old_probe = start_probe(&a, &current, t0 + LINK_SETTLE);
        a.observe(&[], t0 + LINK_SETTLE + Duration::from_secs(1));
        let returned = t0 + LINK_SETTLE + Duration::from_secs(2);
        a.observe(std::slice::from_ref(&current), returned);
        assert_eq!(
            a.on_probe_result(&old_probe, Some(addr(10)), returned),
            AnnounceOutcome::Stale,
            "an answer from the disconnected incarnation must not be published"
        );
        let due = returned + LINK_SETTLE;
        let new_probe = start_probe(&a, &current, due);
        assert_ne!(old_probe.id, new_probe.id);
        assert_eq!(
            a.on_probe_result(&old_probe, None, due),
            AnnounceOutcome::Stale
        );
        assert_eq!(a.lock()[SID].in_flight, Some(new_probe.id));
        assert_eq!(bus.buffer_len(), 0, "the old answer published an event");
        assert_eq!(
            a.on_probe_result(&new_probe, Some(addr(11)), due),
            AnnounceOutcome::Announced
        );
        assert_eq!(a.lock()[SID].in_flight, None);
        assert_eq!(bus.buffer_len(), 1);
    }

    #[test]
    fn a_probe_answer_for_an_unknown_principal_is_dropped() {
        let a = announcer();
        let l = link(7, [10, 88, 1, 41]);
        let t0 = Instant::now();
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        a.forget(SID);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE),
            AnnounceOutcome::Stale
        );
    }

    #[test]
    fn tracked_principals_are_capped() {
        let a = announcer();
        let t0 = Instant::now();
        for n in 0..(MAX_TRACKED_PRINCIPALS as u32 + 4) {
            let l = SecondaryLink {
                sid: format!("S-1-5-21-{n}"),
                ..link(n + 1, [10, 88, 1, 41])
            };
            a.observe(&[l], t0 + Duration::from_secs(u64::from(n)));
        }
        assert_eq!(a.lock().len(), MAX_TRACKED_PRINCIPALS);
    }

    /// Announcer wired to a real bus, so what reaches the tray can be asserted
    /// rather than inferred from a return value.
    fn announcer_on_bus() -> (ExternalAddressAnnouncer, Arc<EventBus>) {
        let bus = Arc::new(EventBus::new());
        (
            test_announcer(ExternalAddressAnnouncer::new(
                Arc::clone(&bus),
                Arc::new(|_| None),
            )),
            bus,
        )
    }

    fn published(bus: &EventBus) -> Vec<StatusUpdateEvent> {
        let outcome = bus.subscribe_as("test".to_string(), Some(SID.to_string()), Some(0));
        bus.peek_pending_for(&outcome.subscription_id, 64)
            .into_iter()
            .map(|entry| entry.event)
            .collect()
    }

    #[test]
    fn a_probe_that_found_nothing_pushes_nothing() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, None, t0 + LINK_SETTLE),
            AnnounceOutcome::NoAddress
        );
        assert_eq!(
            bus.buffer_len(),
            0,
            "an unknown address is not a notification"
        );
    }

    #[test]
    fn only_the_first_of_a_flap_run_reaches_the_tray() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE);
        // Same exit node on the next cycle, then a different one while the
        // quiet period still holds — the shape of a tunnel flapping through a
        // load-balanced pool.
        let same = t0 + ANNOUNCE_MIN_INTERVAL / 4;
        let probe = reconnect(&a, &l, same);
        a.on_probe_result(&probe, Some(addr(10)), same);
        let different = t0 + ANNOUNCE_MIN_INTERVAL / 2;
        let probe = reconnect(&a, &l, different);
        a.on_probe_result(&probe, Some(addr(11)), different);

        let observed: Vec<(String, bool)> = published(&bus)
            .into_iter()
            .filter_map(|event| match event {
                StatusUpdateEvent::SecondaryExternalAddressObserved {
                    sid,
                    adapter_name,
                    external_address,
                    quiet,
                } => {
                    assert_eq!(sid, SID);
                    assert_eq!(adapter_name, "Test VPN Adapter");
                    Some((external_address, quiet))
                }
                StatusUpdateEvent::SecondaryExternalAddressCleared { sid } if sid == SID => None,
                other => panic!("unexpected event: {other:?}"),
            })
            .collect();
        assert_eq!(
            observed.iter().filter(|(_, quiet)| !quiet).count(),
            1,
            "one notice per quiet period, whatever the flapping"
        );
        assert_eq!(observed[0], ("203.0.113.10".to_string(), false));
        assert_eq!(withdrawals(&bus), 2);
        assert_eq!(
            observed.last(),
            Some(&("203.0.113.11".to_string(), true)),
            "the value the clients hold is still the current one"
        );
    }

    /// Every event `bus` holds for the test user that withdraws an address.
    fn withdrawals(bus: &EventBus) -> usize {
        published(bus)
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    StatusUpdateEvent::SecondaryExternalAddressCleared { sid } if sid == SID
                )
            })
            .count()
    }

    #[test]
    fn a_link_that_goes_down_withdraws_the_address_it_was_told() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE);
        a.observe(std::slice::from_ref(&l), t0 + LINK_SETTLE * 2);
        assert_eq!(withdrawals(&bus), 0, "the link is still up");

        a.observe(&[], t0 + LINK_SETTLE * 3);
        assert_eq!(withdrawals(&bus), 1, "the tunnel is gone, so is its exit");
        a.observe(&[], t0 + LINK_SETTLE * 4);
        assert_eq!(withdrawals(&bus), 1, "said once, not once per tick");
    }

    #[test]
    fn a_link_that_never_got_an_address_goes_down_silently() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        a.on_probe_result(&probe, None, t0 + LINK_SETTLE);
        a.observe(&[], t0 + LINK_SETTLE * 2);
        assert_eq!(
            bus.buffer_len(),
            0,
            "nothing was shown, nothing to take back"
        );
    }

    #[test]
    fn a_re_ip_withdraws_the_old_exit_until_the_new_one_is_known() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let first = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&first), t0);
        let probe = start_probe(&a, &first, t0 + LINK_SETTLE);
        a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE);

        let renewed = link(7, [10, 88, 2, 9]);
        a.observe(std::slice::from_ref(&renewed), t0 + LINK_SETTLE * 2);
        assert_eq!(withdrawals(&bus), 1);
    }

    #[test]
    fn a_quick_reconnect_refills_the_address_without_a_notice() {
        let (a, bus) = announcer_on_bus();
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE);
        let down = t0 + LINK_SETTLE * 2;
        let probe = reconnect(&a, &l, down + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), down + LINK_SETTLE),
            AnnounceOutcome::SuppressedTooSoon
        );
        match published(&bus).last() {
            Some(StatusUpdateEvent::SecondaryExternalAddressObserved {
                external_address,
                quiet,
                ..
            }) => {
                assert_eq!(external_address, "203.0.113.10");
                assert!(quiet, "inside the quiet period nothing is announced");
            }
            other => panic!("the address was not refilled: {other:?}"),
        }
        // The refilled value is withdrawn like any other.
        a.observe(&[], down + LINK_SETTLE * 2);
        assert_eq!(withdrawals(&bus), 2);
    }

    /// The interfaces screens re-read their rows when the push arrives, so an
    /// observed exit must already be filed there by then; an unanswered probe
    /// files nothing.
    #[test]
    fn disconnect_during_sink_does_not_publish_a_stale_address() {
        use std::sync::mpsc;
        let bus = Arc::new(EventBus::new());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let a = Arc::new(
            ExternalAddressAnnouncer::new(Arc::clone(&bus), Arc::new(|_| None))
                .with_sleeps(Arc::default())
                .with_observed_sink(Arc::new(move |commit, _| {
                    entered_tx.send(()).expect("notify");
                    release_rx.lock().expect("lock").recv().expect("release");
                    commit.commit(|| {})
                })),
        );
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        let worker_a = Arc::clone(&a);
        let worker = std::thread::spawn(move || {
            worker_a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("sink entered");
        a.observe(&[], t0 + LINK_SETTLE + Duration::from_secs(1));
        release_tx.send(()).expect("release sink");
        worker.join().expect("worker");
        assert!(
            published(&bus).iter().all(|event| !matches!(
                event,
                StatusUpdateEvent::SecondaryExternalAddressObserved { .. }
            )),
            "a disconnected probe must not publish the stale address"
        );
    }

    #[test]
    fn event_waker_can_reenter_state_after_publish_and_withdrawal() {
        use crate::ipc_handlers::event_bus::PushWaker;
        use std::sync::atomic::{AtomicBool, Ordering};
        let bus = Arc::new(EventBus::new());
        let a = Arc::new(test_announcer(ExternalAddressAnnouncer::new(
            Arc::clone(&bus),
            Arc::new(|_| None),
        )));
        let observed_locked = Arc::new(AtomicBool::new(false));
        let weak = Arc::downgrade(&a);
        let seen = Arc::clone(&observed_locked);
        let sub = bus.subscribe_as("reentry".into(), Some(SID.into()), None);
        bus.set_waker(
            &sub.subscription_id,
            PushWaker::new(move || {
                if let Some(a) = weak.upgrade() {
                    if a.state.try_lock().is_err() {
                        seen.store(true, Ordering::SeqCst);
                    }
                }
            }),
        );
        let now = Instant::now();
        let current = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&current), now);
        let pending = start_probe(&a, &current, now + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&pending, Some(addr(11)), now + LINK_SETTLE),
            AnnounceOutcome::Announced
        );
        a.observe(&[], now + LINK_SETTLE + Duration::from_secs(1));
        assert!(
            !observed_locked.load(Ordering::SeqCst),
            "event waker must run outside the state mutex"
        );
    }

    #[test]
    fn old_sink_finishing_after_reconnect_cannot_overwrite_the_new_event() {
        use std::sync::mpsc;
        let bus = Arc::new(EventBus::new());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let stored = Arc::new(Mutex::new(None));
        let sink_stored = Arc::clone(&stored);
        let a = Arc::new(
            ExternalAddressAnnouncer::new(Arc::clone(&bus), Arc::new(|_| None))
                .with_sleeps(Arc::default())
                .with_observed_sink(Arc::new(move |commit, address| {
                    if address == addr(10) {
                        entered_tx.send(()).expect("notify");
                        release_rx.lock().expect("lock").recv().expect("release");
                    }
                    commit.commit(|| *sink_stored.lock().expect("stored") = Some(address))
                })),
        );
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let old = start_probe(&a, &l, t0 + LINK_SETTLE);
        let worker_a = Arc::clone(&a);
        let worker = std::thread::spawn(move || {
            worker_a.on_probe_result(&old, Some(addr(10)), t0 + LINK_SETTLE)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("sink entered");
        let down = t0 + LINK_SETTLE + Duration::from_secs(1);
        a.observe(&[], down);
        a.observe(std::slice::from_ref(&l), down + Duration::from_secs(1));
        let next = start_probe(&a, &l, down + Duration::from_secs(1) + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(
                &next,
                Some(addr(11)),
                down + Duration::from_secs(1) + LINK_SETTLE
            ),
            AnnounceOutcome::Announced
        );
        release_tx.send(()).expect("release sink");
        assert_eq!(worker.join().expect("worker"), AnnounceOutcome::Stale);
        assert!(
            matches!(published(&bus).last(), Some(StatusUpdateEvent::SecondaryExternalAddressObserved { external_address, .. }) if external_address == "203.0.113.11")
        );
        assert_eq!(
            *stored.lock().expect("stored"),
            Some(addr(11)),
            "a late sink must not overwrite the new stored address"
        );
    }

    #[test]
    fn an_unavailable_adapter_snapshot_cannot_publish_an_observed_exit() {
        use crate::production_handlers_misc::MonitoredAdaptersSnapshotProvider;
        use nrr_platform_api::windows_api::MockWindowsApi;
        use nrr_platform_api::PlaceholderInterfaceRows;

        let rows = MonitoredAdaptersSnapshotProvider::new(
            Arc::new(MockWindowsApi::new()),
            Arc::new(PlaceholderInterfaceRows),
        );
        let bus = Arc::new(EventBus::new());
        let a = ExternalAddressAnnouncer::new(Arc::clone(&bus), Arc::new(|_| None))
            .with_sleeps(Arc::default())
            .with_observed_sink(Arc::new(move |commit, address| {
                rows.remember_observed_external(commit, address)
            }));
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE),
            AnnounceOutcome::Unknown
        );
        assert!(
            published(&bus).is_empty(),
            "the sink could not identify the adapter"
        );
    }

    #[test]
    fn an_observed_exit_is_filed_for_the_interfaces_screens_before_the_push() {
        let bus = Arc::new(EventBus::new());
        let filed: Arc<Mutex<Vec<(u32, Ipv4Addr, usize)>>> = Arc::default();
        let a = ExternalAddressAnnouncer::new(Arc::clone(&bus), Arc::new(|_| None))
            .with_sleeps(Arc::default())
            .with_observed_sink({
                let filed = Arc::clone(&filed);
                let bus = Arc::clone(&bus);
                Arc::new(move |commit, address| {
                    let index = commit.link().interface_index;
                    commit.commit(|| {
                        filed
                            .lock()
                            .expect("filed")
                            .push((index, address, bus.buffer_len()));
                    })
                })
            });
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        a.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&a, &l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, None, t0 + LINK_SETTLE),
            AnnounceOutcome::NoAddress
        );
        assert!(filed.lock().expect("filed").is_empty(), "nothing observed");

        let probe = start_probe(&a, &l, t0 + LINK_SETTLE * 2);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE * 2),
            AnnounceOutcome::Announced
        );
        assert_eq!(
            *filed.lock().expect("filed"),
            [(7, addr(10), 0)],
            "filed once, before anything was pushed"
        );
        assert_eq!(bus.buffer_len(), 1);

        // A quick reconnect refills the value quietly; the screens follow it.
        let down = t0 + LINK_SETTLE * 3;
        let probe = reconnect(&a, &l, down + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(11)), down + LINK_SETTLE),
            AnnounceOutcome::SuppressedTooSoon
        );
        assert_eq!(filed.lock().expect("filed").last(), Some(&(7, addr(11), 2)));
    }

    /// `l` settles and its exit `address` is announced at `t0 + LINK_SETTLE`.
    fn told(a: &ExternalAddressAnnouncer, l: &SecondaryLink, t0: Instant, address: Ipv4Addr) {
        a.observe(std::slice::from_ref(l), t0);
        let probe = start_probe(a, l, t0 + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(address), t0 + LINK_SETTLE),
            AnnounceOutcome::Announced
        );
    }

    /// The lid was closed overnight and the tunnel came back with the same
    /// adapter and inner address, possibly through another exit: the exit is
    /// asked again, and the user hears only of a change.
    #[test]
    fn a_wake_checks_the_exit_again_and_tells_only_a_change() {
        let sleeps = Arc::new(SleepLedger::default());
        let bus = Arc::new(EventBus::new());
        let a = test_announcer(ExternalAddressAnnouncer::new(
            Arc::clone(&bus),
            Arc::new(|_| None),
        ))
        .with_sleeps(Arc::clone(&sleeps));
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        told(&a, &l, t0, addr(10));

        let woke = t0 + ANNOUNCE_MIN_INTERVAL * 2;
        let wall = std::time::SystemTime::now();
        sleeps.record(wall, Duration::from_secs(8 * 3600));
        assert!(a.observe(std::slice::from_ref(&l), woke).is_empty());
        let probe = start_probe(&a, &l, woke + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(10)), woke + LINK_SETTLE),
            AnnounceOutcome::Unchanged
        );
        assert!(
            a.observe(std::slice::from_ref(&l), woke + LINK_SETTLE * 3)
                .is_empty(),
            "one check per wake"
        );
        assert_eq!(withdrawals(&bus), 0, "the address held through the sleep");

        let next = woke + ANNOUNCE_MIN_INTERVAL * 2;
        sleeps.record(
            wall + Duration::from_secs(24 * 3600),
            Duration::from_secs(3600),
        );
        a.observe(std::slice::from_ref(&l), next);
        let probe = start_probe(&a, &l, next + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(11)), next + LINK_SETTLE),
            AnnounceOutcome::Announced
        );
        let notices: Vec<String> = published(&bus)
            .into_iter()
            .filter_map(|event| match event {
                StatusUpdateEvent::SecondaryExternalAddressObserved {
                    external_address, ..
                } => Some(external_address),
                _ => None,
            })
            .collect();
        assert_eq!(notices, ["203.0.113.10", "203.0.113.11"]);
    }

    /// The additional link moved to another network and kept its adapter and
    /// address, as a Wi-Fi link handed the same lease often does: its exit is
    /// asked again.
    #[test]
    fn a_move_to_another_network_under_the_same_link_checks_the_exit_again() {
        let a = announcer();
        let t0 = Instant::now();
        let home = SecondaryLink {
            gateways: vec![Ipv4Addr::new(192, 168, 1, 1)],
            ..link(7, [192, 168, 1, 20])
        };
        told(&a, &home, t0, addr(10));
        assert!(
            a.observe(std::slice::from_ref(&home), t0 + LINK_SETTLE * 3)
                .is_empty(),
            "a link that stays put is not probed again"
        );

        let office = SecondaryLink {
            gateways: vec![Ipv4Addr::new(192, 168, 1, 254)],
            ..home.clone()
        };
        let moved = t0 + ANNOUNCE_MIN_INTERVAL * 2;
        assert!(a.observe(std::slice::from_ref(&office), moved).is_empty());
        let probe = start_probe(&a, &office, moved + LINK_SETTLE);
        assert_eq!(
            a.on_probe_result(&probe, Some(addr(12)), moved + LINK_SETTLE),
            AnnounceOutcome::Announced
        );
    }

    #[test]
    fn switching_the_check_off_withdraws_nothing() {
        use std::sync::atomic::Ordering;
        let rig = opt_in_rig(true);
        let bus = Arc::new(EventBus::new());
        let announcer = Arc::new(test_announcer(ExternalAddressAnnouncer::new(
            Arc::clone(&bus),
            Arc::new(|_| Some(addr(10))),
        )));
        let opted_in = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let wiring = ExternalAddressWiring {
            announcer: Arc::clone(&announcer),
            served: rig.wiring.served.clone(),
            opted_in: {
                let opted_in = Arc::clone(&opted_in);
                Arc::new(move |_sid: &str| opted_in.load(Ordering::SeqCst))
            },
            link_of: rig.wiring.link_of.clone(),
        };
        let t0 = Instant::now();
        let l = link(7, [10, 88, 1, 41]);
        announcer.observe(std::slice::from_ref(&l), t0);
        let probe = start_probe(&announcer, &l, t0 + LINK_SETTLE);
        announcer.on_probe_result(&probe, Some(addr(10)), t0 + LINK_SETTLE);

        opted_in.store(false, Ordering::SeqCst);
        wiring.tick_at(t0 + LINK_SETTLE * 2);
        wiring.tick_at(t0 + LINK_SETTLE * 3);
        assert_eq!(
            withdrawals(&bus),
            0,
            "the link is still up, its address still true"
        );
    }

    /// A wiring over one user whose link is up while `connected` holds, with a
    /// probe that answers at once and counts its calls.
    struct OptInRig {
        wiring: ExternalAddressWiring,
        probes: Arc<std::sync::atomic::AtomicUsize>,
        resolved: Arc<std::sync::atomic::AtomicUsize>,
        connected: Arc<std::sync::atomic::AtomicBool>,
    }

    fn opt_in_rig(opted_in: bool) -> OptInRig {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let probes = Arc::new(AtomicUsize::new(0));
        let resolved = Arc::new(AtomicUsize::new(0));
        let connected = Arc::new(AtomicBool::new(true));
        let counter = Arc::clone(&probes);
        let announcer = Arc::new(test_announcer(ExternalAddressAnnouncer::without_events(
            Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Some(addr(10))
            }),
        )));
        let link_of: SecondaryLinkOfFn = {
            let resolved = Arc::clone(&resolved);
            let connected = Arc::clone(&connected);
            Arc::new(move |_sid: &str| {
                resolved.fetch_add(1, Ordering::SeqCst);
                connected
                    .load(Ordering::SeqCst)
                    .then(|| link(7, [10, 88, 1, 41]))
            })
        };
        OptInRig {
            wiring: ExternalAddressWiring {
                announcer,
                served: Arc::new(|| vec![SID.to_string()]),
                opted_in: Arc::new(move |_sid: &str| opted_in),
                link_of,
            },
            probes,
            resolved,
            connected,
        }
    }

    /// The probe runs on its own thread; give it a moment to report.
    fn wait_for_probes(rig: &OptInRig, want: usize) -> usize {
        use std::sync::atomic::Ordering;
        let deadline = Instant::now() + Duration::from_secs(5);
        while rig.probes.load(Ordering::SeqCst) < want && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(20));
        rig.probes.load(Ordering::SeqCst)
    }

    #[test]
    fn without_the_opt_in_a_connect_sends_nothing() {
        use std::sync::atomic::Ordering;
        let rig = opt_in_rig(false);
        let t0 = Instant::now();
        for step in 0..6 {
            assert!(rig.wiring.tick_at(t0 + LINK_SETTLE * step).is_empty());
        }
        rig.connected.store(false, Ordering::SeqCst);
        rig.wiring.tick_at(t0 + LINK_SETTLE * 7);
        rig.connected.store(true, Ordering::SeqCst);
        rig.wiring.tick_at(t0 + LINK_SETTLE * 8);
        rig.wiring.tick_at(t0 + LINK_SETTLE * 10);
        // Nothing was due, so no worker was ever started to count.
        assert_eq!(
            rig.probes.load(Ordering::SeqCst),
            0,
            "no request leaves unasked"
        );
        assert_eq!(
            rig.resolved.load(Ordering::SeqCst),
            0,
            "a user who did not opt in is never even resolved"
        );
    }

    #[test]
    fn with_the_opt_in_each_connect_is_probed_once() {
        use std::sync::atomic::Ordering;
        let rig = opt_in_rig(true);
        let t0 = Instant::now();
        assert!(rig.wiring.tick_at(t0).is_empty(), "not settled yet");
        assert_eq!(rig.wiring.tick_at(t0 + LINK_SETTLE).len(), 1);
        assert_eq!(wait_for_probes(&rig, 1), 1);
        for step in 2..6 {
            assert!(rig.wiring.tick_at(t0 + LINK_SETTLE * step).is_empty());
        }
        assert_eq!(
            rig.probes.load(Ordering::SeqCst),
            1,
            "a link that stays up costs nothing"
        );

        rig.connected.store(false, Ordering::SeqCst);
        rig.wiring.tick_at(t0 + LINK_SETTLE * 6);
        rig.connected.store(true, Ordering::SeqCst);
        rig.wiring.tick_at(t0 + LINK_SETTLE * 7);
        assert_eq!(rig.wiring.tick_at(t0 + LINK_SETTLE * 8).len(), 1);
        assert_eq!(
            wait_for_probes(&rig, 2),
            2,
            "a reconnect is a new connection"
        );
    }

    #[test]
    fn the_stored_opt_in_is_on_until_the_user_switches_it_off() {
        use nrr_storage::repository::MigrationRunner;
        use nrr_storage::route_bindings::{
            BindingSource, RouteBindingsRepository, RoutePolicyRecord,
        };
        let runner = nrr_storage::SqliteMigrationRunner::for_state_db(
            rusqlite::Connection::open_in_memory().expect("in-memory state DB"),
        );
        runner.run_pending_migrations().expect("state migrations");
        let conn = Arc::new(Mutex::new(runner.into_connection()));
        let opted_in = stored_opt_in(Arc::clone(&conn));
        assert!(opted_in(SID), "a user with no policy row gets the check");

        let mut record = RoutePolicyRecord::empty(BindingSource::UserAssigned);
        {
            let guard = conn.lock().expect("lock");
            RouteBindingsRepository::new(&guard)
                .update_for_sid(SID, &record, 1)
                .expect("write");
        }
        assert!(opted_in(SID), "the default policy keeps it on");

        record.external_address_auto_check = false;
        {
            let guard = conn.lock().expect("lock");
            RouteBindingsRepository::new(&guard)
                .update_for_sid(SID, &record, 2)
                .expect("write");
        }
        assert!(!opted_in(SID), "the user switched it off");
        assert!(opted_in("S-1-5-21-someone-else"), "the choice is per user");
    }

    #[test]
    fn a_bound_link_with_an_ambiguous_interface_index_is_not_probed() {
        use nrr_platform_api::adapters::{AdapterInfo, IfOperStatus, InterfaceType};
        let first = AdapterInfo {
            index: 9,
            adapter_name: "wg0".into(),
            description: String::new(),
            friendly_name: "wg0".into(),
            mac: None,
            interface_type: InterfaceType::Tunnel,
            oper_status: IfOperStatus::Up,
            ipv4_addresses: vec![Ipv4Addr::new(10, 88, 1, 41)],
            ipv6_addresses: Vec::new(),
            gateways: Vec::new(),
        };
        let duplicate = AdapterInfo {
            adapter_name: "wg1".into(),
            friendly_name: "wg1".into(),
            ..first.clone()
        };
        assert!(bound_secondary_link(SID, &[first.clone(), duplicate], "wg0").is_none());
        let reused_name = AdapterInfo {
            index: 10,
            ..first.clone()
        };
        assert!(bound_secondary_link(SID, &[first.clone(), reused_name], "wg0").is_none());
        let unknown_index = AdapterInfo { index: 0, ..first };
        assert!(bound_secondary_link(SID, &[unknown_index], "wg0").is_none());
    }

    #[test]
    fn a_bound_link_counts_only_while_it_is_up_with_an_address() {
        use nrr_platform_api::adapters::{AdapterInfo, IfOperStatus, InterfaceType};
        let tunnel = AdapterInfo {
            index: 9,
            adapter_name: "wg0".into(),
            description: String::new(),
            friendly_name: "wg0".into(),
            mac: None,
            interface_type: InterfaceType::Ethernet,
            oper_status: IfOperStatus::Up,
            ipv4_addresses: vec![Ipv4Addr::new(10, 88, 1, 41)],
            ipv6_addresses: Vec::new(),
            gateways: Vec::new(),
        };
        let link = bound_secondary_link(SID, std::slice::from_ref(&tunnel), "wg0")
            .expect("an up tunnel with an address");
        assert_eq!(link.interface_index, 9);
        assert_eq!(link.source_ipv4, Ipv4Addr::new(10, 88, 1, 41));
        assert_eq!(link.adapter_name, "wg0");

        assert!(bound_secondary_link(SID, std::slice::from_ref(&tunnel), "tun1").is_none());
        let down = AdapterInfo {
            oper_status: IfOperStatus::Down,
            ..tunnel.clone()
        };
        assert!(bound_secondary_link(SID, &[down], "wg0").is_none());
        let bare = AdapterInfo {
            ipv4_addresses: Vec::new(),
            ..tunnel
        };
        assert!(bound_secondary_link(SID, &[bare], "wg0").is_none());
    }

    #[test]
    fn the_settle_window_fits_inside_the_quiet_period() {
        assert!(
            LINK_SETTLE < ANNOUNCE_MIN_INTERVAL,
            "a link must be able to settle and speak inside one quiet period"
        );
    }
}
