//! Current owner-scoped DNS evidence; closing a notification never resolves it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::dns_resolver_service::DnsReadinessObservation;
use nrr_domain::dns_compatibility::{Ledger, Observation};
use nrr_platform_api::dns::{AddressFamily, DnsResolverError, DnsResolverPort};
use nrr_shared::ipc_payloads::{
    DnsCompatibilityDto, DnsCompatibilityIssueDto, DnsCompatibilityStatus,
    DnsObservationGetResponse, DnsObservationStatus, DnsObservationTicket, DnsResolverReadinessDto,
    StatusUpdateEvent, SystemDnsIsolationStatus, SystemDnsPathStatus,
};

const MAX_PRINCIPALS: usize = 16;
const MAX_PRINCIPAL_BYTES: usize = 256;
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;
const DNS_DROP_FRESH_MS: u64 = 60_000;
const RECHECK_COOLDOWN: Duration = Duration::from_secs(30);
const OBSERVATION_TTL: Duration = Duration::from_secs(60);
pub(crate) const SYSTEM_PROBE_REPLY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

pub(crate) fn now_ms() -> u64 {
    u64::try_from(crate::timed_window::now_ms()).unwrap_or(0)
}

fn system_probe_result(
    before: DnsReadinessObservation,
    after: DnsReadinessObservation,
    path: SystemDnsPathStatus,
) -> DnsResolverReadinessDto {
    use crate::dns_resolver_service::DnsReadinessStatus::Ready;
    use DnsReadinessObservation::Current;

    let mut result = after.into_dto();
    let (Current(start), Current(end)) = (before, after) else {
        return result;
    };
    // The local nonce response does not use the external upstream or the
    // direct UDP canary. Neither can replace proof of a stable redirect.
    if start.instance_id.is_some()
        && start.instance_id == end.instance_id
        && start.redirect == Ready
        && end.redirect == Ready
        && (start == end || path == SystemDnsPathStatus::Reachable)
    {
        result.system_path = path;
        if path == SystemDnsPathStatus::Reachable && start.listener == end.listener {
            result.listener = "ready".to_owned();
        }
    }
    result
}

#[derive(Debug, Default)]
struct PrincipalState {
    observation: Option<ObservationRecord>,
    system_dns_isolation: SystemDnsIsolationStatus,
    sequence: u64,
    ledger: Ledger,
    last_seen_ms: u64,
    last_checked_ms: Option<u64>,
    check_started_ms: Option<u64>,
    verified_at: Option<u64>,
    verified_program: Option<String>,
    verified_route: Option<nrr_shared::RouteRole>,
    clock_invalidated: bool,
    network_invalidated: bool,
    recovery_pending: bool,
    recheck_active: bool,
    /// Only a live, unclaimed, read-only automatic worker can take a waiter.
    joinable_generation: Option<u64>,
    resolver: DnsResolverReadinessDto,
    foreign_dns_drop_at: Option<u64>,
    last_push_ms: Option<u64>,
    push_pending: bool,
    push_spawn_failed_at: Option<Instant>,
    last_recheck: Option<Instant>,
    browser_settings: Vec<nrr_shared::browser_dns_settings::BrowserDnsSettingsDto>,
    secondary_ready: Option<bool>,
    confirmation_started: Option<Instant>,
}

impl PrincipalState {
    /// A machine-wide drop does not identify which loopback request failed.
    /// Keep it as a conflict even when this check proved its own round trip.
    fn resolver_with_conflict(&self, now: u64) -> (DnsResolverReadinessDto, bool) {
        let mut resolver = self.resolver.clone();
        let Some(drop_at) = self.foreign_dns_drop_at.filter(|at| {
            resolver.redirect == "ready"
                && now
                    .checked_sub(*at)
                    .is_some_and(|age| age <= DNS_DROP_FRESH_MS)
        }) else {
            return (resolver, false);
        };
        let confirmed = resolver.system_path == SystemDnsPathStatus::Reachable
            && self.last_checked_ms.is_some_and(|end| drop_at <= end);
        if !confirmed && resolver.system_path != SystemDnsPathStatus::ReplyUnconfirmed {
            resolver.system_path = SystemDnsPathStatus::FilterBlock;
            if resolver.listener == "unavailable" {
                resolver.listener = "unchecked".to_owned();
            }
        }
        (resolver, true)
    }

    fn needs_automatic_recheck(&self) -> bool {
        // The first explicit read can lose its generation before it ever
        // produces a last_checked_ms. Retry it without reviving its ticket.
        self.network_invalidated
            && !self.recheck_active
            && self.last_recheck.is_some()
            && (self.last_checked_ms.is_some() || self.observation.is_some())
    }
}

#[derive(Debug)]
struct ObservationRecord {
    check_id: u64,
    generation: u64,
    started: Instant,
    completed_sequence: Option<u64>,
    clock_invalidated: bool,
}

pub type SecondaryStatus = Arc<dyn Fn(&str) -> Option<bool> + Send + Sync>;
pub type ProgramNormalizer = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Default)]
pub struct DnsCompatibilityCenter {
    network_watch_available: AtomicBool,
    network_generation: AtomicU64,
    automatic_recheck_pending: AtomicBool,
    instance_id: std::sync::OnceLock<String>,
    sequence: AtomicU64,
    principals: Mutex<BTreeMap<String, PrincipalState>>,
    resolver: RwLock<Option<Weak<crate::dns_resolver_service::DnsResolverController>>>,
    system_dns: std::sync::OnceLock<Arc<dyn DnsResolverPort>>,
    system_probe: Mutex<Option<(String, bool)>>,
    events: RwLock<Option<Arc<crate::ipc_handlers::event_bus::EventBus>>>,
    last_recovery: Mutex<Option<Instant>>,
    browser_settings:
        RwLock<Option<Arc<dyn nrr_platform_api::browser_dns_settings::BrowserDnsSettingsPort>>>,
    secondary_status: RwLock<Option<SecondaryStatus>>,
    known_resolvers: std::sync::OnceLock<crate::own_resolver_watch::KnownResolvers>,
    program_normalizer: RwLock<Option<ProgramNormalizer>>,
    shared_system_dns_users: RwLock<Option<crate::fake_ip::ServedPrincipalsFn>>,
}

impl DnsCompatibilityCenter {
    pub(crate) fn set_network_watch_available(&self, available: bool) {
        self.invalidate_network_with_watch(Some(available));
    }

    pub(crate) fn invalidate_network(self: &Arc<Self>) {
        self.invalidate_network_with_watch(None);
        self.schedule_automatic_recheck();
    }

    fn schedule_automatic_recheck(self: &Arc<Self>) {
        if !self.network_watch_available.load(Ordering::Relaxed) {
            return;
        }
        let delay = self
            .principals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|state| state.needs_automatic_recheck())
            .filter_map(|state| state.last_recheck)
            .map(|at| RECHECK_COOLDOWN.saturating_sub(at.elapsed()))
            .min();
        let Some(delay) = delay else { return };
        if self.automatic_recheck_pending.swap(true, Ordering::AcqRel) {
            return;
        }
        let center = Arc::downgrade(self);
        if std::thread::Builder::new()
            .name("nrr-dns-automatic-recheck".to_owned())
            .spawn(move || {
                std::thread::sleep(delay.max(Duration::from_millis(250)));
                let Some(center) = center.upgrade() else {
                    return;
                };
                center
                    .automatic_recheck_pending
                    .store(false, Ordering::Release);
                let owners: Vec<String> = center
                    .principals
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .filter(|(_, state)| state.needs_automatic_recheck())
                    .map(|(owner, _)| owner.clone())
                    .collect();
                for owner in owners {
                    let _ = center.request_recheck_mode(&owner, false, false);
                }
                center.schedule_automatic_recheck();
            })
            .is_err()
        {
            self.automatic_recheck_pending
                .store(false, Ordering::Release);
        }
    }

    fn invalidate_network_with_watch(&self, available: Option<bool>) {
        let at_ms = now_ms();
        let (owners, invalidated_readiness) = {
            let mut states = self.principals.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(available) = available {
                self.network_watch_available
                    .store(available, Ordering::Relaxed);
            }
            self.network_generation.fetch_add(1, Ordering::Relaxed);
            let mut invalidated_readiness = false;
            for state in states.values_mut() {
                invalidated_readiness |= !state.network_invalidated
                    && !state.clock_invalidated
                    && (state.resolver.listener != "unchecked"
                        || state.resolver.redirect != "unchecked"
                        || state.resolver.upstream != "unchecked"
                        || state.resolver.system_path != SystemDnsPathStatus::Unchecked);
                state.network_invalidated = true;
                state.resolver = DnsResolverReadinessDto::default();
                state.foreign_dns_drop_at = None;
                state.check_started_ms = None;
                state.secondary_ready = None;
                state.verified_at = None;
                state.verified_program = None;
                state.verified_route = None;
                state.confirmation_started = None;
                state.ledger.invalidate_path_proofs();
                state.recovery_pending = false;
                state.last_seen_ms = state.last_seen_ms.max(at_ms);
                state.sequence = self.next_sequence();
            }
            (
                states.keys().cloned().collect::<Vec<_>>(),
                invalidated_readiness,
            )
        };
        if invalidated_readiness {
            tracing::info!(
                target: "nrr::dns-compatibility",
                msg_key = "dns-readiness-network-invalidated",
                "Previously checked DNS readiness was invalidated by a network change",
            );
        }
        for owner in owners {
            self.publish(&owner, at_ms);
        }
    }

    fn awaiting_browser_confirmation(&self) -> bool {
        self.principals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .any(|state| {
                state.confirmation_started.is_some_and(|at| {
                    at.elapsed()
                        <= Duration::from_millis(
                            nrr_domain::dns_compatibility::BROWSER_CONFIRMATION_MS,
                        )
                })
            })
    }

    pub fn arm_browser_confirmation(
        &self,
        principal: &str,
        host: &str,
        route: nrr_shared::RouteRole,
    ) -> bool {
        if principal.is_empty()
            || principal.len() > MAX_PRINCIPAL_BYTES
            || crate::site_check::normalise_host(host).as_deref() != Some(host)
        {
            return false;
        }
        let at_ms = now_ms();
        let mut principals = self.principals.lock().unwrap_or_else(|p| p.into_inner());
        if principals.len() >= MAX_PRINCIPALS && !principals.contains_key(principal) {
            return false;
        }
        let state = principals.entry(principal.to_owned()).or_default();
        if !state
            .ledger
            .request_browser_confirmation(host, route, at_ms)
        {
            return false;
        }
        state.confirmation_started = Some(Instant::now());
        state.verified_at = None;
        state.verified_program = None;
        state.verified_route = None;
        state.last_seen_ms = state.last_seen_ms.max(at_ms);
        state.sequence = self.next_sequence();
        drop(principals);
        self.publish(principal, at_ms);
        true
    }

    #[cfg(test)]
    pub(crate) fn confirm_browser_path(
        &self,
        principal: &str,
        program: &str,
        host: &str,
        route: nrr_shared::RouteRole,
        at_ms: u64,
    ) -> bool {
        self.confirm_browser_path_in_generation(
            principal,
            program,
            host,
            route,
            at_ms,
            self.network_generation.load(Ordering::Relaxed),
        )
    }

    fn confirm_browser_path_in_generation(
        &self,
        principal: &str,
        program: &str,
        host: &str,
        route: nrr_shared::RouteRole,
        at_ms: u64,
        generation: u64,
    ) -> bool {
        let Some(identity) = self.program_identity(program) else {
            return false;
        };
        let mut principals = self.principals.lock().unwrap_or_else(|p| p.into_inner());
        if self.network_generation.load(Ordering::Relaxed) != generation
            || !self.network_watch_available.load(Ordering::Relaxed)
        {
            return false;
        }
        let Some(state) = principals.get_mut(principal) else {
            return false;
        };
        if !state.confirmation_started.is_some_and(|at| {
            at.elapsed()
                <= Duration::from_millis(nrr_domain::dns_compatibility::BROWSER_CONFIRMATION_MS)
        }) {
            return false;
        }
        if !state
            .ledger
            .confirm_browser_path(&identity, host, route, at_ms)
        {
            return false;
        }
        state.verified_at = Some(at_ms);
        state.verified_program = Some(identity.into_owned());
        state.verified_route = Some(route);
        state.clock_invalidated = false;
        state.network_invalidated = false;
        if route == nrr_shared::RouteRole::Secondary
            && state.last_checked_ms.is_none_or(|at| at <= at_ms)
        {
            state.secondary_ready = Some(true);
        }
        state.last_seen_ms = state.last_seen_ms.max(at_ms);
        state.sequence = self.next_sequence();
        drop(principals);
        self.publish(principal, now_ms());
        true
    }

    fn instance_id(&self) -> &str {
        self.instance_id.get_or_init(|| {
            let mut bytes = [0_u8; 16];
            if getrandom::fill(&mut bytes).is_err() {
                return String::new();
            }
            let hex = b"0123456789abcdef";
            bytes
                .into_iter()
                .flat_map(|byte| {
                    [
                        char::from(hex[usize::from(byte >> 4)]),
                        char::from(hex[usize::from(byte & 15)]),
                    ]
                })
                .collect()
        })
    }

    fn next_sequence(&self) -> u64 {
        self.sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1).min(MAX_SEQUENCE))
            })
            .unwrap_or(MAX_SEQUENCE)
            .saturating_add(1)
            .min(MAX_SEQUENCE)
    }

    fn program_identity<'a>(&self, program: &'a str) -> Option<std::borrow::Cow<'a, str>> {
        use std::borrow::Cow;
        if program.is_empty() || program.len() > nrr_domain::dns_compatibility::MAX_PROGRAM_BYTES {
            return None;
        }
        let normalize = self
            .program_normalizer
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let normalized = match normalize {
            Some(normalize) => Cow::Owned(normalize(program)?),
            None => Cow::Borrowed(program),
        };
        (!normalized.is_empty()
            && normalized.len() <= nrr_domain::dns_compatibility::MAX_PROGRAM_BYTES)
            .then_some(normalized)
    }

    pub fn observe_connection(
        self: &Arc<Self>,
        record: &crate::conn_observation_consumer::ConnectionTraceRecord,
        now_ms: u64,
    ) {
        if record
            .user_sid
            .as_deref()
            .is_some_and(nrr_platform_api::types::is_service_account_sid)
            && record.verdict == nrr_platform_api::conn_observe::ConnectionVerdict::Block
            && record.blocked_by_nrr == Some(false)
            && matches!(
                record.protocol,
                nrr_platform_api::conn_observe::TransportProtocol::Udp
                    | nrr_platform_api::conn_observe::TransportProtocol::Tcp
            )
            && record.local.ip().is_loopback()
            && record.remote == std::net::SocketAddr::from(([127, 0, 0, 1], 53))
            && record.local.port() != 53
        {
            if let Some(at) = record.observed_unix_ms {
                self.observe_system_dns_drop(at, now_ms);
            }
            return;
        }
        let Some(principal) = record
            .user_sid
            .as_deref()
            .filter(|sid| !sid.is_empty() && !nrr_platform_api::types::is_service_account_sid(sid))
        else {
            return;
        };
        let Some(program) = record.process_path.as_deref() else {
            return;
        };
        let confirmed_block =
            record.blocked_by_nrr == Some(true) && record.nrr_block_reason == Some("dns-lockdown");
        let known = self
            .known_resolvers
            .get_or_init(crate::own_resolver_watch::KnownResolvers::builtin);
        let contact =
            nrr_domain::own_resolver::is_resolver_contact(record.remote, known.lists(record));
        let reason = if confirmed_block {
            nrr_domain::dns_compatibility::Reason::OurDnsBlock
        } else if contact {
            nrr_domain::dns_compatibility::Reason::ResolverContact
        } else {
            return;
        };
        let accepted = self.observe_received(
            principal,
            program,
            Observation::Problem(reason),
            record.observed_unix_ms.unwrap_or(now_ms),
            now_ms,
        );
        if accepted && confirmed_block {
            self.request_recheck(principal);
        }
    }

    // Machine-level evidence only. A WFP event names neither a DNS question
    // nor the user on whose behalf Dnscache may be running.
    fn observe_system_dns_drop(&self, observed_ms: u64, received_ms: u64) {
        if received_ms
            .checked_sub(observed_ms)
            .is_none_or(|age| age > DNS_DROP_FRESH_MS)
        {
            return;
        }
        let owners = {
            let mut states = self.principals.lock().unwrap_or_else(|p| p.into_inner());
            let mut owners = Vec::new();
            for (owner, state) in states.iter_mut() {
                let current_proof = state.verified_at.is_some_and(|at| observed_ms >= at);
                let current_confirmation =
                    state.confirmation_started.is_some() && observed_ms >= state.last_seen_ms;
                let new_drop = state
                    .check_started_ms
                    .or(state.last_checked_ms)
                    .is_some_and(|start| observed_ms >= start)
                    && state.verified_at.is_none_or(|at| observed_ms >= at)
                    && state
                        .foreign_dns_drop_at
                        .is_none_or(|previous| observed_ms > previous)
                    && (state.recheck_active
                        || (!state.network_invalidated && state.resolver.redirect == "ready"));
                let new_episode = new_drop
                    && state.foreign_dns_drop_at.is_none_or(|previous| {
                        observed_ms.saturating_sub(previous) > DNS_DROP_FRESH_MS
                    });
                if new_drop {
                    state.foreign_dns_drop_at = Some(observed_ms);
                }
                if current_proof || current_confirmation {
                    state.verified_at = None;
                    state.verified_program = None;
                    state.verified_route = None;
                    state.confirmation_started = None;
                    state.ledger.invalidate_path_proofs();
                }
                if new_episode || current_proof || current_confirmation {
                    state.last_seen_ms = state.last_seen_ms.max(received_ms);
                    state.sequence = self.next_sequence();
                    owners.push(owner.clone());
                }
            }
            owners
        };
        for owner in owners {
            self.publish(&owner, received_ms);
        }
    }

    pub fn observe(
        self: &Arc<Self>,
        principal: &str,
        program: &str,
        observation: Observation,
        now_ms: u64,
    ) {
        self.observe_received(principal, program, observation, now_ms, now_ms);
    }

    fn observe_received(
        self: &Arc<Self>,
        principal: &str,
        program: &str,
        observation: Observation,
        now_ms: u64,
        received_ms: u64,
    ) -> bool {
        if principal.is_empty()
            || principal.len() > MAX_PRINCIPAL_BYTES
            || program.is_empty()
            || program.len() > nrr_domain::dns_compatibility::MAX_PROGRAM_BYTES
        {
            return false;
        }
        let Some(identity) = self.program_identity(program) else {
            return false;
        };
        let program = identity.as_ref();
        let mut principals = self.principals.lock().unwrap_or_else(|p| p.into_inner());
        if !matches!(observation, Observation::Problem(_)) && !principals.contains_key(principal) {
            return false;
        }
        if !principals.contains_key(principal) && principals.len() >= MAX_PRINCIPALS {
            let oldest = principals
                .iter()
                .filter(|(_, p)| !p.recheck_active && !p.push_pending)
                .min_by_key(|(_, p)| p.last_seen_ms)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                principals.remove(&oldest);
            } else {
                return false;
            }
        }
        let state = principals.entry(principal.to_owned()).or_default();
        if !matches!(observation, Observation::Problem(_))
            && !state
                .ledger
                .snapshot(now_ms)
                .iter()
                .any(|row| row.program == program)
        {
            return false;
        }
        let was_verified = state.verified_at.is_some();
        let evidence_current = now_ms >= state.last_seen_ms;
        if !state
            .ledger
            .observe_received(program, observation, now_ms, received_ms)
        {
            return false;
        }
        state.last_seen_ms = state.last_seen_ms.max(received_ms);
        match observation {
            Observation::Problem(_) | Observation::BrowserSystemDnsVerified => {
                state.verified_at = None;
                state.verified_program = None;
                state.verified_route = None;
            }
            Observation::BrowserPathVerified if evidence_current => {
                state.verified_at = Some(now_ms);
                state.verified_program = Some(program.to_owned());
                state.verified_route = None;
            }
            _ => {}
        }
        state.sequence = self.next_sequence();
        let publish = was_verified
            || !matches!(observation, Observation::Problem(_))
            || state
                .last_push_ms
                .is_none_or(|at| received_ms < at || received_ms - at >= 1000);
        let schedule = !publish
            && !state.push_pending
            && state
                .push_spawn_failed_at
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
            && self
                .events
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_some();
        let delay = Duration::from_millis(
            1000_u64.saturating_sub(
                state
                    .last_push_ms
                    .map_or(0, |at| received_ms.saturating_sub(at)),
            ),
        );
        if publish {
            state.last_push_ms = Some(received_ms);
        }
        if schedule {
            state.push_pending = true;
        }
        drop(principals);
        if publish {
            self.publish(principal, received_ms);
        }
        if schedule {
            self.schedule_push(principal, delay);
        }
        true
    }

    fn schedule_push(self: &Arc<Self>, principal: &str, delay: Duration) {
        let center = Arc::downgrade(self);
        let principal = principal.to_owned();
        let failed = principal.clone();
        if std::thread::Builder::new()
            .name("nrr-dns-compatibility-push".to_owned())
            .spawn(move || {
                std::thread::sleep(delay);
                if let Some(center) = center.upgrade() {
                    center.flush_pending_push(&principal);
                }
            })
            .is_err()
        {
            if let Some(state) = self
                .principals
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get_mut(&failed)
            {
                state.push_spawn_failed_at = Some(Instant::now());
            }
            self.flush_pending_push(&failed);
        }
    }

    fn flush_pending_push(&self, principal: &str) {
        let at_ms = now_ms();
        let mut principals = self.principals.lock().unwrap_or_else(|p| p.into_inner());
        let Some(state) = principals.get_mut(principal) else {
            return;
        };
        if !state.push_pending {
            return;
        }
        state.push_pending = false;
        state.last_push_ms = Some(at_ms);
        drop(principals);
        self.publish(principal, at_ms);
    }

    pub fn attach_resolver(
        &self,
        controller: Arc<crate::dns_resolver_service::DnsResolverController>,
    ) {
        *self.resolver.write().unwrap_or_else(|p| p.into_inner()) =
            Some(Arc::downgrade(&controller));
    }

    pub fn attach_system_dns(&self, resolver: Arc<dyn DnsResolverPort>) {
        let _ = self.system_dns.set(resolver);
    }

    /// Only the generated name of a running check receives a synthetic answer.
    pub(crate) fn receive_system_probe(&self, name: &str) -> bool {
        let mut pending = self.system_probe.lock().unwrap_or_else(|p| p.into_inner());
        let Some((expected, received)) = pending.as_mut() else {
            return false;
        };
        if name != expected {
            return false;
        }
        *received = true;
        true
    }

    fn check_system_dns(&self) -> SystemDnsPathStatus {
        let Some(resolver) = self.system_dns.get() else {
            return SystemDnsPathStatus::Unchecked;
        };
        let mut nonce = [0_u8; 16];
        if getrandom::fill(&mut nonce).is_err() {
            return SystemDnsPathStatus::Unchecked;
        }
        let label = u128::from_be_bytes(nonce);
        let name = format!("{label:032x}.nrr-dns-check.test");
        {
            let mut pending = self.system_probe.lock().unwrap_or_else(|p| p.into_inner());
            if pending.is_some() {
                return SystemDnsPathStatus::Unchecked;
            }
            *pending = Some((name.clone(), false));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            resolver.resolve(&name, AddressFamily::Ipv4)
        }));
        let received = self
            .system_probe
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .is_some_and(|(_, received)| received);
        match result {
            Ok(Ok(reply)) if received && reply.addresses.contains(&SYSTEM_PROBE_REPLY.into()) => {
                SystemDnsPathStatus::Reachable
            }
            Ok(_) if received => SystemDnsPathStatus::ReplyUnconfirmed,
            Ok(Err(DnsResolverError::Timeout { .. })) => SystemDnsPathStatus::RequestUnseen,
            _ => SystemDnsPathStatus::Unchecked,
        }
    }

    pub fn attach_browser_settings(
        &self,
        port: Arc<dyn nrr_platform_api::browser_dns_settings::BrowserDnsSettingsPort>,
    ) {
        *self
            .browser_settings
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(port);
    }

    pub fn attach_secondary_status(&self, status: SecondaryStatus) {
        *self
            .secondary_status
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(status);
    }

    pub fn attach_shared_system_dns_users(&self, users: crate::fake_ip::ServedPrincipalsFn) {
        *self
            .shared_system_dns_users
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(users);
    }

    fn system_dns_isolation_for(&self, principal: Option<&str>) -> SystemDnsIsolationStatus {
        let Some(principal) = principal.filter(|p| !p.is_empty() && p.len() <= MAX_PRINCIPAL_BYTES)
        else {
            return SystemDnsIsolationStatus::Unchecked;
        };
        let users = self
            .shared_system_dns_users
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(users) = users else {
            return SystemDnsIsolationStatus::Unchecked;
        };
        let users = users();
        let mut distinct = std::collections::BTreeSet::new();
        for user in users.iter().filter(|user| !user.is_empty()) {
            distinct.insert(user.to_ascii_lowercase());
        }
        if distinct.len() > 1 && distinct.contains(&principal.to_ascii_lowercase()) {
            SystemDnsIsolationStatus::SharedUnverified
        } else {
            SystemDnsIsolationStatus::Unchecked
        }
    }

    /// Publish only changes when the set of Windows-served users changes.
    pub fn refresh_system_dns_isolation(&self) {
        let mut owners: Vec<String> = self
            .principals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect();
        let users = self
            .shared_system_dns_users
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(users) = users {
            owners.extend(
                users()
                    .into_iter()
                    .filter(|user| !user.is_empty() && user.len() <= MAX_PRINCIPAL_BYTES),
            );
        }
        owners.sort();
        owners.dedup();
        let at_ms = now_ms();
        for owner in owners {
            let isolation = self.system_dns_isolation_for(Some(&owner));
            let changed = {
                let mut states = self.principals.lock().unwrap_or_else(|p| p.into_inner());
                if !states.contains_key(&owner)
                    && (isolation == SystemDnsIsolationStatus::Unchecked
                        || states.len() >= MAX_PRINCIPALS)
                {
                    false
                } else {
                    let state = states.entry(owner.clone()).or_default();
                    if state.system_dns_isolation == isolation {
                        false
                    } else {
                        state.system_dns_isolation = isolation;
                        state.sequence = self.next_sequence();
                        true
                    }
                }
            };
            if changed {
                self.publish(&owner, at_ms);
            }
        }
    }

    pub fn attach_program_normalizer(&self, normalizer: ProgramNormalizer) {
        *self
            .program_normalizer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(normalizer);
    }

    pub fn attach_events(&self, events: Arc<crate::ipc_handlers::event_bus::EventBus>) {
        *self.events.write().unwrap_or_else(|p| p.into_inner()) = Some(events);
    }

    fn publish(&self, principal: &str, at: u64) {
        let events = self
            .events
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(events) = events {
            events.publish_for(
                principal,
                StatusUpdateEvent::DnsCompatibilityChanged {
                    sid: principal.to_owned(),
                    // A delayed push can carry an older event than the most
                    // recent observation. Sample time under the state lock.
                    state: self.snapshot_with_clock(Some(principal), |last_seen| {
                        if at < last_seen {
                            now_ms()
                        } else {
                            at
                        }
                    }),
                },
            );
        }
    }

    pub fn request_recheck(self: &Arc<Self>, principal: &str) -> bool {
        self.request_recheck_mode(principal, true, false).is_some()
    }

    pub(crate) fn request_observation(
        self: &Arc<Self>,
        principal: &str,
    ) -> Option<DnsObservationTicket> {
        let instance_id = self.instance_id().to_owned();
        if instance_id.is_empty() {
            return None;
        }
        let check_id = self.request_recheck_mode(principal, false, true)?;
        Some(DnsObservationTicket {
            instance_id,
            check_id,
        })
    }

    pub(crate) fn observation_status(
        &self,
        principal: &str,
        ticket: &DnsObservationTicket,
    ) -> Option<DnsObservationGetResponse> {
        if principal.is_empty()
            || ticket.instance_id != self.instance_id()
            || ticket.instance_id.is_empty()
        {
            return None;
        }
        let mut states = self.principals.lock().unwrap_or_else(|p| p.into_inner());
        let state = states.get_mut(principal)?;
        let at = now_ms();
        self.invalidate_reversed_clock(state, at);
        let record = state.observation.as_ref()?;
        if record.check_id != ticket.check_id || record.started.elapsed() > OBSERVATION_TTL {
            return None;
        }
        let stale_check = state.last_checked_ms.is_none_or(|checked| {
            at.checked_sub(checked)
                .is_none_or(|age| age > nrr_domain::dns_compatibility::RECHECK_AFTER_MS)
        });
        let invalid = record.generation != self.network_generation.load(Ordering::Relaxed)
            || !self.network_watch_available.load(Ordering::Relaxed)
            || state.sequence >= MAX_SEQUENCE
            || record.clock_invalidated
            || record.completed_sequence.is_some_and(|seq| {
                seq != state.sequence || state.network_invalidated || stale_check
            });
        let status = if invalid {
            DnsObservationStatus::Invalidated
        } else if record.completed_sequence.is_some() {
            DnsObservationStatus::Complete
        } else {
            DnsObservationStatus::Pending
        };
        let complete = status == DnsObservationStatus::Complete;
        let readiness = complete.then(|| state.resolver_with_conflict(at).0);
        Some(DnsObservationGetResponse {
            ticket: ticket.clone(),
            status,
            readiness,
            secondary_readiness: state.secondary_ready.filter(|_| complete),
        })
    }

    fn request_recheck_mode(
        self: &Arc<Self>,
        principal: &str,
        allow_recovery: bool,
        explicit_observation: bool,
    ) -> Option<u64> {
        if principal.is_empty() || principal.len() > MAX_PRINCIPAL_BYTES {
            return None;
        }
        let principal = principal.to_owned();
        let generation;
        let check_id;
        {
            let mut states = self.principals.lock().unwrap_or_else(|p| p.into_inner());
            if states.len() >= MAX_PRINCIPALS && !states.contains_key(&principal) {
                return None;
            }
            if !allow_recovery
                && !explicit_observation
                && (!self.network_watch_available.load(Ordering::Relaxed)
                    || !states
                        .get(&principal)
                        .is_some_and(PrincipalState::needs_automatic_recheck))
            {
                return None;
            }
            let state = states.entry(principal.clone()).or_default();
            let started = now_ms();
            self.invalidate_reversed_clock(state, started);
            generation = self.network_generation.load(Ordering::Relaxed);
            if explicit_observation
                && !allow_recovery
                && state.recheck_active
                && state.joinable_generation == Some(generation)
                && self.network_watch_available.load(Ordering::Relaxed)
                && state
                    .last_recheck
                    .is_some_and(|at| at.elapsed() <= OBSERVATION_TTL)
            {
                let id = self.next_sequence();
                if id >= MAX_SEQUENCE {
                    return None;
                }
                // Claim once under the principal lock. Neither reset the
                // cooldown nor launch another probe or recovery operation.
                state.joinable_generation = None;
                state.observation = Some(ObservationRecord {
                    check_id: id,
                    generation,
                    started: Instant::now(),
                    completed_sequence: None,
                    clock_invalidated: false,
                });
                return Some(id);
            }
            if state.recheck_active
                || state
                    .last_recheck
                    .is_some_and(|at| at.elapsed() < RECHECK_COOLDOWN)
            {
                return None;
            }
            check_id = self.next_sequence();
            if explicit_observation && check_id >= MAX_SEQUENCE {
                return None;
            }
            state.last_recheck = Some(Instant::now());
            state.recovery_pending = true;
            state.recheck_active = true;
            state.joinable_generation =
                (!allow_recovery && !explicit_observation).then_some(generation);
            state.check_started_ms = Some(started);
            state.last_seen_ms = started;
            state.sequence = check_id;
            if explicit_observation {
                state.observation = Some(ObservationRecord {
                    check_id,
                    generation,
                    started: Instant::now(),
                    completed_sequence: None,
                    clock_invalidated: false,
                });
            } else if allow_recovery {
                state.observation = None;
            }
        }
        if !allow_recovery && !explicit_observation {
            tracing::info!(
                target: "nrr::dns-compatibility",
                msg_key = "dns-automatic-recheck-started",
                "Automatic DNS compatibility observation started after a network change",
            );
        }
        self.publish(&principal, now_ms());
        let center = Arc::clone(self);
        let failed = principal.clone();
        if std::thread::Builder::new()
            .name("nrr-dns-compatibility-check".to_owned())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let controller = center
                        .resolver
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_ref()
                        .and_then(Weak::upgrade);
                    let resolver = match controller {
                        Some(controller) => {
                            use crate::dns_resolver_service::DnsReadinessStatus;
                            let first = controller.inspect_readiness_observed();
                            if allow_recovery
                                && first.listener_status() == DnsReadinessStatus::Unavailable
                            {
                                let mut last = center
                                    .last_recovery
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner());
                                if last.is_none_or(|at| at.elapsed() >= Duration::from_secs(30)) {
                                    *last = Some(Instant::now());
                                    drop(last);
                                    controller
                                        .try_tick_observed()
                                        .log_arming("diagnostic-recheck");
                                    for delay in [100, 250, 500] {
                                        std::thread::sleep(Duration::from_millis(delay));
                                        if controller.inspect_readiness_observed().listener_status()
                                            != DnsReadinessStatus::Unavailable
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            let before = controller.inspect_readiness_observed();
                            let mut result = before.into_dto();
                            // A foreign filter can deny both the direct listener
                            // check and Dnscache. Verify the redirect before the
                            // system probe, but do not require a direct reply.
                            if center.system_dns.get().is_some() && result.redirect == "ready" {
                                let path = center.check_system_dns();
                                let after = controller.inspect_readiness_observed();
                                result = system_probe_result(before, after, path);
                            }
                            result
                        }
                        None => DnsResolverReadinessDto::default(),
                    };
                    let browser = center
                        .browser_settings
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let settings = browser.map_or_else(Vec::new, |port| {
                        port.inspect(&principal).into_iter().take(3).collect()
                    });
                    let secondary = center
                        .secondary_status
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let secondary = secondary.and_then(|read| read(&principal));
                    (resolver, settings, secondary)
                }))
                .unwrap_or_default();
                center.finish_recheck(&principal, generation, result.0, result.1, result.2);
            })
            .is_err()
        {
            self.finish_recheck(
                &failed,
                generation,
                DnsResolverReadinessDto::default(),
                Vec::new(),
                None,
            );
        }
        Some(check_id)
    }

    fn finish_recheck(
        self: &Arc<Self>,
        principal: &str,
        generation: u64,
        result: DnsResolverReadinessDto,
        browser_settings: Vec<nrr_shared::browser_dns_settings::BrowserDnsSettingsDto>,
        secondary: Option<bool>,
    ) {
        {
            let mut states = self.principals.lock().unwrap_or_else(|p| p.into_inner());
            let now_ms = now_ms();
            let mut discarded = false;
            if let Some(state) = states.get_mut(principal) {
                if state.recheck_active {
                    self.invalidate_reversed_clock(state, now_ms);
                }
                // There is only one worker per principal. A rollback clears
                // its start marker but retains its permit until this point.
                discarded = state.recheck_active && state.check_started_ms.is_none();
                state.recheck_active = false;
                state.joinable_generation = None;
            }
            if self.network_generation.load(Ordering::Relaxed) != generation {
                tracing::info!(
                    target: "nrr::dns-compatibility",
                    msg_key = "dns-recheck-network-changed",
                    reason = "network-changed",
                    "DNS compatibility check discarded because the network changed",
                );
                drop(states);
                self.schedule_automatic_recheck();
                return;
            }
            if discarded {
                drop(states);
                self.publish(principal, now_ms);
                return;
            }
            let watched = self.network_watch_available.load(Ordering::Relaxed);
            let result = if watched {
                result
            } else {
                tracing::info!(
                    target: "nrr::dns-compatibility",
                    msg_key = "dns-recheck-network-watch-unavailable",
                    reason = "network-watch-unavailable",
                    "DNS compatibility remains unchecked because network observation is unavailable",
                );
                DnsResolverReadinessDto::default()
            };
            let secondary = secondary.filter(|_| watched);
            if let Some(state) = states.get_mut(principal) {
                let programs = state.ledger.snapshot(now_ms);
                for program in programs {
                    if result.listener == "unavailable"
                        || result.redirect == "unavailable"
                        || result.upstream == "unavailable"
                    {
                        state.ledger.observe(
                            &program.program,
                            Observation::Problem(
                                nrr_domain::dns_compatibility::Reason::LocalResolverUnavailable,
                            ),
                            now_ms,
                        );
                    } else if result.listener == "ready"
                        && result.redirect == "ready"
                        && result.upstream == "ready"
                        && result.system_path == SystemDnsPathStatus::Reachable
                    {
                        state
                            .ledger
                            .observe(&program.program, Observation::SystemDnsReady, now_ms);
                    }
                }
                if result.system_path == SystemDnsPathStatus::Reachable
                    && state
                        .foreign_dns_drop_at
                        .zip(state.check_started_ms)
                        .is_some_and(|(drop_at, started)| drop_at < started)
                {
                    state.foreign_dns_drop_at = None;
                }
                state.resolver = result;
                if watched && state.check_started_ms.is_some() {
                    state.clock_invalidated = false;
                }
                state.network_invalidated = !watched;
                state.browser_settings = browser_settings;
                state.secondary_ready = secondary;
                state.last_checked_ms = Some(now_ms);
                state.recovery_pending = false;
                state.last_seen_ms = now_ms;
                state.sequence = self.next_sequence();
                if let Some(observation) = state
                    .observation
                    .as_mut()
                    .filter(|record| !record.clock_invalidated && record.generation == generation)
                {
                    observation.completed_sequence = Some(state.sequence);
                }
            }
        }
        self.publish(principal, now_ms());
    }

    fn invalidate_reversed_clock(&self, state: &mut PrincipalState, at: u64) {
        if at >= state.last_seen_ms {
            return;
        }
        state.last_seen_ms = at;
        state.clock_invalidated = true;
        state.check_started_ms = None;
        state.joinable_generation = None;
        state.recovery_pending = false;
        state.resolver = DnsResolverReadinessDto::default();
        state.secondary_ready = None;
        state.last_checked_ms = None;
        state.verified_at = None;
        state.verified_program = None;
        state.verified_route = None;
        state.confirmation_started = None;
        state.ledger.invalidate_path_proofs();
        // A denial dated in the future must not disappear on a reversal.
        state.foreign_dns_drop_at = state.foreign_dns_drop_at.map(|drop| drop.min(at));
        if let Some(record) = state.observation.as_mut() {
            record.clock_invalidated = true;
        }
        state.sequence = self.next_sequence();
        tracing::info!(
            target: "nrr::dns-compatibility",
            msg_key = "dns-readiness-clock-invalidated",
            "DNS readiness invalidated because the clock predates the last observation",
        );
    }

    #[must_use]
    pub fn snapshot(&self, principal: Option<&str>, now_ms: u64) -> DnsCompatibilityDto {
        self.snapshot_with_clock(principal, |_| now_ms)
    }

    fn snapshot_with_clock(
        &self,
        principal: Option<&str>,
        clock: impl FnOnce(u64) -> u64,
    ) -> DnsCompatibilityDto {
        let isolation = self.system_dns_isolation_for(principal);
        let mut principals = self.principals.lock().unwrap_or_else(|p| p.into_inner());
        if isolation == SystemDnsIsolationStatus::SharedUnverified {
            if let Some(principal) = principal {
                if !principals.contains_key(principal) && principals.len() < MAX_PRINCIPALS {
                    principals.insert(principal.to_owned(), PrincipalState::default());
                }
            }
        }
        let Some(state) = principal.and_then(|key| principals.get_mut(key)) else {
            return DnsCompatibilityDto {
                system_dns_isolation: isolation,
                ..DnsCompatibilityDto::default()
            };
        };
        if state.system_dns_isolation != isolation {
            state.system_dns_isolation = isolation;
            state.sequence = self.next_sequence();
        }
        let now_ms = clock(state.last_seen_ms);
        self.invalidate_reversed_clock(state, now_ms);
        let programs = state.ledger.snapshot(now_ms);
        let mut issues = Vec::new();
        for row in programs {
            for issue in row.issues {
                issues.push(DnsCompatibilityIssueDto {
                    program: row.program.clone(),
                    reason: issue.reason.slug().to_owned(),
                    evidence: if issue.reason.confirmed() {
                        "confirmed"
                    } else {
                        "suspected"
                    }
                    .to_owned(),
                    first_seen_ms: issue.first_seen_ms,
                    last_seen_ms: issue.last_seen_ms,
                    attempts: issue.attempts,
                    needs_recheck: row.needs_recheck,
                });
            }
        }
        let network_unchecked =
            state.network_invalidated || !self.network_watch_available.load(Ordering::Relaxed);
        let verified = state.verified_at.is_some_and(|at| {
            now_ms
                .checked_sub(at)
                .is_some_and(|age| age <= nrr_domain::dns_compatibility::RECHECK_AFTER_MS)
        }) && !state.clock_invalidated
            && !network_unchecked
            && (state.verified_route != Some(nrr_shared::RouteRole::Secondary)
                || state.secondary_ready != Some(false))
            && state
                .verified_program
                .as_ref()
                .is_some_and(|program| state.ledger.has_current_path_proof(program))
            && !self.instance_id().is_empty()
            && state.sequence < MAX_SEQUENCE;
        let stale_check = state.last_checked_ms.is_some_and(|at| {
            now_ms
                .checked_sub(at)
                .is_none_or(|age| age > nrr_domain::dns_compatibility::RECHECK_AFTER_MS)
        });
        let (resolver, foreign_conflict) =
            if stale_check || state.clock_invalidated || network_unchecked {
                (DnsResolverReadinessDto::default(), false)
            } else {
                state.resolver_with_conflict(now_ms)
            };
        let status = if stale_check || state.clock_invalidated || network_unchecked {
            DnsCompatibilityStatus::NeedsRecheck
        } else if foreign_conflict
            || state.resolver.listener == "unavailable"
            || state.resolver.redirect == "unavailable"
            || state.resolver.upstream == "unavailable"
            || matches!(
                resolver.system_path,
                SystemDnsPathStatus::RequestUnseen
                    | SystemDnsPathStatus::ReplyUnconfirmed
                    | SystemDnsPathStatus::FilterBlock
            )
        {
            DnsCompatibilityStatus::Limited
        } else if issues.iter().any(|issue| issue.needs_recheck) {
            DnsCompatibilityStatus::NeedsRecheck
        } else if issues.iter().any(|issue| issue.evidence == "confirmed") {
            DnsCompatibilityStatus::Limited
        } else if issues.is_empty() && verified {
            DnsCompatibilityStatus::Verified
        } else {
            DnsCompatibilityStatus::Unchecked
        };
        DnsCompatibilityDto {
            system_dns_isolation: isolation,
            status,
            issues,
            last_checked_ms: state.last_checked_ms,
            instance_id: self.instance_id().to_owned(),
            sequence: state.sequence,
            history_incomplete: false,
            verified_program: state
                .verified_program
                .as_ref()
                .filter(|_| verified && !stale_check)
                .cloned(),
            recovery_pending: state.recovery_pending,
            resolver,
            browser_settings: state.browser_settings.clone(),
            secondary_readiness: match state
                .secondary_ready
                .filter(|_| !stale_check && !state.clock_invalidated && !network_unchecked)
            {
                Some(true) => "ready",
                Some(false) => "unavailable",
                None => "unchecked",
            }
            .to_owned(),
            available_actions: nrr_shared::ipc_payloads::dns_compatibility_actions(),
        }
    }
}

/// Receives successful relay dials, never the client's local TCP handshake.
pub struct DnsCompatibilityFlowObserver {
    pub center: Arc<DnsCompatibilityCenter>,
    pub owners: Arc<dyn nrr_platform_api::FlowOwnerLookup>,
    pub routing: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    pub served: crate::fake_ip::ServedPrincipalsFn,
    pub sources: Arc<dyn crate::production_auto_rule_probe::EgressSources>,
}

impl crate::fake_ip::FlowObserver for DnsCompatibilityFlowObserver {
    fn network_generation(&self) -> Option<u64> {
        Some(self.center.network_generation.load(Ordering::Relaxed))
    }

    fn on_flow_opened(
        &self,
        _: std::net::SocketAddr,
        _: std::net::SocketAddr,
        _: &str,
        _: Option<&str>,
    ) {
    }

    fn on_upstream_connected(
        &self,
        client: std::net::SocketAddr,
        fake: std::net::SocketAddr,
        target: &crate::fake_ip::dialer::UpstreamTarget,
        generation: Option<u64>,
        actual_source: Option<std::net::IpAddr>,
    ) {
        let Some(generation) = generation else {
            return;
        };
        if !self.center.awaiting_browser_confirmation() {
            return;
        }
        let connected_at_ms = now_ms();
        let Some((principal, program)) = self.owners.owner_identity(client, fake) else {
            return;
        };
        if nrr_platform_api::types::is_service_account_sid(&principal)
            || !(self.served)().iter().any(|sid| sid == &principal)
        {
            return;
        }
        let carried_for = target.owner.clone().or_else(|| (self.routing)());
        if carried_for.as_deref() != Some(principal.as_str())
            || target.book_route != Some(target.route)
        {
            return;
        }
        let (primary, secondary) = self.sources.egress_source_ips(&principal);
        let source = match target.route {
            nrr_shared::RouteRole::Primary => primary,
            nrr_shared::RouteRole::Secondary => secondary,
        };
        if source.is_none() || source.map(std::net::IpAddr::V4) != actual_source {
            return;
        }
        self.center.confirm_browser_path_in_generation(
            &principal,
            &program,
            &target.hostname,
            target.route,
            connected_at_ms,
            generation,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_domain::dns_compatibility::Reason;

    #[test]
    fn shared_system_dns_is_reported_only_to_served_users_when_multiple_are_present() {
        let center = DnsCompatibilityCenter::default();
        center.attach_shared_system_dns_users(Arc::new(|| {
            vec!["user-a".into(), "user-b".into(), "user-a".into()]
        }));
        assert_eq!(
            center.snapshot(Some("user-a"), 1).system_dns_isolation,
            SystemDnsIsolationStatus::SharedUnverified
        );
        assert_eq!(
            center.snapshot(Some("user-b"), 1).system_dns_isolation,
            SystemDnsIsolationStatus::SharedUnverified
        );
        assert_eq!(
            center.snapshot(Some("other"), 1).system_dns_isolation,
            SystemDnsIsolationStatus::Unchecked
        );
        assert_eq!(
            center.snapshot(None, 1).system_dns_isolation,
            SystemDnsIsolationStatus::Unchecked
        );
        center.attach_shared_system_dns_users(Arc::new(|| vec!["user-a".into(), "user-a".into()]));
        assert_eq!(
            center.snapshot(Some("user-a"), 1).system_dns_isolation,
            SystemDnsIsolationStatus::Unchecked
        );
    }

    #[test]
    fn shared_system_dns_changes_are_published_to_each_affected_user() {
        let users = Arc::new(Mutex::new(vec!["user-a".to_owned()]));
        let center = DnsCompatibilityCenter::default();
        let source = Arc::clone(&users);
        center.attach_shared_system_dns_users(Arc::new(move || {
            source.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }));
        let events = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let a = events.subscribe_as("gui-a".into(), Some("user-a".into()), None);
        let b = events.subscribe_as("gui-b".into(), Some("user-b".into()), None);
        center.attach_events(Arc::clone(&events));
        users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("user-b".into());
        center.refresh_system_dns_isolation();
        for subscription in [&a, &b] {
            let pushed = events.peek_pending_for(&subscription.subscription_id, 10);
            assert!(pushed.iter().any(|event| matches!(&event.event,
                StatusUpdateEvent::DnsCompatibilityChanged { state, .. }
                    if state.system_dns_isolation == SystemDnsIsolationStatus::SharedUnverified)));
        }
        users.lock().unwrap_or_else(|p| p.into_inner()).truncate(1);
        center.refresh_system_dns_isolation();
        assert_eq!(
            center
                .snapshot(Some("user-a"), now_ms())
                .system_dns_isolation,
            SystemDnsIsolationStatus::Unchecked
        );
    }

    #[derive(Default)]
    struct NetworkChange(Mutex<Option<nrr_platform_api::network_change::NetworkChangeCallback>>);

    impl nrr_platform_api::network_change::NetworkChangeObserver for NetworkChange {
        fn subscribe(
            &self,
            callback: nrr_platform_api::network_change::NetworkChangeCallback,
        ) -> Result<
            nrr_platform_api::network_change::NetworkChangeSubscription,
            nrr_platform_api::error::PlatformError,
        > {
            *self.0.lock().expect("network observer") = Some(callback);
            Ok(nrr_platform_api::network_change::NetworkChangeSubscription::inert())
        }
    }

    impl NetworkChange {
        fn fire(&self) {
            let callback = self
                .0
                .lock()
                .expect("network observer")
                .clone()
                .expect("callback");
            callback();
        }
    }

    fn watch_network(
        center: &Arc<DnsCompatibilityCenter>,
    ) -> (
        NetworkChange,
        nrr_platform_api::network_change::NetworkChangeSubscription,
    ) {
        let network = NetworkChange::default();
        let pool = Arc::new(crate::dns_upstream::UpstreamDnsPool::fixed(
            "127.0.0.1:53".parse().expect("address"),
        ));
        let watch = crate::dns_stack::close_upstream_sockets_on_change(
            &network,
            &pool,
            Some(Arc::downgrade(center)),
        )
        .expect("network watch");
        (network, watch)
    }

    fn ready_dns() -> DnsResolverReadinessDto {
        DnsResolverReadinessDto {
            listener: "ready".to_owned(),
            redirect: "ready".to_owned(),
            upstream: "ready".to_owned(),
            system_path: SystemDnsPathStatus::Unchecked,
        }
    }

    #[test]
    fn observation_ticket_is_owner_scoped_and_invalidated_after_network_change() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        let controller = Arc::new(crate::dns_resolver_service::DnsResolverController::default());
        controller.set_factory(Arc::new(|| {
            Err(crate::dns_resolver_service::ArmRefusal::Unavailable)
        }));
        controller.start();
        center.attach_resolver(Arc::clone(&controller));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        center.attach_secondary_status(Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("release")
                .recv_timeout(Duration::from_secs(3));
            Some(false)
        }));
        let ticket = center.request_observation("owner").expect("ticket");
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("observation entered");
        let pending = center
            .observation_status("owner", &ticket)
            .expect("pending");
        assert_eq!(pending.status, DnsObservationStatus::Pending);
        assert!(pending.readiness.is_none());
        assert!(pending.secondary_readiness.is_none());
        assert!(center.request_observation("owner").is_none());
        assert!(center.observation_status("other", &ticket).is_none());
        let mut wrong_ticket = ticket.clone();
        wrong_ticket.instance_id.push('x');
        assert!(center.observation_status("owner", &wrong_ticket).is_none());
        wrong_ticket = ticket.clone();
        wrong_ticket.check_id += 1;
        assert!(center.observation_status("owner", &wrong_ticket).is_none());
        release_tx.send(()).expect("release probe");
        let deadline = Instant::now() + Duration::from_secs(3);
        let completed = loop {
            let response = center
                .observation_status("owner", &ticket)
                .expect("observation");
            if response.status != DnsObservationStatus::Pending {
                break response;
            }
            assert!(Instant::now() < deadline, "observation did not complete");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(completed.status, DnsObservationStatus::Complete);
        assert!(completed.readiness.is_some());
        assert_eq!(completed.secondary_readiness, Some(false));
        assert!(center
            .last_recovery
            .lock()
            .expect("recovery timestamp")
            .is_none());

        network.fire();
        let invalid = center
            .observation_status("owner", &ticket)
            .expect("invalidated");
        assert_eq!(invalid.status, DnsObservationStatus::Invalidated);
        assert!(invalid.readiness.is_none());
        assert!(invalid.secondary_readiness.is_none());
        center
            .principals
            .lock()
            .expect("principals")
            .get_mut("owner")
            .expect("owner")
            .observation
            .as_mut()
            .expect("record")
            .started = Instant::now() - OBSERVATION_TTL - Duration::from_secs(1);
        assert!(center.observation_status("owner", &ticket).is_none());
    }

    #[test]
    fn retaining_dns_diagnostics_cannot_keep_the_runtime_network_subscription_alive() {
        struct SubscriptionLease(std::sync::mpsc::Sender<std::thread::ThreadId>);
        impl Drop for SubscriptionLease {
            fn drop(&mut self) {
                let _ = self.0.send(std::thread::current().id());
            }
        }
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let controller = Arc::new(crate::dns_resolver_service::DnsResolverController::default());
        let (released, receipt) = std::sync::mpsc::channel();
        let lease = SubscriptionLease(released);
        controller.set_factory(Arc::new(move || {
            let _held = &lease;
            Err(crate::dns_resolver_service::ArmRefusal::Unavailable)
        }));
        center.attach_resolver(Arc::clone(&controller));

        drop(controller);

        assert_eq!(
            receipt.recv_timeout(Duration::from_secs(1)).expect(
                "runtime release must cancel its subscription while diagnostics remain alive"
            ),
            std::thread::current().id()
        );
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Unchecked
        );
    }

    #[test]
    fn a_failed_network_subscription_cannot_publish_dns_ready_or_browser_verified() {
        struct RefusedNetwork;
        impl nrr_platform_api::network_change::NetworkChangeObserver for RefusedNetwork {
            fn subscribe(
                &self,
                _: nrr_platform_api::network_change::NetworkChangeCallback,
            ) -> Result<
                nrr_platform_api::network_change::NetworkChangeSubscription,
                nrr_platform_api::error::PlatformError,
            > {
                Err(nrr_platform_api::error::PlatformError::Transient {
                    operation: "subscribe",
                    detail: "registration refused".to_owned(),
                })
            }
        }
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let pool = Arc::new(crate::dns_upstream::UpstreamDnsPool::fixed(
            "127.0.0.1:53".parse().expect("address"),
        ));
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::LocalResolverUnavailable),
            now_ms(),
        );
        assert!(crate::dns_stack::close_upstream_sockets_on_change(
            &RefusedNetwork,
            &pool,
            Some(Arc::downgrade(&center))
        )
        .is_none());
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );

        let state = center.snapshot(Some("owner"), now_ms());
        assert_eq!(
            state.resolver.upstream, "unchecked",
            "without change notifications a cached result cannot promise current readiness"
        );
        assert!(
            state
                .issues
                .iter()
                .any(|issue| issue.reason == "local-resolver-unavailable"),
            "an unwatched recheck must retain the resolver failure evidence"
        );
        assert!(!center.confirm_browser_path(
            "owner",
            "browser",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        let (_network, _watch) = watch_network(&center);
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        assert!(center.confirm_browser_path(
            "owner",
            "browser",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
    }

    #[test]
    fn browser_recovery_without_any_network_watch_stays_unverified() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        assert!(
            !center.confirm_browser_path(
                "owner",
                "browser",
                "site.example",
                nrr_shared::RouteRole::Secondary,
                now_ms()
            ),
            "an unwired observer cannot certify a network-dependent result"
        );
    }

    #[test]
    fn a_socket_on_the_previous_adapter_cannot_certify_the_new_selected_route() {
        use crate::fake_ip::FlowObserver;
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        let observer = DnsCompatibilityFlowObserver {
            center: Arc::clone(&center),
            owners: Arc::new(Identity(Some(("owner".to_owned(), "browser".to_owned())))),
            routing: Arc::new(|| Some("owner".to_owned())),
            served: Arc::new(|| vec!["owner".to_owned()]),
            sources: Arc::new(Sources),
        };
        let target = crate::fake_ip::UpstreamTarget::at(
            "site.example".to_owned(),
            "192.0.2.1:443".parse().expect("target"),
            nrr_shared::RouteRole::Secondary,
        );
        let client = "127.0.0.1:40000".parse().expect("client");
        let fake = "198.18.0.1:443".parse().expect("fake");
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        for source in [Some("10.7.0.2".parse().expect("old source")), None] {
            observer.on_upstream_connected(
                client,
                fake,
                &target,
                observer.network_generation(),
                source,
            );
            assert_ne!(
                center.snapshot(Some("owner"), now_ms()).status,
                DnsCompatibilityStatus::Verified,
                "an old or unknown socket source cannot prove the selected adapter"
            );
        }
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            observer.network_generation(),
            Some("10.8.0.2".parse().expect("current source")),
        );
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn a_vpn_address_change_revokes_the_old_dns_readiness_and_browser_proof_at_once() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let events = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let subscription = events.subscribe_as("gui".to_owned(), Some("owner".to_owned()), None);
        center.attach_events(Arc::clone(&events));
        let (network, _watch) = watch_network(&center);
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        assert!(center.confirm_browser_path(
            "owner",
            "browser",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        let before = center.snapshot(Some("owner"), now_ms());
        assert_eq!(before.status, DnsCompatibilityStatus::Verified);

        network.fire();

        let after = center.snapshot(Some("owner"), now_ms());
        assert_eq!(
            after.status,
            DnsCompatibilityStatus::NeedsRecheck,
            "a verified connection on the old VPN address cannot certify the new network"
        );
        assert_eq!(after.resolver.upstream, "unchecked");
        assert_eq!(after.secondary_readiness, "unchecked");
        assert!(after.verified_program.is_none());
        assert!(after.sequence > before.sequence);
        let pushed = events.peek_pending_for(&subscription.subscription_id, 20);
        assert!(
            matches!(pushed.last().map(|event| &event.event), Some(StatusUpdateEvent::DnsCompatibilityChanged { state, .. }) if state.status == DnsCompatibilityStatus::NeedsRecheck)
        );
    }

    #[test]
    fn a_pending_site_confirmation_cannot_cross_a_vpn_address_change() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        network.fire();
        assert!(
            !center.confirm_browser_path(
                "owner",
                "browser",
                "site.example",
                nrr_shared::RouteRole::Secondary,
                now_ms()
            ),
            "a request from the previous network must be repeated before certifying a browser"
        );
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        assert!(center.confirm_browser_path(
            "owner",
            "browser",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn a_recheck_from_the_old_vpn_cannot_finish_the_new_networks_pending_check() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        let old_generation = center.network_generation.load(Ordering::Relaxed);
        network.fire();
        {
            let mut states = center.principals.lock().expect("principals");
            states.get_mut("owner").expect("owner").recovery_pending = true;
        }
        center.finish_recheck("owner", old_generation, ready_dns(), Vec::new(), Some(true));
        let state = center.snapshot(Some("owner"), now_ms());
        assert!(
            state.recovery_pending,
            "the old worker cannot complete the new check"
        );
        assert_eq!(state.resolver.upstream, "unchecked");
        assert_eq!(state.secondary_readiness, "unchecked");
    }

    #[test]
    fn a_discarded_dns_recheck_explains_why_readiness_is_unchecked() {
        use tracing_subscriber::layer::SubscriberExt;

        // Scoped tracing subscribers share callsite interest caches across
        // parallel tests. Run this log assertion in its own process.
        const CHILD: &str = "NRR_DNS_LOG_TEST_CHILD";
        const TEST: &str =
            "dns_compatibility::tests::a_discarded_dns_recheck_explains_why_readiness_is_unchecked";
        if std::env::var(CHILD).as_deref() != Ok(TEST) {
            let mut child =
                std::process::Command::new(std::env::current_exe().expect("test binary"))
                    .args(["--exact", TEST, "--nocapture"])
                    .env(CHILD, TEST)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("start isolated DNS log test");
            let start = std::time::Instant::now();
            loop {
                if let Some(status) = child.try_wait().expect("check isolated DNS log test") {
                    let output = child
                        .wait_with_output()
                        .expect("read isolated DNS log test");
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    assert!(
                        status.success() && stdout.contains("test result: ok. 1 passed;"),
                        "isolated DNS log test failed: {status}\n{stdout}\n{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    return;
                }
                if start.elapsed() >= Duration::from_secs(10) {
                    let _ = child.kill();
                    child.wait().expect("reap timed-out DNS log test");
                    panic!("isolated DNS log test timed out");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        let dir = tempfile::TempDir::new().expect("log directory");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        writer
            .filter()
            .set_mode(nrr_diagnostics::LoggingMode::Diagnostic);
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::LocalResolverUnavailable),
            now_ms(),
        );
        let generation = center.network_generation.load(Ordering::Relaxed);
        network.fire();
        tracing::subscriber::with_default(subscriber, || {
            center.finish_recheck("owner", generation, ready_dns(), Vec::new(), Some(true));
            center.set_network_watch_available(false);
            center.finish_recheck(
                "owner",
                center.network_generation.load(Ordering::Relaxed),
                ready_dns(),
                Vec::new(),
                Some(true),
            );
        });
        let lines = std::fs::read_dir(dir.path())
            .expect("log directory")
            .map(|entry| std::fs::read_to_string(entry.expect("log file").path()).expect("log"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(lines.contains("network-changed"), "{lines}");
        assert!(lines.contains("network-watch-unavailable"), "{lines}");
    }

    #[test]
    fn completed_dns_readiness_invalidation_is_logged_once() {
        use tracing_subscriber::layer::SubscriberExt;

        let dir = tempfile::TempDir::new().expect("log directory");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        writer
            .filter()
            .set_mode(nrr_diagnostics::LoggingMode::Diagnostic);
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::LocalResolverUnavailable),
            now_ms(),
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).resolver.listener,
            "ready"
        );
        tracing::subscriber::with_default(subscriber, || {
            network.fire();
            network.fire();
        });
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).resolver.listener,
            "unchecked"
        );
        let lines = std::fs::read_dir(dir.path())
            .expect("log directory")
            .map(|entry| std::fs::read_to_string(entry.expect("log file").path()).expect("log"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            lines
                .matches("diag.event.dns-readiness-network-invalidated")
                .count(),
            1,
            "{lines}"
        );
    }

    #[test]
    fn completed_dns_readiness_clock_invalidation_is_logged_once() {
        use tracing_subscriber::layer::SubscriberExt;

        let dir = tempfile::TempDir::new().expect("log directory");
        let writer = Arc::new(nrr_diagnostics::LogWriter::open(
            nrr_diagnostics::LogWriterConfig::new(dir.path()),
        ));
        let subscriber =
            tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::LocalResolverUnavailable),
            now_ms(),
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        let ready = center.snapshot(Some("owner"), now_ms());
        assert_eq!(ready.resolver.listener, "ready");
        let at = ready.last_checked_ms.expect("completed check");
        tracing::subscriber::with_default(subscriber, || {
            for time in [at - 1, at - 1, at + 1] {
                let state = center.snapshot(Some("owner"), time);
                assert_eq!(state.status, DnsCompatibilityStatus::NeedsRecheck);
                assert_eq!(state.resolver.listener, "unchecked");
            }
        });
        let lines = std::fs::read_dir(dir.path())
            .expect("log directory")
            .map(|entry| std::fs::read_to_string(entry.expect("log file").path()).expect("log"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            lines
                .matches("diag.event.dns-readiness-clock-invalidated")
                .count(),
            1,
            "{lines}"
        );
    }

    #[test]
    fn an_old_vpn_dial_cannot_certify_a_new_request_for_the_same_browser_and_site() {
        use crate::fake_ip::FlowObserver;
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        let observer = crate::fake_ip::production_ports::CompositeFlowObserver::new(vec![
            Arc::new(crate::fake_ip::NoopFlowObserver),
            Arc::new(DnsCompatibilityFlowObserver {
                center: Arc::clone(&center),
                owners: Arc::new(Identity(Some(("owner".to_owned(), "browser".to_owned())))),
                routing: Arc::new(|| Some("owner".to_owned())),
                served: Arc::new(|| vec!["owner".to_owned()]),
                sources: Arc::new(Sources),
            }),
        ]);
        let target = crate::fake_ip::UpstreamTarget::at(
            "site.example".to_owned(),
            "192.0.2.1:443".parse().expect("target"),
            nrr_shared::RouteRole::Secondary,
        );
        let client = "127.0.0.1:40000".parse().expect("client");
        let fake = "198.18.0.1:443".parse().expect("fake");
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        let old_dial_generation = observer.network_generation();
        network.fire();
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            old_dial_generation,
            Some("10.8.0.2".parse().expect("source")),
        );
        assert_ne!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified,
            "a socket dialed on the old network cannot satisfy a new browser check"
        );
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            None,
            Some("10.8.0.2".parse().expect("source")),
        );
        assert_ne!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            observer.network_generation(),
            Some("10.8.0.2".parse().expect("source")),
        );
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn interrupted_first_observation_schedules_a_fresh_read_without_reviving_the_ticket() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        center.attach_secondary_status(Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("release")
                .recv_timeout(Duration::from_secs(5));
            Some(true)
        }));
        let ticket = center
            .request_observation("owner")
            .expect("first diagnostic");
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("first read");
        network.fire();
        assert!(center.request_observation("owner").is_none());
        {
            let mut states = center.principals.lock().expect("owners");
            let state = states.get_mut("owner").expect("owner");
            assert!(state.last_checked_ms.is_none());
            state.last_recheck = Some(Instant::now() - RECHECK_COOLDOWN);
        }
        release_tx.send(()).expect("release first read");
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("automatic retry");
        let previous = center
            .observation_status("owner", &ticket)
            .expect("old ticket");
        assert_eq!(previous.status, DnsObservationStatus::Invalidated);
        assert!(previous.readiness.is_none());
        release_tx.send(()).expect("release automatic read");
    }

    #[test]
    fn one_observation_can_join_only_the_current_automatic_dns_read() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        center.attach_secondary_status(Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("release")
                .recv_timeout(Duration::from_secs(5));
            Some(false)
        }));
        {
            let mut states = center.principals.lock().expect("owners");
            let state = states.entry("owner".into()).or_default();
            state.last_checked_ms = Some(now_ms());
            state.last_recheck = Some(Instant::now() - RECHECK_COOLDOWN);
            state.network_invalidated = true;
        }
        let first = center
            .request_recheck_mode("owner", false, false)
            .expect("automatic");
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("automatic read");
        network.fire();
        assert!(
            center.request_observation("owner").is_none(),
            "old generation"
        );
        center
            .principals
            .lock()
            .expect("owners")
            .get_mut("owner")
            .expect("owner")
            .last_recheck = Some(Instant::now() - RECHECK_COOLDOWN);
        release_tx.send(()).expect("release old read");
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("fresh read");
        let (worker_id, cooldown) = {
            let states = center.principals.lock().expect("owners");
            let state = states.get("owner").expect("owner");
            (state.sequence, state.last_recheck)
        };
        let ticket = center
            .request_observation("owner")
            .expect("join automatic read");
        assert_ne!(ticket.check_id, first);
        assert_ne!(ticket.check_id, worker_id);
        assert_eq!(
            center
                .principals
                .lock()
                .expect("owners")
                .get("owner")
                .expect("owner")
                .last_recheck,
            cooldown
        );
        assert!(center.observation_status("other", &ticket).is_none());
        assert!(
            center.request_observation("owner").is_none(),
            "second waiter"
        );
        assert!(!center.request_recheck("owner"));
        release_tx.send(()).expect("finish read");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let response = center
                .observation_status("owner", &ticket)
                .expect("joined ticket");
            if response.status != DnsObservationStatus::Pending {
                assert_eq!(response.status, DnsObservationStatus::Complete);
                assert_eq!(response.secondary_readiness, Some(false));
                break;
            }
            assert!(Instant::now() < deadline, "joined read did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(center.request_observation("owner").is_none(), "cooldown");
        assert!(entered_rx.try_recv().is_err(), "unexpected extra worker");
        assert!(center.last_recovery.lock().expect("recovery").is_none());
    }

    #[test]
    fn a_network_notice_rechecks_previous_dns_diagnostics_without_another_click() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        let controller = Arc::new(crate::dns_resolver_service::DnsResolverController::default());
        controller.set_factory(Arc::new(|| {
            Err(crate::dns_resolver_service::ArmRefusal::Unavailable)
        }));
        controller.start();
        assert_eq!(
            controller.inspect_readiness_observed().listener_status(),
            crate::dns_resolver_service::DnsReadinessStatus::Unavailable
        );
        center.attach_resolver(Arc::clone(&controller));
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::LocalResolverUnavailable),
            now_ms(),
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        center
            .principals
            .lock()
            .expect("principals")
            .get_mut("owner")
            .expect("owner")
            .last_recheck = Some(Instant::now() - Duration::from_secs(31));
        let (checked_tx, checked_rx) = std::sync::mpsc::channel();
        center.attach_secondary_status(Arc::new(move |_| {
            let _ = checked_tx.send(());
            Some(false)
        }));
        network.fire();
        checked_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("previously checked owner gets an automatic diagnostic recheck");
        assert!(center
            .last_recovery
            .lock()
            .expect("recovery timestamp")
            .is_none());
    }

    #[test]
    fn network_flaps_cannot_start_a_second_recheck_while_the_browser_port_is_stuck() {
        struct BlockedSettings {
            entered: std::sync::mpsc::Sender<()>,
            release: Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl nrr_platform_api::browser_dns_settings::BrowserDnsSettingsPort for BlockedSettings {
            fn inspect(
                &self,
                _: &str,
            ) -> Vec<nrr_shared::browser_dns_settings::BrowserDnsSettingsDto> {
                let _ = self.entered.send(());
                let _ = self
                    .release
                    .lock()
                    .expect("release")
                    .recv_timeout(Duration::from_secs(5));
                Vec::new()
            }
        }
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (network, _watch) = watch_network(&center);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        center.attach_browser_settings(Arc::new(BlockedSettings {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        }));
        assert!(center.request_recheck("owner"));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("first worker entered the blocked port");
        assert!(
            center.request_observation("owner").is_none(),
            "manual recovery"
        );
        network.fire();
        {
            let mut states = center.principals.lock().expect("principals");
            states.get_mut("owner").expect("owner").last_recheck =
                Some(Instant::now() - Duration::from_secs(31));
        }
        let second_started = center.request_recheck("owner");
        let _ = release_tx.send(());
        let _ = release_tx.send(());
        assert!(!second_started, "a network change and elapsed cooldown cannot stack workers behind a stuck browser port");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Arc::strong_count(&center) != 1 {
            assert!(Instant::now() < deadline, "the old worker did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            center.request_recheck("owner"),
            "the old worker releases its permit after actually finishing"
        );
        let _ = release_tx.send(());
    }

    #[test]
    fn another_user_and_an_anonymous_client_never_read_the_browsers_conflict() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            10,
        );
        assert_eq!(center.snapshot(Some("owner"), 11).issues.len(), 1);
        assert!(center.snapshot(Some("other"), 11).issues.is_empty());
        assert!(center.snapshot(None, 11).issues.is_empty());
        assert_eq!(
            center.snapshot(None, 11).status,
            DnsCompatibilityStatus::Unchecked
        );
    }

    #[test]
    fn a_resolver_contact_alone_never_claims_the_programs_connection_is_broken() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::ResolverContact),
            10,
        );
        assert_eq!(
            center.snapshot(Some("owner"), 11).status,
            DnsCompatibilityStatus::Unchecked
        );
    }

    #[test]
    fn a_new_failure_immediately_after_recovery_never_leaves_the_client_showing_verified() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let events = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let subscription = events.subscribe_as("gui".to_owned(), Some("owner".to_owned()), None);
        center.attach_events(Arc::clone(&events));
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            10,
        );
        center.observe("owner", "browser", Observation::BrowserPathVerified, 20);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            21,
        );
        let pushed = events.peek_pending_for(&subscription.subscription_id, 10);
        let states: Vec<_> = pushed
            .iter()
            .filter_map(|event| match &event.event {
                StatusUpdateEvent::DnsCompatibilityChanged { state, .. } => Some(state.status),
                _ => None,
            })
            .collect();
        assert_eq!(states.last(), Some(&DnsCompatibilityStatus::Limited),
            "a new confirmed failure must revoke the client's verified state even inside the notification throttle");
    }

    #[test]
    fn a_single_new_program_inside_the_push_window_is_eventually_published() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let events = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let subscription = events.subscribe_as("gui".to_owned(), Some("owner".to_owned()), None);
        center.attach_events(Arc::clone(&events));
        let at = now_ms();
        center.observe(
            "owner",
            "first-browser",
            Observation::Problem(Reason::OurDnsBlock),
            at,
        );
        center.observe(
            "owner",
            "second-browser",
            Observation::Problem(Reason::OurDnsBlock),
            at,
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let pending = events.peek_pending_for(&subscription.subscription_id, 20);
            if pending.iter().any(|event| {
                matches!(&event.event,
                StatusUpdateEvent::DnsCompatibilityChanged { state, .. }
                    if state.issues.iter().any(|issue| issue.program == "second-browser"))
            }) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "a one-shot program failure cannot disappear inside the notification throttle"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_success_in_another_program_is_not_a_verified_browser_recovery() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "other-program",
            Observation::BrowserPathVerified,
            10,
        );
        assert_eq!(
            center.snapshot(Some("owner"), 11).status,
            DnsCompatibilityStatus::Unchecked
        );
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            20,
        );
        center.observe(
            "owner",
            "other-program",
            Observation::BrowserPathVerified,
            30,
        );
        assert_eq!(center.snapshot(Some("owner"), 31).issues.len(), 1);
    }

    #[test]
    fn a_service_restart_starts_unchecked_and_users_do_not_share_a_recheck_budget() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        assert_eq!(
            center.snapshot(Some("owner"), 10).status,
            DnsCompatibilityStatus::Unchecked
        );
        assert!(center.request_recheck("owner"));
        assert!(!center.request_recheck("owner"));
        assert!(center.request_recheck("another-owner"));
    }

    struct Identity(Option<(String, String)>);
    impl nrr_platform_api::FlowOwnerLookup for Identity {
        fn owner_image_name(
            &self,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> Option<String> {
            None
        }
        fn owner_identity(
            &self,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> Option<(String, String)> {
            self.0.clone()
        }
    }

    struct Sources;
    impl crate::production_auto_rule_probe::EgressSources for Sources {
        fn egress_source_ips(
            &self,
            _: &str,
        ) -> (Option<std::net::Ipv4Addr>, Option<std::net::Ipv4Addr>) {
            (None, Some(std::net::Ipv4Addr::new(10, 8, 0, 2)))
        }
    }

    #[test]
    fn an_unrequested_background_connection_does_not_resolve_the_browsers_dns_issue() {
        use crate::fake_ip::FlowObserver;
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let program = "/browser/chrome";
        center.observe(
            "owner",
            program,
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        let observer = DnsCompatibilityFlowObserver {
            center: Arc::clone(&center),
            owners: Arc::new(Identity(Some(("owner".to_owned(), program.to_owned())))),
            routing: Arc::new(|| Some("owner".to_owned())),
            served: Arc::new(|| vec!["owner".to_owned()]),
            sources: Arc::new(Sources),
        };
        let target = crate::fake_ip::UpstreamTarget::at(
            "background.example".to_owned(),
            "192.0.2.1:443".parse().expect("upstream"),
            nrr_shared::RouteRole::Secondary,
        );
        observer.on_upstream_connected(
            "127.0.0.1:40000".parse().expect("client"),
            "198.18.0.1:443".parse().expect("fake"),
            &target,
            observer.network_generation(),
            Some("10.8.0.2".parse().expect("source")),
        );
        let state = center.snapshot(Some("owner"), now_ms());
        assert!(
            state
                .issues
                .iter()
                .any(|issue| issue.program == program && issue.reason == "our-dns-block"),
            "an unrelated background connection cannot establish recovery of the requested site"
        );
        assert_ne!(state.status, DnsCompatibilityStatus::Verified);
    }

    #[test]
    fn a_local_accept_an_unknown_owner_and_a_wrong_route_never_clear_a_browser_failure() {
        use crate::fake_ip::FlowObserver;
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let program = "/browser/chrome";
        center.observe(
            "owner",
            program,
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        center.arm_browser_confirmation("owner", "site.example", nrr_shared::RouteRole::Secondary);
        let mut observer = DnsCompatibilityFlowObserver {
            center: Arc::clone(&center),
            owners: Arc::new(Identity(None)),
            routing: Arc::new(|| Some("owner".to_owned())),
            served: Arc::new(|| vec!["owner".to_owned()]),
            sources: Arc::new(Sources),
        };
        let client = "127.0.0.1:40000".parse().expect("client");
        let fake = "198.18.0.1:443".parse().expect("fake");
        let mut target = crate::fake_ip::UpstreamTarget::at(
            "site.example".to_owned(),
            "192.0.2.1:443".parse().expect("upstream"),
            nrr_shared::RouteRole::Secondary,
        );
        observer.on_flow_opened(client, fake, "site.example", None);
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            observer.network_generation(),
            Some("10.8.0.2".parse().expect("source")),
        );
        assert_eq!(center.snapshot(Some("owner"), now_ms()).issues.len(), 1);
        observer.owners = Arc::new(Identity(Some(("owner".to_owned(), program.to_owned()))));
        target.book_route = Some(nrr_shared::RouteRole::Primary);
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            observer.network_generation(),
            Some("10.8.0.2".parse().expect("source")),
        );
        assert_eq!(center.snapshot(Some("owner"), now_ms()).issues.len(), 1);
        target.book_route = Some(nrr_shared::RouteRole::Secondary);
        observer.on_upstream_connected(
            client,
            fake,
            &target,
            observer.network_generation(),
            Some("10.8.0.2".parse().expect("source")),
        );
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn a_requested_site_confirms_only_its_exact_host_route_and_actual_program() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        center.observe(
            "owner",
            "/browser/firefox",
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        assert!(!center.confirm_browser_path(
            "owner",
            "/browser/chrome",
            "background.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        assert!(!center.confirm_browser_path(
            "owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Primary,
            now_ms()
        ));
        assert!(!center.confirm_browser_path(
            "another-owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        assert!(center.confirm_browser_path(
            "owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        let state = center.snapshot(Some("owner"), now_ms());
        assert_eq!(state.issues.len(), 1);
        assert_eq!(state.issues[0].program, "/browser/firefox");
        assert_eq!(state.verified_program.as_deref(), Some("/browser/chrome"));
    }

    #[test]
    fn a_site_confirmation_after_restart_publishes_context_before_its_actual_program_proof() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let events = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let subscription = events.subscribe_as("gui".to_owned(), Some("owner".to_owned()), None);
        center.attach_events(Arc::clone(&events));
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary
        ));
        let pending = center.snapshot(Some("owner"), now_ms());
        assert_eq!(pending.status, DnsCompatibilityStatus::Unchecked);
        assert!(!pending.instance_id.is_empty());
        assert!(center.confirm_browser_path(
            "owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        let ready = center.snapshot(Some("owner"), now_ms());
        assert_eq!(ready.status, DnsCompatibilityStatus::Verified);
        assert_eq!(ready.verified_program.as_deref(), Some("/browser/chrome"));
        assert!(ready.sequence > pending.sequence);
        let pushed = events.peek_pending_for(&subscription.subscription_id, 10);
        let states: Vec<_> = pushed
            .iter()
            .filter_map(|event| match &event.event {
                StatusUpdateEvent::DnsCompatibilityChanged { state, .. } => Some(state.status),
                _ => None,
            })
            .collect();
        assert_eq!(
            states,
            vec![
                DnsCompatibilityStatus::Unchecked,
                DnsCompatibilityStatus::Verified
            ]
        );
    }

    #[test]
    fn a_cached_requested_site_connection_does_not_erase_a_strict_browser_mode() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::StrictBrowserDns),
            now_ms(),
        );
        center.arm_browser_confirmation("owner", "site.example", nrr_shared::RouteRole::Secondary);
        assert!(center.confirm_browser_path(
            "owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        let state = center.snapshot(Some("owner"), now_ms());
        assert_eq!(state.status, DnsCompatibilityStatus::Limited);
        assert_eq!(state.issues[0].reason, "strict-browser-dns");
    }

    fn blocked_browser_row() -> crate::conn_observation_consumer::ConnectionTraceRecord {
        use nrr_platform_api::conn_observe::egress::{EgressInterface, EgressRole};
        use nrr_platform_api::conn_observe::{ConnectionVerdict, TransportProtocol};
        crate::conn_observation_consumer::ConnectionTraceRecord {
            process_path: Some("/browser/chrome".to_owned()),
            user_sid: Some("owner".to_owned()),
            protocol: TransportProtocol::Tcp,
            local: "192.0.2.2:40000".parse().expect("local"),
            remote: "1.1.1.1:443".parse().expect("remote"),
            egress: EgressInterface {
                ifindex: 1,
                role: EgressRole::Primary,
            },
            verdict: ConnectionVerdict::Block,
            blocked_by_nrr: Some(true),
            nrr_drop_spec_id: Some(42),
            nrr_block_reason: Some("dns-lockdown"),
            observed_unix_ms: Some(now_ms()),
            remote_names: None,
        }
    }

    #[test]
    fn foreign_filter_dropping_system_dns_loopback_invalidates_stale_browser_proof() {
        use nrr_platform_api::conn_observe::{ConnectionVerdict, TransportProtocol};

        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        let at = now_ms();
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::ResolverContact),
            at,
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        let proof_at = now_ms().saturating_add(10);
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::BrowserPathVerified,
            proof_at,
        );
        assert_eq!(
            center.snapshot(Some("owner"), proof_at).status,
            DnsCompatibilityStatus::Verified
        );

        let mut drop = blocked_browser_row();
        drop.user_sid = Some("S-1-5-20".to_owned());
        drop.process_path = Some(r"C:\Windows\System32\svchost.exe".to_owned());
        drop.protocol = TransportProtocol::Udp;
        drop.local = "127.0.0.1:41000".parse().expect("local");
        drop.remote = "127.0.0.1:53".parse().expect("resolver");
        drop.verdict = ConnectionVerdict::Block;
        drop.blocked_by_nrr = Some(false);
        drop.nrr_drop_spec_id = None;
        drop.nrr_block_reason = None;
        let drop_at = proof_at.saturating_add(10);
        drop.observed_unix_ms = Some(drop_at);
        center.observe_connection(&drop, drop_at);

        assert_ne!(
            center.snapshot(Some("owner"), drop_at).status,
            DnsCompatibilityStatus::Verified,
            "a foreign WFP block of system DNS on loopback invalidates an older proof, even when the event belongs to a service account"
        );
    }

    #[test]
    fn a_confirmed_system_probe_survives_only_independent_readiness_changes() {
        use crate::dns_resolver_service::{DnsReadinessSnapshot, DnsReadinessStatus::*};
        use DnsReadinessObservation::{Current, Superseded};

        let initial = DnsReadinessSnapshot {
            instance_id: Some(11),
            listener: Ready,
            redirect: Ready,
            upstream: Ready,
        };
        let before = Current(initial);
        for changed in [
            Current(DnsReadinessSnapshot {
                instance_id: Some(12),
                ..initial
            }),
            Current(DnsReadinessSnapshot {
                redirect: Unavailable,
                ..initial
            }),
            Superseded { instance_id: 11 },
        ] {
            assert_eq!(
                system_probe_result(before, changed, SystemDnsPathStatus::Reachable).system_path,
                SystemDnsPathStatus::Unchecked
            );
        }

        // Losing the secondary upstream cannot undo a nonce returned locally.
        let disconnected = Current(DnsReadinessSnapshot {
            upstream: Unavailable,
            ..initial
        });
        let result = system_probe_result(before, disconnected, SystemDnsPathStatus::Reachable);
        assert_eq!(result.upstream, "unavailable");
        assert_eq!(result.system_path, SystemDnsPathStatus::Reachable);
        let udp_blocked = Current(DnsReadinessSnapshot {
            listener: Unavailable,
            ..initial
        });
        assert_eq!(
            system_probe_result(udp_blocked, before, SystemDnsPathStatus::Reachable).system_path,
            SystemDnsPathStatus::Reachable
        );
    }

    #[test]
    fn a_dns_answer_only_proves_the_system_path_if_the_listener_saw_the_request() {
        use nrr_platform_api::dns::ResolvedRecord;

        struct TestSystemDns {
            center: Weak<DnsCompatibilityCenter>,
            reaches_listener: bool,
            gets_reply: bool,
        }

        impl DnsResolverPort for TestSystemDns {
            fn resolve(
                &self,
                hostname: &str,
                _: AddressFamily,
            ) -> Result<ResolvedRecord, DnsResolverError> {
                if self.reaches_listener {
                    let center = self.center.upgrade().expect("center");
                    assert!(!center.receive_system_probe("another.nrr-dns-check.test"));
                    assert!(center.receive_system_probe(hostname));
                }
                if self.gets_reply {
                    Ok(ResolvedRecord {
                        canonical_hostname: hostname.to_owned(),
                        addresses: vec![SYSTEM_PROBE_REPLY.into()],
                        ttl_seconds: Some(0),
                    })
                } else {
                    Err(DnsResolverError::Timeout {
                        hostname: hostname.to_owned(),
                    })
                }
            }
        }

        for (arrived, answered, expected) in [
            (true, true, SystemDnsPathStatus::Reachable),
            (false, true, SystemDnsPathStatus::Unchecked),
            (true, false, SystemDnsPathStatus::ReplyUnconfirmed),
            (false, false, SystemDnsPathStatus::RequestUnseen),
        ] {
            let center = Arc::new(DnsCompatibilityCenter::default());
            center.attach_system_dns(Arc::new(TestSystemDns {
                center: Arc::downgrade(&center),
                reaches_listener: arrived,
                gets_reply: answered,
            }));
            assert_eq!(center.check_system_dns(), expected);
            assert!(center.system_probe.lock().expect("probe").is_none());
        }
    }

    #[test]
    fn a_parallel_dns_drop_limits_compatibility_without_erasing_the_confirmed_system_reply() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        let generation = center.network_generation.load(Ordering::Relaxed);
        let at = now_ms();
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            at - 2,
        );
        center.observe("owner", "browser", Observation::BrowserPathVerified, at - 1);
        assert_eq!(
            center.snapshot(Some("owner"), at).status,
            DnsCompatibilityStatus::Verified
        );

        let ticket = DnsObservationTicket {
            instance_id: center.instance_id().to_owned(),
            check_id: center.next_sequence(),
        };
        {
            let mut states = center.principals.lock().expect("principals");
            let state = states.get_mut("owner").expect("owner");
            state.recheck_active = true;
            state.check_started_ms = Some(at);
            state.observation = Some(ObservationRecord {
                check_id: ticket.check_id,
                generation,
                started: Instant::now(),
                completed_sequence: None,
                clock_invalidated: false,
            });
        }
        center.observe_system_dns_drop(at, at);
        let mut confirmed = ready_dns();
        confirmed.system_path = SystemDnsPathStatus::Reachable;
        center.finish_recheck("owner", generation, confirmed, Vec::new(), Some(true));

        let snapshot = center.snapshot(Some("owner"), now_ms());
        let reply = center
            .observation_status("owner", &ticket)
            .expect("current ticket");
        assert_eq!(reply.status, DnsObservationStatus::Complete);
        assert_eq!(snapshot.status, DnsCompatibilityStatus::Limited);
        assert!(snapshot.verified_program.is_none());
        assert_eq!(
            reply.readiness.expect("completed check").system_path,
            SystemDnsPathStatus::Reachable
        );
        assert_eq!(
            snapshot.resolver.system_path,
            SystemDnsPathStatus::Reachable
        );

        let later = snapshot.last_checked_ms.expect("completion time") + 1;
        center.observe_system_dns_drop(later, later);
        assert_eq!(
            center.snapshot(Some("owner"), later).resolver.system_path,
            SystemDnsPathStatus::FilterBlock
        );
    }

    #[test]
    fn a_foreign_dns_drop_is_visible_without_an_existing_browser_incident() {
        use nrr_platform_api::conn_observe::{ConnectionVerdict, TransportProtocol};

        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        center
            .principals
            .lock()
            .expect("principals")
            .entry("owner".to_owned())
            .or_default();
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );

        let mut drop = blocked_browser_row();
        drop.user_sid = Some("S-1-5-20".to_owned());
        drop.process_path = Some(r"C:\Windows\System32\svchost.exe".to_owned());
        drop.protocol = TransportProtocol::Udp;
        drop.local = "127.0.0.1:41000".parse().expect("local");
        drop.remote = "127.0.0.1:53".parse().expect("resolver");
        drop.verdict = ConnectionVerdict::Block;
        drop.blocked_by_nrr = Some(false);
        let at = now_ms().saturating_add(10);
        drop.observed_unix_ms = Some(at);
        center.observe_connection(&drop, at);

        let result = center.snapshot(Some("owner"), at);
        assert_eq!(
            result.status,
            DnsCompatibilityStatus::Limited,
            "a live DNS filter conflict is visible even before a browser has reported an issue"
        );
        assert_eq!(
            result.resolver.system_path,
            SystemDnsPathStatus::FilterBlock
        );
        assert!(
            result.issues.is_empty(),
            "a machine DNS drop names no user process"
        );
        let mut direct_check_blocked = ready_dns();
        direct_check_blocked.listener = "unavailable".to_owned();
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            direct_check_blocked,
            Vec::new(),
            Some(true),
        );
        let blocked = center.snapshot(Some("owner"), at);
        assert_eq!(
            blocked.resolver.system_path,
            SystemDnsPathStatus::FilterBlock
        );
        assert_eq!(
            blocked.resolver.listener, "unchecked",
            "a blocked listener probe cannot diagnose a dead listener"
        );
        assert_ne!(
            center
                .snapshot(Some("owner"), at + DNS_DROP_FRESH_MS + 1)
                .resolver
                .system_path,
            SystemDnsPathStatus::FilterBlock
        );
        assert!(center.snapshot(Some("other"), at).issues.is_empty());
    }

    #[test]
    fn an_old_system_dns_drop_does_not_erase_a_new_browser_proof() {
        use nrr_platform_api::conn_observe::{ConnectionVerdict, TransportProtocol};
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        let at = now_ms();
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::ResolverContact),
            at,
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        let proof_at = now_ms().saturating_add(20);
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::BrowserPathVerified,
            proof_at,
        );
        let mut drop = blocked_browser_row();
        drop.user_sid = Some("S-1-5-20".to_owned());
        drop.protocol = TransportProtocol::Udp;
        drop.local = "127.0.0.1:41000".parse().expect("local");
        drop.remote = "127.0.0.1:53".parse().expect("resolver");
        drop.verdict = ConnectionVerdict::Block;
        drop.blocked_by_nrr = Some(false);
        drop.observed_unix_ms = Some(proof_at - 1);
        center.observe_connection(&drop, proof_at);
        assert_eq!(
            center.snapshot(Some("owner"), proof_at).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn system_dns_drop_while_browser_confirmation_is_in_flight_rejects_its_old_result() {
        use nrr_platform_api::conn_observe::{ConnectionVerdict, TransportProtocol};

        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        let at = now_ms();
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::ResolverContact),
            at,
        );
        assert!(center.arm_browser_confirmation(
            "owner",
            "site.example",
            nrr_shared::RouteRole::Secondary,
        ));
        let generation = center.network_generation.load(Ordering::Relaxed);
        let mut drop = blocked_browser_row();
        drop.user_sid = Some("S-1-5-20".to_owned());
        drop.protocol = TransportProtocol::Udp;
        drop.local = "127.0.0.1:41000".parse().expect("local");
        drop.remote = "127.0.0.1:53".parse().expect("resolver");
        drop.verdict = ConnectionVerdict::Block;
        drop.blocked_by_nrr = Some(false);
        drop.observed_unix_ms = Some(at.saturating_add(1));
        center.observe_connection(&drop, at.saturating_add(1));
        assert!(!center.confirm_browser_path_in_generation(
            "owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            at.saturating_add(2),
            generation,
        ));
    }

    #[test]
    fn a_queued_old_dns_block_does_not_erase_a_newer_browser_path_proof() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let at = now_ms();
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::OurDnsBlock),
            at - 30,
        );
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::BrowserPathVerified,
            at - 20,
        );
        let mut queued = blocked_browser_row();
        queued.observed_unix_ms = Some(at - 25);
        center.observe_connection(&queued, at);
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified,
            "a queued block older than the successful browser connection cannot revoke that proof"
        );
    }

    #[test]
    fn a_delayed_problem_push_does_not_invent_a_clock_rollback() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        center.attach_events(Arc::new(crate::ipc_handlers::event_bus::EventBus::new()));
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        let at = center
            .snapshot(Some("owner"), now_ms())
            .last_checked_ms
            .expect("ready");
        center.observe(
            "owner",
            "another",
            Observation::Problem(Reason::OurDnsBlock),
            at - 5_000,
        );
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).resolver.listener,
            "ready"
        );
    }

    #[test]
    fn a_fresh_dns_ticket_after_clock_rollback_cannot_revive_old_browser_proof() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            ready_dns(),
            Vec::new(),
            Some(true),
        );
        let at = now_ms();
        center.observe("owner", "browser", Observation::BrowserPathVerified, at);
        let before = center.snapshot(Some("owner"), at);
        assert_eq!(before.status, DnsCompatibilityStatus::Verified);
        assert_eq!(before.resolver.listener, "ready");
        assert_eq!(
            center.snapshot(Some("owner"), at - 1).status,
            DnsCompatibilityStatus::NeedsRecheck
        );
        center.attach_secondary_status(Arc::new(|_| Some(false)));
        let ticket = center.request_observation("owner").expect("fresh read");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let reply = center.observation_status("owner", &ticket).expect("ticket");
            if reply.status != DnsObservationStatus::Pending {
                assert_eq!(reply.status, DnsObservationStatus::Complete);
                assert_eq!(reply.secondary_readiness, Some(false));
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let after = center.snapshot(Some("owner"), now_ms());
        assert_ne!(after.status, DnsCompatibilityStatus::Verified);
        assert!(after.verified_program.is_none());
        assert!(center.last_recovery.lock().expect("recovery").is_none());
    }

    #[test]
    fn a_clock_rollback_during_a_dns_read_discards_the_in_flight_result() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        center.attach_secondary_status(Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("release")
                .recv_timeout(Duration::from_secs(3));
            Some(true)
        }));
        let ticket = center.request_observation("owner").expect("read");
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("probe");
        let at = now_ms();
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            at,
        );
        assert_eq!(
            center.snapshot(Some("owner"), at - 1).status,
            DnsCompatibilityStatus::NeedsRecheck
        );
        release_tx.send(()).expect("release");
        let deadline = Instant::now() + Duration::from_secs(3);
        while center.principals.lock().expect("owners")["owner"].recheck_active {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let reply = center
            .observation_status("owner", &ticket)
            .expect("old ticket");
        assert_eq!(reply.status, DnsObservationStatus::Invalidated);
        assert!(reply.readiness.is_none());
        assert!(center
            .snapshot(Some("owner"), now_ms())
            .last_checked_ms
            .is_none());
    }

    #[test]
    fn a_clock_rollback_never_repaints_old_browser_proof_when_the_clock_catches_up() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let at = now_ms();
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::OurDnsBlock),
            at - 10,
        );
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::BrowserPathVerified,
            at,
        );
        let first = center.snapshot(Some("owner"), at);
        let rolled_back = center.snapshot(Some("owner"), at - 1);
        assert_eq!(rolled_back.status, DnsCompatibilityStatus::NeedsRecheck);
        assert!(rolled_back.sequence > first.sequence);
        let caught_up = center.snapshot(Some("owner"), at + 1);
        assert_eq!(caught_up.status, DnsCompatibilityStatus::NeedsRecheck);
        assert_eq!(caught_up.sequence, rolled_back.sequence);
        center.arm_browser_confirmation("owner", "site.example", nrr_shared::RouteRole::Secondary);
        assert!(center.confirm_browser_path(
            "owner",
            "/browser/chrome",
            "site.example",
            nrr_shared::RouteRole::Secondary,
            now_ms()
        ));
        assert_eq!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
        let after_proof = now_ms();
        center.observe(
            "owner",
            "/browser/chrome",
            Observation::Problem(Reason::OurDnsBlock),
            after_proof.saturating_sub(60_000),
        );
        assert_eq!(
            center.snapshot(Some("owner"), after_proof + 1).status,
            DnsCompatibilityStatus::NeedsRecheck
        );
    }

    #[test]
    fn muting_the_popup_keeps_the_owner_scoped_full_program_issue_and_its_push() {
        use nrr_domain::block_notice::{BlockAttempt, BlockReason, Mute, MuteScope};
        let events = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let subscription = events.subscribe_as("gui".to_owned(), Some("owner".to_owned()), None);
        let notices = crate::block_notice_center::BlockNoticeCenter::new()
            .with_event_bus(Arc::clone(&events))
            .with_mute_loader(Arc::new(|_| vec![Mute::forever(MuteScope::All)]));
        let center = notices.dns_compatibility();
        let ring = crate::conn_observation_consumer::ConnectionTraceRing::new(8);
        ring.attach_dns_compatibility(Arc::clone(&center));
        notices.record(
            "owner",
            &BlockAttempt {
                host: None,
                dest: "1.1.1.1".to_owned(),
                app: Some("chrome".to_owned()),
                reason: BlockReason::DnsLockdown,
            },
        );
        notices.reload_mutes("owner");
        ring.push(blocked_browser_row());
        let state = center.snapshot(Some("owner"), now_ms());
        assert_eq!(state.issues.len(), 1);
        assert_eq!(state.issues[0].program, "/browser/chrome");
        assert_eq!(state.issues[0].reason, "our-dns-block");
        assert!(center
            .snapshot(Some("another-owner"), now_ms())
            .issues
            .is_empty());
        let pushed = events.peek_pending_for(&subscription.subscription_id, 20);
        assert!(pushed.iter().any(|event| matches!(
            &event.event,
            StatusUpdateEvent::DnsCompatibilityChanged { .. }
        )));
        assert!(!pushed
            .iter()
            .any(|event| matches!(&event.event, StatusUpdateEvent::BlockNoticeRaised { .. })));
        let mut anonymous = blocked_browser_row();
        anonymous.user_sid = None;
        ring.push(anonymous);
        assert!(center.snapshot(None, now_ms()).issues.is_empty());
    }

    #[test]
    fn a_known_resolvers_shared_https_address_proves_no_browser_failure() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        let mut record = blocked_browser_row();
        record.blocked_by_nrr = None;
        record.nrr_block_reason = None;
        record.verdict = nrr_platform_api::conn_observe::ConnectionVerdict::Unknown;
        center.observe_connection(&record, now_ms());
        let state = center.snapshot(Some("owner"), now_ms());
        assert_eq!(state.status, DnsCompatibilityStatus::Unchecked);
        assert_eq!(state.issues[0].evidence, "suspected");
    }

    #[test]
    fn an_evicted_principals_next_episode_cannot_reuse_an_older_snapshot_sequence() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            1,
        );
        let first = center.snapshot(Some("owner"), 1);
        for index in 0..MAX_PRINCIPALS {
            center.observe(
                &format!("other-{index}"),
                "browser",
                Observation::Problem(Reason::OurDnsBlock),
                2 + index as u64,
            );
        }
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            100,
        );
        let next = center.snapshot(Some("owner"), 100);
        assert_eq!(first.instance_id, next.instance_id);
        assert!(next.sequence > first.sequence);
    }

    #[test]
    fn unavailable_entropy_never_certifies_a_browser_recovery() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center
            .instance_id
            .set(String::new())
            .expect("uninitialized identity");
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            10,
        );
        center.observe("owner", "browser", Observation::BrowserPathVerified, 20);
        assert_ne!(
            center.snapshot(Some("owner"), 20).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn ready_components_without_a_system_reply_do_not_clear_a_resolver_outage() {
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_network, _watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::LocalResolverUnavailable),
            now_ms(),
        );
        let generation = center.network_generation.load(Ordering::Relaxed);
        center.finish_recheck("owner", generation, ready_dns(), Vec::new(), Some(true));
        assert!(center
            .snapshot(Some("owner"), now_ms())
            .issues
            .iter()
            .any(|issue| { issue.reason == "local-resolver-unavailable" }));

        let mut confirmed = ready_dns();
        confirmed.system_path = SystemDnsPathStatus::Reachable;
        center.finish_recheck("owner", generation, confirmed, Vec::new(), Some(true));
        assert!(center.snapshot(Some("owner"), now_ms()).issues.is_empty());
        assert_ne!(
            center.snapshot(Some("owner"), now_ms()).status,
            DnsCompatibilityStatus::Verified
        );
    }

    #[test]
    fn successful_system_dns_and_a_saved_off_preference_do_not_certify_the_browser() {
        use nrr_shared::browser_dns_settings::{
            BrowserDnsBrowser, BrowserDnsMode, BrowserDnsSettingsDto,
        };
        let center = Arc::new(DnsCompatibilityCenter::default());
        let (_initial_network, _initial_watch) = watch_network(&center);
        center.observe(
            "owner",
            "browser",
            Observation::Problem(Reason::OurDnsBlock),
            now_ms(),
        );
        let mut browser = BrowserDnsSettingsDto::unavailable(BrowserDnsBrowser::Chrome);
        browser.configured_mode = BrowserDnsMode::Off;
        center.finish_recheck(
            "owner",
            center.network_generation.load(Ordering::Relaxed),
            DnsResolverReadinessDto {
                listener: "ready".to_owned(),
                redirect: "ready".to_owned(),
                upstream: "ready".to_owned(),
                system_path: SystemDnsPathStatus::Reachable,
            },
            vec![browser],
            Some(true),
        );
        let state = center.snapshot(Some("owner"), now_ms());
        assert!(state
            .issues
            .iter()
            .any(|issue| issue.reason == "our-dns-block"));
        assert_ne!(state.status, DnsCompatibilityStatus::Verified);
    }
}
