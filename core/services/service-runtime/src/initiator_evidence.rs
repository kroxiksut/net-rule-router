//! Bounded memory for diagnostic evidence. Producers and readers pass an OS
//! principal captured by the trusted service boundary. No policy or DB path
//! reads this store. The limits are provisional prototype bounds pending load
//! and privacy review. The clock is sampled at the point of store access.

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::initiator_evidence::{
    Completeness, Evidence, Hostname, Link, LinkAssessment, LinkBasis, LinkError, LinkTarget,
    Observation, ObservationId, Source, SCHEMA_VERSION,
};

use crate::boot_clock::BootInstant;

pub const EVIDENCE_TTL: Duration = Duration::from_secs(30);
pub const MAX_PRINCIPALS: usize = 64;
pub const MAX_OBSERVATIONS_PER_PRINCIPAL: usize = 32;
const MAX_LINKS_PER_PRINCIPAL: usize = 32;
const MAX_PRINCIPAL_BYTES: usize = 256;
// IDs are unique across stores in this service process. None are serialized.
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn valid_principal(principal: &UserPrincipal) -> bool {
    let key = principal.as_stored();
    !key.is_empty()
        && key.len() <= MAX_PRINCIPAL_BYTES
        && key != nrr_domain::user_principal::BASELINE_PRINCIPAL
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    InvalidPrincipal,
    UnsupportedSchema,
    Capacity,
}

#[derive(Clone)]
pub struct RecordedObservation {
    pub id: ObservationId,
    pub received: BootInstant,
    pub observation: Observation,
}

impl RecordedObservation {
    fn source(&self) -> Source {
        self.observation.evidence.source()
    }
}

#[derive(Clone, Default)]
struct SourceHealth {
    invalidated_through: Option<ObservationId>,
    dropped: u64,
}

#[derive(Default)]
struct PrincipalEvidence {
    observations: VecDeque<RecordedObservation>,
    links: Vec<Link>,
    health: HashMap<Source, SourceHealth>,
}

impl PrincipalEvidence {
    fn observation(&self, id: ObservationId) -> Option<&RecordedObservation> {
        self.observations.iter().find(|event| event.id == id)
    }

    fn invalidate(&mut self, source: Source, through: ObservationId) {
        self.health.entry(source).or_default().invalidated_through = Some(through);
        let affected = |id| {
            self.observations
                .iter()
                .any(|event| event.id == id && event.source() == source)
        };
        self.links.retain(|link| {
            !affected(link.observation)
                && !matches!(link.target, LinkTarget::Observation(id) if affected(id))
        });
    }

    fn eligible(&self, event: &RecordedObservation) -> bool {
        event.observation.completeness == Completeness::Complete
            && event.observation.observed.is_some()
            && !matches!(event.observation.evidence, Evidence::ServiceProbe { .. })
            && self
                .health
                .get(&event.source())
                .and_then(|health| health.invalidated_through)
                .is_none_or(|through| event.id > through)
    }

    fn prune(&mut self, now: BootInstant) -> bool {
        let before = self.observations.len();
        while self
            .observations
            .front()
            .is_some_and(|event| now.saturating_duration_since(event.received) >= EVIDENCE_TTL)
        {
            let _ = self.observations.pop_front();
        }
        if self.observations.len() == before {
            return before > 0;
        }
        let retained = |id| self.observations.iter().any(|event| event.id == id);
        self.links.retain(|link| {
            retained(link.observation)
                && match link.target {
                    LinkTarget::Observation(id) => retained(id),
                    LinkTarget::Candidate(_) => true,
                }
        });
        !self.observations.is_empty()
    }
}

/// A principal-scoped snapshot for trusted diagnostics. Raw observations are
/// transient and must stay inside the service until a redacted read API exists.
#[derive(Default)]
pub struct EvidenceSnapshot {
    pub observations: Vec<RecordedObservation>,
    pub links: Vec<Link>,
    health: HashMap<Source, SourceHealth>,
}

impl EvidenceSnapshot {
    /// Observations refused by this store. Source-side losses may be unknown.
    pub fn dropped(&self, source: Source) -> u64 {
        self.health.get(&source).map_or(0, |health| health.dropped)
    }
}

/// Short-lived consent and evidence for the active service process.
/// A future source must establish ownership and a trusted event order before
/// feeding this state. It has no production collection entry point yet.
#[derive(Default)]
pub struct DnsEvidenceSession {
    enabled_since: HashMap<UserPrincipal, u64>,
    last_consent_tick: Option<u64>,
    evidence: EvidenceStore,
}

#[derive(Default)]
pub struct DnsEvidenceStatus {
    pub enabled: bool,
    pub observed: usize,
    pub dropped: u64,
}

impl DnsEvidenceSession {
    /// `at` is a tick in the same validated monotonic domain as the producer.
    /// Mutations must sample that clock while holding the session lock. Reject
    /// out-of-order enables, including a tick shared with an earlier mutation.
    /// A repeated enable preserves the existing cutoff. Revocation always wins.
    pub fn set_enabled(&mut self, owner: &UserPrincipal, enabled: bool, at: u64) -> bool {
        if !valid_principal(owner) {
            return false;
        }
        let previous_tick = self.last_consent_tick;
        self.last_consent_tick = Some(previous_tick.map_or(at, |previous| previous.max(at)));
        if enabled {
            if previous_tick.is_some_and(|previous| at <= previous) {
                return false;
            }
            if self.enabled_since.len() == MAX_PRINCIPALS && !self.enabled_since.contains_key(owner)
            {
                return false;
            }
            self.enabled_since.entry(owner.clone()).or_insert(at);
        } else {
            self.enabled_since.remove(owner);
            self.evidence.principals.remove(owner);
        }
        true
    }

    /// The trusted source supplies the verified event owner and tick.
    /// A queued event predating consent never enters the store. Two QPC
    /// samples taken on different threads can be ambiguous within one tick.
    pub fn ingest(
        &mut self,
        owner: &UserPrincipal,
        now: BootInstant,
        event_at: u64,
        observation: Observation,
    ) -> bool {
        self.enabled_since
            .get(owner)
            .and_then(|&since| event_at.checked_sub(since))
            .is_some_and(|distance| distance > 1)
            && observation.evidence.source() == Source::Dns
            && self.evidence.record(owner, now, observation).is_ok()
    }

    pub fn read(&mut self, owner: &UserPrincipal, now: BootInstant) -> DnsEvidenceStatus {
        if !self.enabled_since.contains_key(owner) {
            return DnsEvidenceStatus::default();
        }
        let snapshot = self.evidence.snapshot(owner, now);
        DnsEvidenceStatus {
            enabled: true,
            observed: snapshot.observations.len(),
            dropped: snapshot.dropped(Source::Dns),
        }
    }
}

#[derive(Default)]
pub struct EvidenceStore {
    principals: HashMap<UserPrincipal, PrincipalEvidence>,
    last_clock: Option<BootInstant>,
}

impl EvidenceStore {
    /// Call this from a service timer while collection is enabled to expire
    /// evidence even when there is no traffic or diagnostic reader.
    pub fn prune(&mut self, now: BootInstant) {
        if self.last_clock.is_some_and(|last| last > now) {
            self.principals.clear();
        } else {
            self.principals.retain(|_, bucket| bucket.prune(now));
        }
        self.last_clock = Some(now);
    }

    pub fn record(
        &mut self,
        principal: &UserPrincipal,
        now: BootInstant,
        observation: Observation,
    ) -> Result<ObservationId, RecordError> {
        if !valid_principal(principal) {
            return Err(RecordError::InvalidPrincipal);
        }
        if observation.schema_version != SCHEMA_VERSION {
            return Err(RecordError::UnsupportedSchema);
        }
        self.prune(now);
        if self.principals.len() >= MAX_PRINCIPALS && !self.principals.contains_key(principal) {
            return Err(RecordError::Capacity);
        }
        let source = observation.evidence.source();
        let bucket = self.principals.entry(principal.clone()).or_default();
        if bucket.observations.len() >= MAX_OBSERVATIONS_PER_PRINCIPAL {
            let health = bucket.health.entry(source).or_default();
            health.dropped = health.dropped.saturating_add(1);
            if let Some(last_event) = bucket.observations.back() {
                bucket.invalidate(source, last_event.id);
            }
            return Err(RecordError::Capacity);
        }

        let sequence = SEQUENCE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(RecordError::Capacity)?;
        let id = ObservationId::from_sequence(sequence);
        if observation.completeness == Completeness::Gap {
            bucket.invalidate(source, id);
        }
        bucket.observations.push_back(RecordedObservation {
            id,
            received: now,
            observation,
        });
        Ok(id)
    }

    /// Candidate IDs supplied here must already have been resolved for this
    /// principal by the trusted diagnostic caller. No automatic join is made.
    pub fn record_link(
        &mut self,
        principal: &UserPrincipal,
        now: BootInstant,
        link: Link,
    ) -> Result<(), LinkError> {
        self.prune(now);
        let bucket = self
            .principals
            .get_mut(principal)
            .ok_or(LinkError::MissingObservation)?;
        let from = bucket
            .observation(link.observation)
            .ok_or(LinkError::MissingObservation)?;
        let to = match link.target {
            LinkTarget::Observation(id) if id == from.id => {
                return Err(LinkError::IncompatibleEvidence);
            }
            LinkTarget::Observation(id) => Some(
                bucket
                    .observation(id)
                    .ok_or(LinkError::MissingObservation)?,
            ),
            LinkTarget::Candidate(_) => None,
        };
        if let LinkAssessment::Correlation { basis, .. } = link.assessment {
            if !bucket.eligible(from) || to.is_some_and(|event| !bucket.eligible(event)) {
                return Err(LinkError::IncompleteEvidence);
            }
            if !compatible(basis, &from.observation.evidence, to) {
                return Err(LinkError::IncompatibleEvidence);
            }
        }
        if let Some(existing) = bucket.links.iter_mut().find(|existing| {
            existing.observation == link.observation && existing.target == link.target
        }) {
            *existing = link;
        } else {
            if bucket.links.len() >= MAX_LINKS_PER_PRINCIPAL {
                return Err(LinkError::Capacity);
            }
            bucket.links.push(link);
        }
        Ok(())
    }

    pub fn snapshot(&mut self, principal: &UserPrincipal, now: BootInstant) -> EvidenceSnapshot {
        self.prune(now);
        self.principals
            .get(principal)
            .map_or_else(EvidenceSnapshot::default, |bucket| EvidenceSnapshot {
                observations: bucket.observations.iter().cloned().collect(),
                links: bucket.links.clone(),
                health: bucket.health.clone(),
            })
    }
}

fn compatible(basis: LinkBasis, from: &Evidence, to: Option<&RecordedObservation>) -> bool {
    let target = to.map(|event| &event.observation.evidence);
    match (basis, from, target) {
        (
            LinkBasis::ProcessInstance,
            Evidence::Connection {
                process: Some(a), ..
            },
            Some(Evidence::Connection {
                process: Some(b), ..
            }),
        ) => a == b,
        (
            LinkBasis::BrowserContext,
            Evidence::Browser { context: a, .. },
            Some(Evidence::Browser { context: b, .. }),
        ) => a.instance.is_some() && a.profile.is_some() && a.request.is_some() && a == b,
        (LinkBasis::Hostname, _, Some(target)) => {
            hostname(from).is_some_and(|name| Some(name) == hostname(target))
        }
        // Positive candidate links await a service-owned candidate matcher.
        _ => false,
    }
}

fn hostname(evidence: &Evidence) -> Option<&Hostname> {
    match evidence {
        Evidence::Dns { hostname, .. } => hostname.as_ref(),
        Evidence::Browser { resource, .. } => resource.as_ref(),
        _ => None,
    }
}
