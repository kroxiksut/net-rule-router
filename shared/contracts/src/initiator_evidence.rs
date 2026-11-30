//! Transient initiator evidence. The raw model has no wire or storage codec.
//! The service assigns the observation ID, receipt clock and principal scope.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};

use crate::RouteRole;

pub const SCHEMA_VERSION: u16 = 1;

#[derive(Clone, Eq, PartialEq)]
pub struct Hostname(Box<str>);

impl Hostname {
    pub fn new(raw: &str) -> Option<Self> {
        if raw.len() > 254 {
            return None;
        }
        let name = raw.strip_suffix('.').unwrap_or(raw);
        if name.len() > 253
            || !name.split('.').all(|label| {
                label.len() <= 63 && crate::dns_name::is_learnable_label(label.as_bytes())
            })
        {
            return None;
        }
        Some(Self(name.to_ascii_lowercase().into_boxed_str()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct CandidateId(Box<str>);

impl CandidateId {
    pub fn new(id: &str) -> Option<Self> {
        if id.is_empty() || id.len() > 128 || !crate::dns_name::is_learnable_label(id.as_bytes()) {
            return None;
        }
        Some(Self(id.into()))
    }
}

/// Service-generated and valid only while its process retains the observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ObservationId(NonZeroU64);

impl ObservationId {
    /// Only the service allocator assigns IDs. A transport never accepts these
    /// from peers as proof of provenance or ownership.
    pub fn from_sequence(sequence: NonZeroU64) -> Self {
        Self(sequence)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeDomain {
    UnixEpoch,
    SourceMonotonic,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ObservedTime {
    pub domain: TimeDomain,
    pub millis: u64,
    pub uncertainty_ms: Option<u32>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Completeness {
    Complete,
    Unknown,
    /// Loss, restart, clock discontinuity or another break in the source stream.
    Gap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Source {
    Dns,
    Connection,
    Browser,
    ServiceProbe,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum DnsResult {
    Positive,
    Negative,
    CacheHit,
    NoResponse,
    Unknown,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DnsEvent {
    pub provider: [u8; 16],
    pub event_id: u16,
    pub event_version: u8,
    /// The event header PID, which may name a resolver or another intermediary.
    pub observed_pid: Option<NonZeroU32>,
}

/// Captured start identity for a PID on the same host/boot and under the
/// authenticated principal. An unverified lookup supplies no ProcessInstance.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ProcessInstance {
    pub pid: NonZeroU32,
    pub started: NonZeroU64,
    pub session: Option<u32>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BrowserFamily {
    Chrome,
    Edge,
    Firefox,
    Other,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BrowserContext {
    pub family: BrowserFamily,
    pub instance: Option<NonZeroU64>,
    pub profile: Option<NonZeroU64>,
    pub request: Option<NonZeroU64>,
    pub document: Option<NonZeroU64>,
    /// Adapters preserve valid zero IDs and map missing values and negative
    /// browser sentinels to None.
    pub tab: Option<u64>,
    pub frame: Option<u64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BrowserResourceType {
    MainFrame,
    SubFrame,
    Script,
    Worker,
    Fetch,
    Other,
}

#[derive(Clone, Eq, PartialEq)]
pub enum BrowserPhase {
    Started,
    /// A redirect issued for this request. Only the destination hostname may
    /// be retained. It does not certify a later request or connection.
    Redirect {
        target: Option<Hostname>,
    },
    Completed,
    Failed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ProbeChannel {
    Dns,
    Tcp,
    Tls,
    Http,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ProbeResult {
    Answered,
    Failed,
    Unknown,
}

#[derive(Clone)]
pub enum Evidence {
    Dns {
        hostname: Option<Hostname>,
        result: DnsResult,
        event: Option<DnsEvent>,
    },
    Connection {
        process: Option<ProcessInstance>,
        /// Observed remote endpoint. Sharing a peer is insufficient to link
        /// otherwise distinct process instances or connections.
        peer: Option<SocketAddr>,
    },
    Browser {
        context: BrowserContext,
        resource: Option<Hostname>,
        top_level: Option<Hostname>,
        initiator: Option<Hostname>,
        resource_type: Option<BrowserResourceType>,
        phase: Option<BrowserPhase>,
    },
    /// Always an NRR-owned probe, independently of whose diagnostics use it.
    ServiceProbe {
        channel: ProbeChannel,
        /// The configured route used for this probe when the source knows it.
        route: Option<RouteRole>,
        result: ProbeResult,
    },
}

impl Evidence {
    pub fn source(&self) -> Source {
        match self {
            Self::Dns { .. } => Source::Dns,
            Self::Connection { .. } => Source::Connection,
            Self::Browser { .. } => Source::Browser,
            Self::ServiceProbe { .. } => Source::ServiceProbe,
        }
    }
}

#[derive(Clone)]
pub struct Observation {
    pub schema_version: u16,
    pub source_version: Option<u32>,
    pub observed: Option<ObservedTime>,
    pub completeness: Completeness,
    pub evidence: Evidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkConfidence {
    Direct,
    Correlated,
    Ambiguous,
    Unknown,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum LinkBasis {
    Hostname,
    ProcessInstance,
    BrowserContext,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum LinkAssessment {
    Correlation {
        basis: LinkBasis,
        alternatives: NonZeroU32,
    },
    Unknown,
    Unavailable,
}

impl LinkAssessment {
    pub fn correlation(basis: LinkBasis, alternatives: u32) -> Self {
        NonZeroU32::new(alternatives).map_or(Self::Unknown, |alternatives| Self::Correlation {
            basis,
            alternatives,
        })
    }

    pub fn confidence(self) -> LinkConfidence {
        match self {
            Self::Correlation { alternatives, .. } if alternatives.get() > 1 => {
                LinkConfidence::Ambiguous
            }
            Self::Correlation { .. } => LinkConfidence::Correlated,
            Self::Unknown => LinkConfidence::Unknown,
            Self::Unavailable => LinkConfidence::Unavailable,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum LinkTarget {
    Observation(ObservationId),
    Candidate(CandidateId),
}

#[derive(Clone)]
pub struct Link {
    pub observation: ObservationId,
    pub target: LinkTarget,
    pub assessment: LinkAssessment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkError {
    MissingObservation,
    IncompleteEvidence,
    IncompatibleEvidence,
    Capacity,
}
