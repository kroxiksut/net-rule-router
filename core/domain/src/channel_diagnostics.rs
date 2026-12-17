//! Independent, in-memory channel observations for diagnostics.

mod store;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use nrr_shared::initiator_evidence::ProbeChannel;

pub use store::FactStore;

use crate::{
    address_class::AddressFamily, revision::RevisionId, user_principal::UserPrincipal,
    AdapterIdentity, RouteRole, TransportProtocol,
};

/// An injected monotonic reading from a clock that includes time spent suspended.
/// Compare readings from the same clock only. Without a verified reading,
/// report unknown and disregard any cached observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservationTime(Duration);

impl ObservationTime {
    #[must_use]
    pub const fn from_elapsed(elapsed: Duration) -> Self {
        Self(elapsed)
    }

    fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ChannelContext {
    pub principal: UserPrincipal,
    pub role: RouteRole,
    /// Stable identity from the saved binding, when one exists.
    pub adapter_id: Option<String>,
    /// Advance after resume, network or binding changes, even for the same adapter ID.
    /// Discard facts on service restart.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactSource {
    SavedBinding,
    AdapterMonitor,
    RouteMonitor,
    Enforcement,
    PassiveTraffic,
    Resolver,
    ConfiguredProbe,
    VpnProvider,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Reading<T> {
    /// The source responded with too little evidence to determine the result.
    Unknown,
    Unchecked,
    Checking,
    SourceUnavailable,
    /// The source established only some of the subject's diagnostic facts.
    Partial(T),
    Confirmed(T),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Fact<S, T> {
    pub channel: ChannelContext,
    pub subject: S,
    pub source: FactSource,
    pub observed_at: ObservationTime,
    pub valid_for: Duration,
    pub reading: Reading<T>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum FactView<'a, S, T> {
    Unknown,
    /// The matching reading is within its freshness window.
    Current(&'a Fact<S, T>),
    Stale(&'a Fact<S, T>),
}

impl<S, T> fmt::Debug for FactView<'_, S, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unknown => "Unknown",
            Self::Current(_) => "Current",
            Self::Stale(_) => "Stale",
        })
    }
}

impl<S: PartialEq, T> Fact<S, T> {
    /// A scope mismatch yields no fact, including no historical data.
    pub fn view<'a>(
        fact: Option<&'a Self>,
        channel: &ChannelContext,
        subject: &S,
        now: ObservationTime,
    ) -> FactView<'a, S, T> {
        let Some(fact) = fact.filter(|fact| &fact.channel == channel && &fact.subject == subject)
        else {
            return FactView::Unknown;
        };
        match fact.age_at(now) {
            Some(age) if age < fact.valid_for => FactView::Current(fact),
            Some(_) => FactView::Stale(fact),
            None => FactView::Unknown,
        }
    }
}

impl<S, T> Fact<S, T> {
    fn age_at(&self, now: ObservationTime) -> Option<Duration> {
        now.checked_duration_since(self.observed_at)
    }

    fn is_current_at(&self, now: ObservationTime) -> bool {
        self.age_at(now).is_some_and(|age| age < self.valid_for)
    }
}

/// A confirmed absent binding is a confirmed `None`.
pub type BindingFact = Fact<(), Option<AdapterIdentity>>;
pub type AdapterFact = Fact<(), AdapterState>;
pub type AddressFact = Fact<AddressFamily, Option<IpAddr>>;
/// Presence of a route through this adapter for a specific destination.
pub type RouteFact = Fact<IpAddr, bool>;
pub type ProtectionFact = Fact<ProtectionScope, ProtectionState>;
pub type ExchangeFact = Fact<TransportEndpoint, Exchange>;
pub type DnsFact = Fact<DnsQuery, DnsOutcome>;
pub type ProbeFact = Fact<ProbeTarget, ProbeOutcome>;
pub type HandshakeFact = Fact<TransportEndpoint, Handshake>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterState {
    Absent,
    Down,
    Up,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProtectionScope {
    pub mechanism: ProtectionMechanism,
    pub revision: RevisionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionMechanism {
    Routes,
    Filters,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionState {
    /// The source acknowledges applying this mechanism and revision. Packet
    /// enforcement requires independent evidence from the operating system.
    Applied,
    NotApplied,
    ApplyFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exchange {
    Bidirectional,
    /// Only outgoing traffic was observed in the sampled window.
    OutboundOnly,
}

/// When the transport is unknown, the endpoint observation remains unknown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransportEndpoint {
    pub address: SocketAddr,
    pub transport: TransportProtocol,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub stage: DnsStage,
    pub hostname: String,
    pub record_type: u16,
    /// Actual resolver endpoint when known. A local reply proves only its own outcome.
    pub resolver: Option<SocketAddr>,
    /// Construct a transport-specific fact only when the transport is known.
    pub transport: TransportProtocol,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsStage {
    Local,
    Upstream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsOutcome {
    ResponseCode(u16),
    NoResponse,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    /// Distinguishes configured checks sharing the same endpoint and protocol.
    pub probe_id: String,
    pub endpoint: TransportEndpoint,
    pub protocol: ProbeChannel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    Answered,
    NoResponse,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handshake {
    /// Time of the handshake on the same clock as the enclosing observation.
    SeenAt(ObservationTime),
    NoneReported,
}
