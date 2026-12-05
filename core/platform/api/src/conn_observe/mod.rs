//! Connection-egress observation port (Free diagnostic; the foundation for
//! per-process routing, whose strict *enforcement* is out of scope).
//!
//! Where [`crate::dns_observe`] watches DNS *resolutions* (hostname → IP), this
//! port watches actual outbound *connections*: which process connected to which
//! remote endpoint, and — derived from the connection's local (source) address
//! via [`egress`] — which interface the packet egressed.
//!
//! ## Why a connection trace, in addition to DNS observation
//!
//! The DNS observer is blinded by DNS-over-HTTPS (a browser's in-process DoH
//! resolver bypasses the OS DNS client, so the `*.example.com` / `.ru` routing
//! feed never sees those names). A connection observer is **not**: it sees the
//! socket connect regardless of how the name was resolved, so it is a strictly
//! more complete picture of real egress — which is exactly what is needed to
//! answer "did this app's connection actually leave via the secondary adapter or
//! the provider?" across *every* process, not just the browser.
//!
//! ## Backends
//!
//! Per the policy/mechanism seam only the PORT, the neutral value types,
//! the pure [`egress`] derivation, and the [`MockConnectionObservationSource`] /
//! [`MergedConnectionObservationSource`] combinators live here; the real backends
//! live in each OS crate and `impl` [`ConnectionObservationSource`] (Windows: an
//! ETW `Microsoft-Windows-TCPIP` consumer plus a WFP `FwpmNetEventSubscribe1`
//! net-event source; Linux/macOS: their own conntrack / socket sources). The
//! egress interface index is **not** a native field of any backend event; it is
//! derived from the connection's local source address in [`egress`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub mod egress;
pub mod live;
mod tcp_identity;

/// Transport protocol of an observed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    /// Any other IP protocol number the backend reported.
    Other(u8),
}

/// The verdict a connection received, when the backend can report one.
///
/// A pure ETW/conntrack backend cannot and always yields [`Self::Unknown`]; a
/// WFP net-event backend maps `FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW` →
/// [`Self::Permit`] and `…_CLASSIFY_DROP` → [`Self::Block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionVerdict {
    Permit,
    Block,
    Unknown,
}

/// What the stack was seen doing with a connection.
///
/// [`Self::Attempt`] is the connection itself — every backend reports it, and
/// only these become trace rows. The others are evidence ABOUT a peer rather
/// than connections of their own: a stack resends because the peer is not
/// acknowledging, and tears down in order because the connection carried
/// traffic. Backends that cannot distinguish them report [`Self::Attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ConnectionProgress {
    #[default]
    Attempt,
    Retransmit,
    /// An orderly transport close; it does not prove a successful HTTPS response.
    ClosedInOrder,
    /// A close without enough evidence to distinguish FIN from RST.
    ClosedUnknown,
    /// A reset reported by a mechanism that can distinguish it from a close.
    Reset,
    /// The opening handshake was sent again: the peer has not answered the
    /// connection at all yet. A path that swallows handshakes shows only this.
    HandshakeRetransmit,
}

/// One observed outbound connection attempt.
///
/// Transport-level only — no interface, no hostname. The egress interface is
/// derived downstream from [`Self::local`] (see [`egress`]); the hostname (if
/// any) is joined downstream from the FQDN cache by [`Self::remote`]'s IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionObservation {
    /// Initiating process id, or `0` when the backend could not attribute it.
    pub pid: u32,
    /// Full image path of the initiating process, when the backend supplies it
    /// (WFP net-events carry the NT app-id blob; a pure ETW/conntrack source
    /// does not).
    pub process_path: Option<String>,
    /// SID (or uid) of the user the process ran as, when known.
    pub user_sid: Option<String>,
    pub protocol: TransportProtocol,
    /// Local (source) endpoint the OS bound for this connection. Its address
    /// identifies the egress interface (see [`egress`]). IPv4 or IPv6.
    pub local: SocketAddr,
    /// Remote (destination) endpoint.
    pub remote: SocketAddr,
    pub verdict: ConnectionVerdict,
    /// Backend runtime filter id that produced a DROP, when the backend knows it
    /// (WFP net-events only). Internal to attribution — `None` for allows, for a
    /// pure ETW/conntrack backend, and when the event did not carry one.
    pub drop_filter_id: Option<u64>,
    /// Attribution of a DROP verdict. `Some(true)` — an NetRuleRouter filter
    /// dropped it (its `providerKey` is NRR's); `Some(false)` — some OTHER
    /// filter did (an OS firewall, an antivirus, …); `None` — not a drop, or the
    /// owner could not be resolved. So the trace never
    /// blames NetRuleRouter for a foreign drop.
    pub blocked_by_nrr: Option<bool>,
    /// The NetRuleRouter codegen spec id ([`WfpFilterId::raw`](crate::types::WfpFilterId))
    /// decoded from the dropping WFP filter's `filterKey`, when the backend can
    /// resolve one (WFP net-events only). `None` when the drop is foreign, the
    /// filter key does not carry our namespace signature, or the lookup failed.
    /// Unlike [`Self::blocked_by_nrr`] (provider/sub-layer attribution — "is this
    /// OUR filter"), this identifies WHICH filter, letting a consumer check its
    /// ROLE (e.g. kill-switch/fail-closed Block vs. a user's own Block rule)
    /// against a registry before trusting the drop for anything security-
    /// sensitive.
    pub nrr_drop_spec_id: Option<u64>,
    /// Event time in Unix milliseconds when the backend stamped it; `None` lets
    /// the consumer stamp at drain time.
    pub observed_unix_ms: Option<u64>,
    /// Whether this is the connection itself or later evidence about the peer.
    /// See [`ConnectionProgress`].
    pub progress: ConnectionProgress,
}

/// A source of passively-observed outbound connections. The consumer polls
/// [`Self::drain`] periodically; the source buffers events between drains
/// (identical contract to [`crate::dns_observe::DnsObservationSource`]).
pub trait ConnectionObservationSource: Send + Sync {
    /// Remove and return all connections buffered since the last drain. Returns
    /// an empty vector when nothing was observed.
    fn drain(&self) -> Vec<ConnectionObservation>;

    /// Whether the backend is still producing events. A source whose feeding
    /// thread died drains empty forever, which looks like a quiet network; the
    /// health surface asks this instead. Sources with no such thread keep the
    /// default.
    fn is_feeding(&self) -> bool {
        true
    }
}

/// In-memory scripted source for tests (and for OSes without a live backend,
/// where it simply never produces anything). Push observations with
/// [`Self::push`]; the consumer drains them.
#[derive(Default)]
pub struct MockConnectionObservationSource {
    buffered: Mutex<Vec<ConnectionObservation>>,
}

// Test/dev double: `lock().unwrap()` poisoning is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl MockConnectionObservationSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Buffer one observation for the next drain.
    pub fn push(&self, observation: ConnectionObservation) {
        self.buffered.lock().unwrap().push(observation);
    }
}

#[allow(clippy::unwrap_used, clippy::expect_used)]
impl ConnectionObservationSource for MockConnectionObservationSource {
    fn drain(&self) -> Vec<ConnectionObservation> {
        std::mem::take(&mut *self.buffered.lock().unwrap())
    }
}

/// A [`ConnectionObservationSource`] that fans in several underlying sources:
/// `drain()` concatenates every child's drained observations. This lets two
/// backends run side by side — ETW (captures every TCP connect) merged with WFP
/// (adds the allow/block verdict, notably drops) — for a strictly more complete
/// trace than either alone, WITHOUT adding any observe-filter to the live filter
/// set (no lockout risk). The WFP backend alone rarely emits CLASSIFY_ALLOW
/// without a permit observe-filter it deliberately omits, which would leave an
/// almost-empty trace; folding ETW back in restores the full connection list
/// (codex, browsers, …).
pub struct MergedConnectionObservationSource {
    mode: MergeMode,
}

enum MergeMode {
    FanIn(Vec<Arc<dyn ConnectionObservationSource>>),
    TcpIdentity {
        connects: Arc<dyn ConnectionObservationSource>,
        classifications: Arc<dyn ConnectionObservationSource>,
        pending: Mutex<tcp_identity::TcpIdentityMerge>,
    },
}

impl MergedConnectionObservationSource {
    /// Wrap the given sources. Order only affects the within-tick ordering of
    /// the concatenated drain; the consumer stamps arrival order into the ring.
    pub fn new(sources: Vec<Arc<dyn ConnectionObservationSource>>) -> Self {
        Self {
            mode: MergeMode::FanIn(sources),
        }
    }

    /// Enrich unnamed TCP connect attempts with a separately verified initial
    /// authorization and give the other provider one more drain to deliver it.
    /// The authorization source must only attach identity to eligible records.
    /// Permit observations from it are used as evidence, while drops pass through.
    pub fn with_tcp_identity_enrichment(
        connects: Arc<dyn ConnectionObservationSource>,
        classifications: Arc<dyn ConnectionObservationSource>,
    ) -> Self {
        Self {
            mode: MergeMode::TcpIdentity {
                connects,
                classifications,
                pending: Mutex::default(),
            },
        }
    }
}

impl ConnectionObservationSource for MergedConnectionObservationSource {
    fn drain(&self) -> Vec<ConnectionObservation> {
        match &self.mode {
            MergeMode::FanIn(sources) => sources.iter().flat_map(|source| source.drain()).collect(),
            MergeMode::TcpIdentity {
                connects,
                classifications,
                pending,
            } => {
                // Serialize source drains with the corresponding correlation state.
                let mut pending = pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                pending.merge(
                    connects.drain(),
                    classifications.drain(),
                    connects.is_feeding() && classifications.is_feeding(),
                )
            }
        }
    }

    fn is_feeding(&self) -> bool {
        match &self.mode {
            MergeMode::FanIn(sources) => sources.iter().all(|source| source.is_feeding()),
            MergeMode::TcpIdentity {
                connects,
                classifications,
                ..
            } => connects.is_feeding() && classifications.is_feeding(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dead;
    impl ConnectionObservationSource for Dead {
        fn drain(&self) -> Vec<ConnectionObservation> {
            Vec::new()
        }
        fn is_feeding(&self) -> bool {
            false
        }
    }

    #[test]
    fn merged_source_is_feeding_only_while_every_part_is() {
        let live: Arc<dyn ConnectionObservationSource> =
            Arc::new(MockConnectionObservationSource::default());
        let dead: Arc<dyn ConnectionObservationSource> = Arc::new(Dead);
        assert!(MergedConnectionObservationSource::new(vec![live.clone()]).is_feeding());
        assert!(!MergedConnectionObservationSource::new(vec![live, dead]).is_feeding());
    }
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn sample() -> ConnectionObservation {
        ConnectionObservation {
            pid: 4242,
            process_path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string()),
            user_sid: Some("S-1-5-21-1".to_string()),
            protocol: TransportProtocol::Tcp,
            local: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 8, 0, 6), 51514)),
            remote: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 162), 443)),
            verdict: ConnectionVerdict::Permit,
            drop_filter_id: None,
            blocked_by_nrr: None,
            nrr_drop_spec_id: None,
            observed_unix_ms: Some(1_782_445_490_400),
            progress: ConnectionProgress::Attempt,
        }
    }

    #[test]
    fn mock_buffers_and_drains_once() {
        let src = MockConnectionObservationSource::new();
        src.push(sample());
        let mut second = sample();
        second.pid = 1;
        src.push(second);

        let first = src.drain();
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].pid, 4242);
        assert_eq!(first[0].remote.port(), 443);
        // Drained — a second drain is empty.
        assert!(src.drain().is_empty());
    }

    const WFP_PATH: &str = r"\device\harddiskvolume2\apps\owner.exe";
    const WFP_SID: &str = "S-1-5-21-99";

    fn etw(at: u64, pid: u32) -> ConnectionObservation {
        ConnectionObservation {
            pid,
            process_path: None,
            user_sid: None,
            verdict: ConnectionVerdict::Unknown,
            observed_unix_ms: Some(at),
            ..sample()
        }
    }

    fn wfp(at: u64) -> ConnectionObservation {
        ConnectionObservation {
            pid: 0,
            process_path: Some(WFP_PATH.to_owned()),
            user_sid: Some(WFP_SID.to_owned()),
            observed_unix_ms: Some(at),
            ..sample()
        }
    }

    fn identity_sources() -> (
        MergedConnectionObservationSource,
        Arc<MockConnectionObservationSource>,
        Arc<MockConnectionObservationSource>,
    ) {
        let etw = Arc::new(MockConnectionObservationSource::default());
        let wfp = Arc::new(MockConnectionObservationSource::default());
        let source = MergedConnectionObservationSource::with_tcp_identity_enrichment(
            etw.clone(),
            wfp.clone(),
        );
        (source, etw, wfp)
    }

    fn tcp_attempts(rows: Vec<ConnectionObservation>) -> Vec<ConnectionObservation> {
        rows.into_iter()
            .filter(|row| row.verdict == ConnectionVerdict::Unknown && row.pid != 0)
            .collect()
    }

    #[test]
    fn tcp_identity_is_carried_by_the_matching_etw_attempt() {
        let (source, events, permits) = identity_sources();
        events.push(etw(1_003, 15));
        permits.push(wfp(1_000));
        let mut rows = source.drain();
        rows.extend(source.drain());
        assert_eq!(
            rows.len(),
            1,
            "an authorization must not become a second connect"
        );
        let rows = tcp_attempts(rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pid, 15);
        assert_eq!(rows[0].process_path.as_deref(), Some(WFP_PATH));
        assert_eq!(rows[0].user_sid.as_deref(), Some(WFP_SID));
        assert_eq!(rows[0].observed_unix_ms, Some(1_003));
    }

    #[test]
    fn tcp_identity_handles_one_drain_of_delivery_skew_both_ways() {
        for permit_first in [false, true] {
            let (source, events, permits) = identity_sources();
            if permit_first {
                permits.push(wfp(1_000));
            } else {
                events.push(etw(1_003, 15));
            }
            let mut rows = source.drain();
            if permit_first {
                events.push(etw(1_003, 15));
            } else {
                permits.push(wfp(1_000));
            }
            rows.extend(source.drain());
            rows.extend(source.drain());
            let rows = tcp_attempts(rows);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].process_path.as_deref(), Some(WFP_PATH));
            assert_eq!(rows[0].user_sid.as_deref(), Some(WFP_SID));
        }
    }

    #[test]
    fn tcp_identity_distinguishes_reused_ports_by_event_time() {
        let (source, events, permits) = identity_sources();
        events.push(etw(1_003, 15));
        events.push(etw(1_203, 16));
        permits.push(wfp(1_000));
        let mut other = wfp(1_200);
        other.process_path = Some(r"\device\harddiskvolume2\apps\different.exe".to_owned());
        other.user_sid = Some("S-1-5-21-100".to_owned());
        permits.push(other);
        let mut rows = source.drain();
        rows.extend(source.drain());
        let rows = tcp_attempts(rows);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].user_sid.as_deref(), Some(WFP_SID));
        assert_eq!(rows[1].user_sid.as_deref(), Some("S-1-5-21-100"));
    }

    #[test]
    fn tcp_identity_rejects_an_ambiguous_permit_or_attempt() {
        for multiple_permits in [false, true] {
            let (source, events, permits) = identity_sources();
            events.push(etw(1_006, 15));
            permits.push(wfp(1_000));
            let mut rows = source.drain();
            if multiple_permits {
                let mut other = wfp(1_003);
                other.user_sid = Some("S-1-5-21-100".to_owned());
                permits.push(other);
            } else {
                events.push(etw(1_009, 16));
            }
            rows.extend(source.drain());
            rows.extend(source.drain());
            let rows = tcp_attempts(rows);
            assert_eq!(rows.len(), if multiple_permits { 1 } else { 2 });
            assert!(rows
                .iter()
                .all(|row| row.process_path.is_none() && row.user_sid.is_none()));
        }
    }

    #[test]
    fn tcp_identity_rejects_missing_time_and_different_endpoints() {
        let (source, events, permits) = identity_sources();
        events.push(etw(1_003, 15));
        let mut untimed = wfp(1_000);
        untimed.observed_unix_ms = None;
        permits.push(untimed);
        let mut other = wfp(1_000);
        other.remote.set_port(444);
        permits.push(other);
        let mut rows = source.drain();
        rows.extend(source.drain());
        let rows = tcp_attempts(rows);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].process_path.is_none() && rows[0].user_sid.is_none());
    }

    #[test]
    fn tcp_identity_never_borrows_a_permit_from_future_or_stale_reuse() {
        let (source, events, permits) = identity_sources();
        events.push(etw(1_090, 15));
        permits.push(wfp(1_000));
        permits.push(wfp(1_091));
        let mut rows = source.drain();
        rows.extend(source.drain());
        let rows = tcp_attempts(rows);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].process_path.is_none() && rows[0].user_sid.is_none());
    }

    #[test]
    fn tcp_identity_does_not_replace_partial_or_complete_etw_identity() {
        let (source, events, permits) = identity_sources();
        let mut partial = etw(1_003, 15);
        partial.process_path = Some("already-known.exe".to_owned());
        events.push(partial.clone());
        permits.push(wfp(1_000));

        let mut complete = etw(1_203, 16);
        complete.user_sid = Some("S-1-5-21-150".to_owned());
        complete.process_path = Some("known-other.exe".to_owned());
        events.push(complete.clone());
        permits.push(wfp(1_200));

        let mut rows = source.drain();
        rows.extend(source.drain());
        assert_eq!(tcp_attempts(rows), vec![partial, complete]);
    }

    #[test]
    fn tcp_identity_consumes_a_permit_only_once_across_drains() {
        let (source, events, permits) = identity_sources();
        events.push(etw(1_003, 15));
        let first = source.drain();
        assert!(first.is_empty());
        permits.push(wfp(1_000));
        let first = tcp_attempts(source.drain());
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].user_sid.as_deref(), Some(WFP_SID));

        events.push(etw(1_015, 16));
        assert!(source.drain().is_empty());
        let later = tcp_attempts(source.drain());
        assert_eq!(later.len(), 1);
        assert!(later[0].process_path.is_none() && later[0].user_sid.is_none());
    }

    #[test]
    fn tcp_identity_retains_a_drop_and_does_not_consume_it_as_authorization() {
        let (source, events, permits) = identity_sources();
        events.push(etw(1_003, 15));
        let mut drop = wfp(1_000);
        drop.verdict = ConnectionVerdict::Block;
        permits.push(drop.clone());
        assert_eq!(source.drain(), vec![drop]);
        let rows = tcp_attempts(source.drain());
        assert_eq!(rows.len(), 1);
        assert!(rows[0].process_path.is_none() && rows[0].user_sid.is_none());
    }
}
