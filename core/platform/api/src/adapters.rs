//! Adapter availability monitoring with debounce.
//!
//! ## Architecture
//!
//! ```text
//! Win32 NotifyIpInterfaceChange  ──►  AdapterEventSource  ──►  AdapterMonitor
//!                                           (trait)          (debounce + classify)
//!                                                                    │
//!                                     polling fallback ─────────────┘
//! ```
//!
//! `AdapterEventSource` abstracts over both realtime Win32 notifications and
//! polling. All business logic lives in `AdapterMonitor`, which is fully
//! testable via `MockAdapterEventSource`.
//!
//! ## Debounce
//!
//! Per-adapter debounce window of `debounce_ms` (default 500 ms). Events
//! arriving within the window reset the timer rather than emitting immediately.
//! This smooths over Wi-Fi roaming bursts (5+ events in 1 second) while still
//! reacting to genuine state changes.
//!
//! ## Virtual adapter filtering
//!
//! Adapters with `InterfaceType::Tunnel`, `InterfaceType::Loopback`, or
//! known virtual manufacturer strings (Hyper-V, WSL, Docker, VMware,
//! VirtualBox) are excluded from availability tracking. The
//! `AdapterMonitor` still watches typed tunnels, which a secondary route rides.
//!
//! ## IPv6
//!
//! `AdapterInfo` carries the unicast addresses of both families, because a
//! connection is attributed to an interface by its local address and a family
//! absent here is a family with no route on screen. Availability is a
//! different question: `classify_availability` still judges on IPv4 state,
//! since nothing yet routes over v6.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::Arc,
    time::Duration,
};

use crate::error::PlatformError;

// ── IfOperStatus ──────────────────────────────────────────────────────────────

/// Operational status of a network interface.
/// Mirrors `IF_OPER_STATUS` in `IfMib.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IfOperStatus {
    Up,
    Down,
    Testing,
    Unknown,
    Dormant,
    NotPresent,
    LowerLayerDown,
}

impl IfOperStatus {
    /// Returns `true` when the interface is actively passing traffic.
    pub fn is_up(self) -> bool {
        matches!(self, Self::Up)
    }
}

// ── InterfaceType ─────────────────────────────────────────────────────────────

/// Interface type from `MIB_IF_ROW2::Type`.
/// Only the values relevant to filtering are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InterfaceType {
    /// Regular Ethernet or Wi-Fi (IF_TYPE_ETHERNET_CSMACD = 6, 71 = IEEE80211).
    Ethernet,
    /// IEEE 802.11 Wi-Fi.
    Wireless,
    /// Software loopback (IF_TYPE_SOFTWARE_LOOPBACK = 24).
    Loopback,
    /// Tunnel / VPN interface (IF_TYPE_TUNNEL = 131).
    Tunnel,
    /// Other / unknown type.
    Other(u32),
}

impl InterfaceType {
    /// Returns `true` for types that should be excluded from availability
    /// tracking (loopback, tunnels).
    pub fn is_excluded(self) -> bool {
        matches!(self, Self::Loopback | Self::Tunnel)
    }

    pub fn from_raw(v: u32) -> Self {
        match v {
            6 | 71 => Self::Ethernet,
            24 => Self::Loopback,
            131 => Self::Tunnel,
            _ => Self::Other(v),
        }
    }
}

// ── AdapterInfo ───────────────────────────────────────────────────────────────

/// Platform-level snapshot of one network adapter's current state.
///
/// Populated by `WindowsApiPort::get_adapter_infos()`. Both address families
/// are carried: an observed connection is attributed to an interface by
/// matching its LOCAL address against these lists, so a family missing here is
/// a family whose traffic has no route and no verdict on screen.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdapterInfo {
    /// Windows `IfIndex`.
    pub index: u32,
    /// Adapter GUID string (e.g. `"{12AB...}"`).
    pub adapter_name: String,
    /// Driver description (e.g. `"TAP-Windows Adapter V9"`).
    pub description: String,
    /// The connection name the user sees and renames (Windows `FriendlyName`,
    /// Linux link name). A VPN client commonly renames the connection while
    /// keeping the stock driver, so this is the only name that matches what the
    /// GUI showed when the binding was saved. Empty when the OS reports none.
    pub friendly_name: String,
    /// Physical MAC address, if available.
    pub mac: Option<[u8; 6]>,
    pub interface_type: InterfaceType,
    pub oper_status: IfOperStatus,
    /// All IPv4 unicast addresses currently assigned.
    pub ipv4_addresses: Vec<Ipv4Addr>,
    /// All IPv6 unicast addresses currently assigned, link-local included —
    /// on a machine with no global v6 the link-local address is the only one
    /// there is, and a connection over it still has to be attributed.
    pub ipv6_addresses: Vec<Ipv6Addr>,
    /// Default gateways via this adapter (IPv4 only). The v6 counterpart
    /// belongs with v6 route reconciliation, not with observation.
    pub gateways: Vec<Ipv4Addr>,
}

impl AdapterInfo {
    pub fn has_ipv4_address(&self) -> bool {
        !self.ipv4_addresses.is_empty()
    }

    pub fn has_gateway(&self) -> bool {
        !self.gateways.is_empty()
    }

    /// Stable identity string: MAC hex if available, else adapter_name.
    pub fn stable_id(&self) -> String {
        match self.mac {
            Some(mac) => format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            ),
            None => self.adapter_name.clone(),
        }
    }
}

// ── Virtual adapter detection ─────────────────────────────────────────────────

/// Returns `true` if this adapter should be excluded from availability
/// tracking (loopback, tunnel, or known virtual adapter software).
pub fn is_virtual_adapter(info: &AdapterInfo) -> bool {
    if info.interface_type.is_excluded() {
        return true;
    }
    // Description-based detection for common virtual adapter software.
    description_matches_virtual_software(&info.description)
}

/// `true` when the adapter DESCRIPTION matches known virtual-adapter software
/// (Hyper-V / WSL / Docker / VMware / VirtualBox / …).
///
/// Unlike [`is_virtual_adapter`], this does NOT treat loopback/tunnel *types* as
/// virtual — the traffic counter classifies loopback and tunnel via
/// their own flags (`is_loopback` / `is_tunnel`) and needs the software-only
/// signal for the `is_virtual` bucket.
pub fn description_matches_virtual_software(description: &str) -> bool {
    let desc = description.to_lowercase();
    VIRTUAL_ADAPTER_SUBSTRINGS.iter().any(|s| desc.contains(s))
}

/// Lowercase substrings that indicate a virtual adapter.
const VIRTUAL_ADAPTER_SUBSTRINGS: &[&str] = &[
    "hyper-v",
    "wsl",
    "docker",
    "vmware",
    "virtualbox",
    "loopback",
    "pseudo",
    "teredo",
    "isatap",
    "6to4",
];

/// Lowercase markers that name a VPN/tunnel adapter wherever they appear:
/// branded names embed them (`NordVPN`, `WireGuard Tunnel`).
const VPN_TUNNEL_ADAPTER_MARKERS: &[&str] = &["vpn", "wireguard", "tunnel", "openvpn"];

/// Device words that name a tunnel only as a word of their own, index allowed
/// (`TAP-Windows`, `tun0`, `WAN Miniport (L2TP)`): as substrings they hit
/// `Neptune` or `Stapler`. The longer spellings keep the device names that
/// embed one (`utun3`, `tunl0`, `gretap1`, `Wintun`) recognised.
///
/// PPPoE is deliberately absent, and `ppp` cannot reach it across the word
/// boundary: for many providers PPPoE IS the internet link, and an uplink read
/// as a tunnel is exempted from the kill-switch. Mobile broadband and USB
/// tethering are uplinks for the same reason and match nothing here.
const VPN_TUNNEL_DEVICE_WORDS: &[&str] = &[
    "tap", "tun", "ppp", "utun", "tunl", "gretap", "wintun", "l2tp", "pptp", "sstp", "ikev2",
];

/// Whether `haystack` (any case) names a VPN/tunnel adapter. The one notion of
/// "this reads as a tunnel" for the interface assessment, the traffic counter,
/// the VM-network tie-break and the foreign-tunnel exemption.
///
/// `MIB_IF_ROW2::Type == IF_TYPE_TUNNEL` alone under-detects: a TAP-Windows
/// adapter presents as plain Ethernet and a wintun adapter as
/// `IF_TYPE_PROP_VIRTUAL`, so callers combine the raw type with this.
pub fn text_indicates_vpn_tunnel(haystack: &str) -> bool {
    let text = haystack.to_ascii_lowercase();
    VPN_TUNNEL_ADAPTER_MARKERS.iter().any(|m| text.contains(m))
        || VPN_TUNNEL_DEVICE_WORDS
            .iter()
            .any(|w| crate::app_group_discovery::keyword_matches_ignoring_digits(&text, w))
}

/// Is this the host side of a LOCAL virtual-machine network — a hypervisor's
/// host-only / NAT / bridged adapter — as opposed to a tunnel?
///
/// The distinction matters because both live in RFC1918 space: a WireGuard link
/// is as much a `10.x` as a VirtualBox host-only network, and treating "private
/// address" as "local and safe" would hand a VPN's address range the exemption
/// meant for a virtual machine. So the two name sets decide, and the VPN one
/// wins ties: a TAP adapter is a tunnel even though a hypervisor may have
/// installed it.
pub fn is_virtual_machine_adapter(info: &AdapterInfo) -> bool {
    if matches!(info.interface_type, InterfaceType::Loopback) {
        return false;
    }
    names_indicate_virtual_machine_network(&info.description, &info.friendly_name)
}

/// Name-only twin of [`is_virtual_machine_adapter`], for callers that read the
/// adapter's text straight out of an OS query and never build an [`AdapterInfo`]
/// — the upstream-DNS enumeration is one. Same rule and same tie-break, so a
/// second notion of "this is a VM network" cannot drift into existence.
pub fn names_indicate_virtual_machine_network(description: &str, friendly_name: &str) -> bool {
    let names = format!("{description} {friendly_name}");
    if text_indicates_vpn_tunnel(&names) {
        return false;
    }
    description_matches_virtual_software(description)
        || description_matches_virtual_software(friendly_name)
        || nrr_shared::is_linux_bridge_name(friendly_name)
}

// ── AdapterAvailability ───────────────────────────────────────────────────────

/// Availability classification of one network adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterAvailability {
    /// Interface up and holding an IPv4 address. Traffic can flow.
    ///
    /// A gateway is deliberately NOT required. A tunnel link (OpenVPN,
    /// WireGuard) routinely exposes none: it installs split-default routes via
    /// its peer instead of setting a gateway on the adapter, and the route
    /// coordinator derives that peer from the OS route table. Demanding a
    /// gateway here would classify a working tunnel as unusable and arm
    /// fail-closed against the very link the user routes through.
    Available,
    /// Interface up but no IPv4 address (e.g. DHCP pending or no lease).
    /// This is the **Fail-Closed signal**: secondary has no IP →
    /// traffic for secondary-bound rules must be blocked locally.
    PresentNoIp,
    /// Interface down or disconnected.
    PresentDown,
    /// Adapter not found in the system.
    Absent,
}

impl AdapterAvailability {
    /// Returns `true` when traffic can route through this adapter.
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Available)
    }

    /// Returns `true` when Fail-Closed blocking must be applied.
    pub fn needs_fail_closed(self) -> bool {
        !matches!(self, Self::Available)
    }
}

/// Classify a single adapter's availability.
///
/// `None` means EXCLUDED FROM TRACKING (virtual, loopback, tunnel) — not
/// "unusable". The two readings are opposite in effect: a caller that treats
/// `None` as unusable tears down the routing for a tunnel that is working
/// perfectly well, which is the normal shape of a secondary link.
pub fn classify_availability(info: &AdapterInfo) -> Option<AdapterAvailability> {
    if is_virtual_adapter(info) {
        return None;
    }
    Some(link_state(info))
}

/// What the [`AdapterMonitor`] watches: what availability tracks, plus typed
/// tunnels. A tunnel coming or going is the change a secondary route waits
/// for; left out, only the OS change signal reported it. Read from the same
/// enumeration, so it costs no OS call.
fn monitored_availability(info: &AdapterInfo) -> Option<AdapterAvailability> {
    classify_availability(info).or_else(|| {
        let tunnel = info.interface_type == InterfaceType::Tunnel
            && !description_matches_virtual_software(&info.description);
        tunnel.then(|| link_state(info))
    })
}

/// Up with IPv4, up without, or down.
fn link_state(info: &AdapterInfo) -> AdapterAvailability {
    match info.oper_status {
        IfOperStatus::Up if info.has_ipv4_address() => AdapterAvailability::Available,
        IfOperStatus::Up => AdapterAvailability::PresentNoIp,
        _ => AdapterAvailability::PresentDown,
    }
}

/// The name to store for an adapter: the connection name the GUI lists, with
/// the driver description as the fallback.
pub fn preferred_display_name(info: &AdapterInfo) -> &str {
    let friendly = info.friendly_name.trim();
    if friendly.is_empty() {
        &info.description
    } else {
        friendly
    }
}

/// Live connections worth offering when the bound one is gone.
///
/// With `tunnels_first` (the additional route), tunnel-looking connections lead,
/// by the keyword classification the adapter screen uses: there an Ethernet and
/// a VPN are not interchangeable. Nothing is removed, so an unrecognised tunnel
/// still appears lower down; only the order changes, which is what lets the
/// surface above put a button on the first entry.
pub fn replacement_candidates(infos: &[AdapterInfo], tunnels_first: bool) -> Vec<String> {
    // Our own fake-IP adapter carries traffic back into us; it is never a route.
    let usable = infos.iter().filter(|i| {
        classify_availability(i) == Some(AdapterAvailability::Available)
            && !crate::uplink::is_own_fake_ip_adapter(i)
    });
    if !tunnels_first {
        return usable
            .map(|i| preferred_display_name(i).to_string())
            .collect();
    }
    let (tunnels, rest): (Vec<&AdapterInfo>, Vec<&AdapterInfo>) = usable.partition(|i| {
        crate::vpn_discovery::looks_like_vpn(preferred_display_name(i))
            || crate::vpn_discovery::looks_like_vpn(&i.description)
    });
    tunnels
        .into_iter()
        .chain(rest)
        .map(|i| preferred_display_name(i).to_string())
        .collect()
}

// ── AdapterAvailabilityChange ─────────────────────────────────────────────────

/// An availability change that has passed the debounce window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterAvailabilityChange {
    pub index: u32,
    pub stable_id: String,
    pub old: AdapterAvailability,
    pub new: AdapterAvailability,
}

// ── AdapterEventSource ────────────────────────────────────────────────────────

/// Abstraction over the source of adapter state information. Each OS backend
/// provides its own concrete source (Windows: polling `GetAdaptersAddresses`
/// plus `NotifyIpInterfaceChange` push; Linux/macOS: their own enumeration).
/// Tests inject [`MockAdapterEventSource`].
pub trait AdapterEventSource: Send + Sync {
    /// Enumerate all adapters with their current state.
    fn enumerate_all(&self) -> Result<Vec<AdapterInfo>, PlatformError>;
}

/// Quality of traversing the observed rows of one platform source.
/// Topology coherence, absent adapters and row fields need separate evidence.
pub enum AdapterInventory {
    Complete(Vec<AdapterInfo>),
    Partial(Vec<AdapterInfo>),
    Unavailable(PlatformError),
}

/// Configurable mock source for tests.
pub struct MockAdapterEventSource {
    pub adapters: std::sync::Mutex<Vec<AdapterInfo>>,
}

// Test-only mock: `Mutex::lock().unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl MockAdapterEventSource {
    pub fn new() -> Self {
        Self {
            adapters: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn set(&self, infos: Vec<AdapterInfo>) {
        *self.adapters.lock().unwrap() = infos;
    }
}

impl Default for MockAdapterEventSource {
    fn default() -> Self {
        Self::new()
    }
}

// Test-only mock: lock-poisoning `unwrap()` is acceptable scaffolding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl AdapterEventSource for MockAdapterEventSource {
    fn enumerate_all(&self) -> Result<Vec<AdapterInfo>, PlatformError> {
        Ok(self.adapters.lock().unwrap().clone())
    }
}

// ── AdapterMonitor ────────────────────────────────────────────────────────────

/// Polls the `AdapterEventSource`, applies debounce, and classifies
/// adapter availability.
///
/// ## Usage in service-runtime
///
/// ```rust,ignore
/// let monitor = AdapterMonitor::new(source, 500 /* debounce_ms */);
/// // On each supervisor tick:
/// let changes = monitor.update(now_ms);
/// // Use changes to update RouteAvailabilitySnapshot.
/// ```
pub struct AdapterMonitor {
    source: Arc<dyn AdapterEventSource>,
    debounce_ms: u64,
    // Per-adapter debounce state, keyed by ifindex.
    confirmed: std::sync::Mutex<HashMap<u32, ConfirmedEntry>>,
    pending: std::sync::Mutex<HashMap<u32, (AdapterAvailability, u64)>>,
    // Which identity each connection name last carried, and which name each
    // identity last answered to — see `note_identity_drift`.
    identity_seen: std::sync::Mutex<IdentityLedger>,
    /// Interval between reads of a quiet link once the OS change feed is live;
    /// `None` reads on every call.
    quiet_read_every_ms: Option<u64>,
    feed_live: AtomicBool,
    change_reported: AtomicBool,
    refresh_requested: AtomicBool,
    last_read_ms: AtomicU64,
}

/// `last_read_ms` before the first read.
const NEVER_READ: u64 = u64::MAX;

/// Bounded name-to-identity memory behind [`AdapterMonitor::note_identity_drift`].
///
/// Two maps rather than one because the two drifts are different facts and a
/// reader needs to know WHICH happened. Bounded and insertion-ordered: a client
/// that creates a fresh adapter per connect would otherwise grow this without
/// end, and the oldest pairing is the one least likely to still matter.
#[derive(Default)]
struct IdentityLedger {
    id_of_name: HashMap<String, String>,
    name_of_id: HashMap<String, String>,
    order: std::collections::VecDeque<(String, String)>,
}

/// How many (name, identity) pairings the drift ledger remembers.
const IDENTITY_LEDGER_CAP: usize = 64;

impl IdentityLedger {
    /// Record a pairing, evicting the oldest once the cap is reached.
    /// `id_is_shared`: several adapters answer to `id` at once (one MAC on
    /// two adapters of a card), so it names no single adapter to follow.
    fn remember(&mut self, name: String, id: String, id_is_shared: bool) {
        let already = self.id_of_name.get(&name) == Some(&id);
        self.id_of_name.insert(name.clone(), id.clone());
        if id_is_shared {
            self.name_of_id.remove(&id);
        } else {
            self.name_of_id.insert(id.clone(), name.clone());
        }
        if already {
            return;
        }
        self.order.push_back((name, id));
        while self.order.len() > IDENTITY_LEDGER_CAP {
            if let Some((old_name, old_id)) = self.order.pop_front() {
                // Only drop what still points at the evicted pairing: a name
                // reused under a newer identity must keep the newer one.
                if self.id_of_name.get(&old_name) == Some(&old_id) {
                    self.id_of_name.remove(&old_name);
                }
                if self.name_of_id.get(&old_id) == Some(&old_name) {
                    self.name_of_id.remove(&old_id);
                }
            }
        }
    }
}

/// One observed identity drift. Named rather than boolean because the two
/// directions call for opposite designs downstream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityDrift {
    /// The connection name stayed, the identity behind it changed — a client
    /// that recreates its adapter. Keying on the identity splits history here.
    SameNameNewIdentity {
        name: String,
        was: String,
        now: String,
    },
    /// The identity stayed, the name changed — a rename, or a client version
    /// bump that relabels the same adapter. Keying on the name splits history
    /// here.
    SameIdentityNewName {
        id: String,
        was: String,
        now: String,
    },
}

#[derive(Clone)]
struct ConfirmedEntry {
    stable_id: String,
    availability: AdapterAvailability,
}

// `Mutex::lock().unwrap()` propagates lock poisoning as a panic (a poisoned
// debounce lock means a prior panic — unrecoverable), and the `confirmed`/
// `pending` map lookups are guarded by membership checks just above each call,
// so the `unwrap()`s here are invariant-safe.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl AdapterMonitor {
    pub fn new(source: Arc<dyn AdapterEventSource>, debounce_ms: u64) -> Self {
        Self {
            source,
            debounce_ms,
            confirmed: std::sync::Mutex::new(HashMap::new()),
            pending: std::sync::Mutex::new(HashMap::new()),
            identity_seen: std::sync::Mutex::new(IdentityLedger::default()),
            quiet_read_every_ms: None,
            feed_live: AtomicBool::new(false),
            change_reported: AtomicBool::new(false),
            refresh_requested: AtomicBool::new(false),
            last_read_ms: AtomicU64::new(NEVER_READ),
        }
    }

    /// Once [`Self::change_feed_live`] is called, [`Self::update_if_due`] reads
    /// the source only after an OS change, while a transition is settling, or
    /// once per `quiet_every`. The quiet read is what catches a missed event.
    pub fn reading_on_change(mut self, quiet_every: Duration) -> Self {
        self.quiet_read_every_ms = Some(u64::try_from(quiet_every.as_millis()).unwrap_or(u64::MAX));
        self
    }

    /// The OS change feed is subscribed; without it every call reads.
    pub fn change_feed_live(&self) {
        self.feed_live.store(true, Ordering::Release);
    }

    /// Ask the next [`Self::update_if_due`] for a [`Self::force_refresh`], so
    /// what it finds reaches the same consumers as any other change.
    pub fn request_refresh(&self) {
        self.refresh_requested.store(true, Ordering::Release);
    }

    /// The OS reported an interface, address or route change.
    pub fn note_os_change(&self) {
        self.change_reported.store(true, Ordering::Release);
    }

    /// [`Self::update`] when a read is due, no changes otherwise.
    pub fn update_if_due(&self, now_ms: u64) -> Vec<AdapterAvailabilityChange> {
        if self.refresh_requested.swap(false, Ordering::AcqRel) {
            return self.force_refresh(now_ms);
        }
        if self.read_due(now_ms) {
            self.update(now_ms)
        } else {
            Vec::new()
        }
    }

    fn read_due(&self, now_ms: u64) -> bool {
        let Some(quiet) = self.quiet_read_every_ms else {
            return true;
        };
        if !self.feed_live.load(Ordering::Acquire) {
            return true;
        }
        // A debounced transition only completes on a later read.
        if self.change_reported.swap(false, Ordering::AcqRel)
            || !self.pending.lock().unwrap().is_empty()
        {
            return true;
        }
        let last = self.last_read_ms.load(Ordering::Acquire);
        // A clock that stepped back proves nothing about how long it has been.
        last == NEVER_READ || now_ms < last || now_ms - last >= quiet
    }

    /// Report an adapter that came back wearing a different identity, or the
    /// same identity under a different name.
    ///
    /// Both halves are load-bearing and the product currently answers them
    /// differently in two places: route bindings anchor on the identity and
    /// heal by name, while the traffic ledger keys on the name outright. Which
    /// is right depends on a fact nobody measured — whether a tunnel adapter
    /// keeps its identity across a reconnect — so the monitor states it when it
    /// happens instead of leaving both designs to argue from assumption.
    ///
    /// Returns the drifts observed this call, so a test can assert on them
    /// without reading the log.
    fn note_identity_drift(&self, infos: &[AdapterInfo]) -> Vec<IdentityDrift> {
        let named: Vec<(&str, String)> = infos
            .iter()
            .map(|info| (info.friendly_name.trim(), info.stable_id()))
            // A nameless adapter carries no pairing worth remembering: the
            // whole question is what happens to the name and the id TOGETHER.
            .filter(|(name, id)| !name.is_empty() && !id.is_empty())
            .collect();
        let mut holders: HashMap<&str, usize> = HashMap::with_capacity(named.len());
        for (_, id) in &named {
            *holders.entry(id.as_str()).or_default() += 1;
        }
        let mut ledger = self.identity_seen.lock().unwrap();
        let mut drifts = Vec::new();
        for (name, id) in &named {
            let id_is_shared = holders.get(id.as_str()).is_some_and(|n| *n > 1);
            let (name, id) = (*name, id.clone());
            if let Some(previous) = ledger.id_of_name.get(name) {
                if previous != &id {
                    drifts.push(IdentityDrift::SameNameNewIdentity {
                        name: name.to_string(),
                        was: previous.clone(),
                        now: id.clone(),
                    });
                }
            }
            if let Some(previous) = ledger.name_of_id.get(&id).filter(|_| !id_is_shared) {
                if previous != name {
                    drifts.push(IdentityDrift::SameIdentityNewName {
                        id: id.clone(),
                        was: previous.clone(),
                        now: name.to_string(),
                    });
                }
            }
            ledger.remember(name.to_string(), id, id_is_shared);
        }
        for drift in &drifts {
            match drift {
                IdentityDrift::SameNameNewIdentity { name, was, now } => tracing::info!(
                    target: "nrr::adapters",
                    msg_key = "adapter-identity-changed-same-name",
                    adapter = %name, was = %was, now = %now,
                    "adapter kept its name and changed identity",
                ),
                IdentityDrift::SameIdentityNewName { id, was, now } => tracing::info!(
                    target: "nrr::adapters",
                    msg_key = "adapter-renamed-same-identity",
                    identity = %id, was = %was, now = %now,
                    "adapter kept its identity and was renamed",
                ),
            }
        }
        drifts
    }

    /// Poll the source and advance the debounce state machine.
    ///
    /// `now_ms` is a monotonic millisecond counter (injected in tests).
    /// Returns changes whose debounce window has elapsed.
    pub fn update(&self, now_ms: u64) -> Vec<AdapterAvailabilityChange> {
        self.last_read_ms.store(now_ms, Ordering::Release);
        let infos = match self.source.enumerate_all() {
            Ok(v) => v,
            Err(_) => return Vec::new(), // source unavailable — no changes
        };
        self.note_identity_drift(&infos);

        // Classify current state from the fresh enumeration.
        let mut current: HashMap<u32, (String, AdapterAvailability)> = HashMap::new();
        for info in &infos {
            if let Some(avail) = monitored_availability(info) {
                current.insert(info.index, (info.stable_id(), avail));
            }
        }

        let mut confirmed = self.confirmed.lock().unwrap();
        let mut pending = self.pending.lock().unwrap();
        let mut changes = Vec::new();

        // Mark adapters that disappeared from the enumeration as Absent.
        let all_indices: Vec<u32> = confirmed.keys().copied().collect();
        for idx in all_indices {
            if !current.contains_key(&idx) {
                let entry = confirmed.get(&idx).unwrap().clone();
                if entry.availability != AdapterAvailability::Absent {
                    pending
                        .entry(idx)
                        .or_insert((AdapterAvailability::Absent, now_ms));
                }
            }
        }

        // Process current enumeration.
        for (&idx, (_stable_id, new_avail)) in &current {
            let confirmed_avail = confirmed
                .get(&idx)
                .map(|e| e.availability)
                .unwrap_or(AdapterAvailability::Absent);

            if *new_avail == confirmed_avail {
                // Stable — cancel any pending transition for this adapter.
                pending.remove(&idx);
                continue;
            }

            // State differs from confirmed — update or start debounce.
            match pending.get_mut(&idx) {
                Some((candidate, _first_seen)) if *candidate == *new_avail => {
                    // Same candidate still active — debounce ticking.
                }
                _ => {
                    // New candidate (or different candidate) — reset timer.
                    pending.insert(idx, (*new_avail, now_ms));
                }
            }
        }

        // A clock read earlier than a transition's start says nothing about how
        // long it has held: its window restarts now rather than waiting for
        // the clock to catch up.
        for (_, first_ms) in pending.values_mut() {
            *first_ms = (*first_ms).min(now_ms);
        }

        // Emit any pending transitions whose quiet period has elapsed.
        let expired: Vec<u32> = pending
            .iter()
            .filter(|(_, (_, first_ms))| now_ms.saturating_sub(*first_ms) >= self.debounce_ms)
            .map(|(&idx, _)| idx)
            .collect();

        for idx in expired {
            if let Some((new_avail, _)) = pending.remove(&idx) {
                let old = confirmed
                    .get(&idx)
                    .map(|e| e.availability)
                    .unwrap_or(AdapterAvailability::Absent);

                let stable_id = current
                    .get(&idx)
                    .map(|(id, _)| id.clone())
                    .or_else(|| confirmed.get(&idx).map(|e| e.stable_id.clone()))
                    .unwrap_or_default();

                confirmed.insert(
                    idx,
                    ConfirmedEntry {
                        stable_id: stable_id.clone(),
                        availability: new_avail,
                    },
                );

                changes.push(AdapterAvailabilityChange {
                    index: idx,
                    stable_id,
                    old,
                    new: new_avail,
                });
            }
        }

        changes
    }

    /// Synchronous snapshot of currently confirmed availability for a set of
    /// adapter indices. Returns `Absent` for indices not yet confirmed.
    pub fn availability_for(&self, index: u32) -> AdapterAvailability {
        self.confirmed
            .lock()
            .unwrap()
            .get(&index)
            .map(|e| e.availability)
            .unwrap_or(AdapterAvailability::Absent)
    }

    /// Force an immediate re-enumeration, bypassing the debounce window.
    /// Used after sleep/resume to quickly re-establish state.
    /// Returns all adapters that changed compared to last confirmed state.
    pub fn force_refresh(&self, now_ms: u64) -> Vec<AdapterAvailabilityChange> {
        self.last_read_ms.store(now_ms, Ordering::Release);
        // Clear any pending debounce state.
        self.pending.lock().unwrap().clear();

        let infos = match self.source.enumerate_all() {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };

        let mut current: HashMap<u32, (String, AdapterAvailability)> = HashMap::new();
        for info in &infos {
            if let Some(avail) = monitored_availability(info) {
                current.insert(info.index, (info.stable_id(), avail));
            }
        }

        let mut confirmed = self.confirmed.lock().unwrap();
        let mut changes = Vec::new();

        // Emit changes for all adapters that differ from confirmed state.
        for (&idx, (stable_id, new_avail)) in &current {
            let old = confirmed
                .get(&idx)
                .map(|e| e.availability)
                .unwrap_or(AdapterAvailability::Absent);
            if *new_avail != old {
                confirmed.insert(
                    idx,
                    ConfirmedEntry {
                        stable_id: stable_id.clone(),
                        availability: *new_avail,
                    },
                );
                changes.push(AdapterAvailabilityChange {
                    index: idx,
                    stable_id: stable_id.clone(),
                    old,
                    new: *new_avail,
                });
            }
        }

        // Emit Absent for adapters that disappeared.
        let gone: Vec<u32> = confirmed
            .keys()
            .filter(|&&k| !current.contains_key(&k))
            .copied()
            .collect();
        for idx in gone {
            if let Some(entry) = confirmed.remove(&idx) {
                if entry.availability != AdapterAvailability::Absent {
                    changes.push(AdapterAvailabilityChange {
                        index: idx,
                        stable_id: entry.stable_id,
                        old: entry.availability,
                        new: AdapterAvailability::Absent,
                    });
                }
            }
        }

        changes
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn adapter(
        idx: u32,
        name: &str,
        desc: &str,
        itype: InterfaceType,
        status: IfOperStatus,
        ips: Vec<Ipv4Addr>,
        gws: Vec<Ipv4Addr>,
    ) -> AdapterInfo {
        AdapterInfo {
            index: idx,
            adapter_name: name.to_string(),
            description: desc.to_string(),
            friendly_name: desc.to_string(),
            mac: Some([0xAA, 0xBB, 0xCC, 0, 0, idx as u8]),
            interface_type: itype,
            oper_status: status,
            ipv4_addresses: ips,
            ipv6_addresses: Vec::new(),
            gateways: gws,
        }
    }

    /// A tunnel adapter with NO MAC, so `stable_id()` falls back to the GUID —
    /// the shape a VPN client actually presents, and the only shape where the
    /// identity question has two possible answers.
    fn tun(idx: u32, guid: &str, name: &str) -> AdapterInfo {
        AdapterInfo {
            index: idx,
            adapter_name: guid.to_string(),
            description: "TAP-Windows Adapter V9".to_string(),
            friendly_name: name.to_string(),
            mac: None,
            interface_type: InterfaceType::Tunnel,
            oper_status: IfOperStatus::Up,
            ipv4_addresses: vec![Ipv4Addr::new(10, 8, 0, 2)],
            ipv6_addresses: Vec::new(),
            gateways: vec![Ipv4Addr::new(10, 8, 0, 1)],
        }
    }

    fn monitor_with(source: Arc<MockAdapterEventSource>) -> AdapterMonitor {
        AdapterMonitor::new(source, 0)
    }

    #[test]
    fn an_adapter_that_keeps_its_name_and_changes_identity_is_reported() {
        let source = Arc::new(MockAdapterEventSource::new());
        let monitor = monitor_with(Arc::clone(&source));
        source.set(vec![tun(30, "{OLD-GUID}", "examplevpn")]);
        assert!(
            monitor
                .note_identity_drift(&source.enumerate_all().unwrap())
                .is_empty(),
            "the first sighting establishes the pairing, it does not drift from anything"
        );

        // Reconnect: same connection name, adapter recreated under a new GUID.
        source.set(vec![tun(31, "{NEW-GUID}", "examplevpn")]);
        let drifts = monitor.note_identity_drift(&source.enumerate_all().unwrap());
        assert_eq!(
            drifts,
            vec![IdentityDrift::SameNameNewIdentity {
                name: "examplevpn".to_string(),
                was: "{OLD-GUID}".to_string(),
                now: "{NEW-GUID}".to_string(),
            }]
        );
    }

    #[test]
    fn an_adapter_that_keeps_its_identity_and_is_renamed_is_reported() {
        let source = Arc::new(MockAdapterEventSource::new());
        let monitor = monitor_with(Arc::clone(&source));
        source.set(vec![tun(30, "{SAME-GUID}", "examplevpn v2")]);
        monitor.note_identity_drift(&source.enumerate_all().unwrap());

        source.set(vec![tun(30, "{SAME-GUID}", "examplevpn v3")]);
        let drifts = monitor.note_identity_drift(&source.enumerate_all().unwrap());
        assert_eq!(
            drifts,
            vec![IdentityDrift::SameIdentityNewName {
                id: "{SAME-GUID}".to_string(),
                was: "examplevpn v2".to_string(),
                now: "examplevpn v3".to_string(),
            }]
        );
    }

    #[test]
    fn a_steady_adapter_never_reports_drift() {
        // Positive control for the two above: the detector must be silent on
        // the case that happens every tick, or its reports mean nothing.
        let source = Arc::new(MockAdapterEventSource::new());
        let monitor = monitor_with(Arc::clone(&source));
        source.set(vec![tun(30, "{SAME-GUID}", "examplevpn")]);
        for _ in 0..5 {
            assert!(monitor
                .note_identity_drift(&source.enumerate_all().unwrap())
                .is_empty());
        }
    }

    /// Field case: a laptop's wired port and a second adapter of the same card
    /// report one MAC, so both carry one identity under two names. Nothing
    /// changes, yet every tick logged each one as renamed to the other.
    #[test]
    fn two_adapters_sharing_one_identity_are_not_a_rename_every_tick() {
        let source = Arc::new(MockAdapterEventSource::new());
        let monitor = monitor_with(Arc::clone(&source));
        let mut wired = tun(26, "{WIRED}", "Ethernet");
        wired.mac = Some([0x18, 0x69, 0x45, 0x80, 0xca, 0x96]);
        let mut twin = tun(10, "{TWIN}", "Ethernet 2");
        twin.mac = wired.mac;
        source.set(vec![wired, twin]);
        for tick in 0..5 {
            assert_eq!(
                monitor.note_identity_drift(&source.enumerate_all().unwrap()),
                Vec::new(),
                "tick {tick}: an unchanged adapter set reports no drift"
            );
        }
    }

    #[test]
    fn a_rename_is_reported_once_not_every_tick() {
        let source = Arc::new(MockAdapterEventSource::new());
        let monitor = monitor_with(Arc::clone(&source));
        source.set(vec![tun(30, "{SAME-GUID}", "examplevpn")]);
        monitor.note_identity_drift(&source.enumerate_all().unwrap());
        source.set(vec![tun(30, "{SAME-GUID}", "examplevpn renamed")]);
        assert_eq!(
            monitor
                .note_identity_drift(&source.enumerate_all().unwrap())
                .len(),
            1
        );
        for _ in 0..3 {
            assert!(monitor
                .note_identity_drift(&source.enumerate_all().unwrap())
                .is_empty());
        }
    }

    #[test]
    fn the_drift_ledger_stays_bounded() {
        let source = Arc::new(MockAdapterEventSource::new());
        let monitor = monitor_with(Arc::clone(&source));
        for i in 0..(IDENTITY_LEDGER_CAP as u32 * 3) {
            source.set(vec![tun(i, &format!("{{GUID-{i}}}"), &format!("link-{i}"))]);
            monitor.note_identity_drift(&source.enumerate_all().unwrap());
        }
        let ledger = monitor.identity_seen.lock().unwrap();
        assert!(ledger.order.len() <= IDENTITY_LEDGER_CAP);
        assert!(ledger.id_of_name.len() <= IDENTITY_LEDGER_CAP);
        assert!(ledger.name_of_id.len() <= IDENTITY_LEDGER_CAP);
    }

    fn eth_up_with_ip(idx: u32) -> AdapterInfo {
        adapter(
            idx,
            &format!("{{{idx}}}"),
            "Ethernet Controller",
            InterfaceType::Ethernet,
            IfOperStatus::Up,
            vec![Ipv4Addr::new(192, 168, 1, idx as u8)],
            vec![Ipv4Addr::new(192, 168, 1, 1)],
        )
    }

    fn eth_up_no_ip(idx: u32) -> AdapterInfo {
        adapter(
            idx,
            &format!("{{{idx}}}"),
            "Wireless Adapter",
            InterfaceType::Ethernet,
            IfOperStatus::Up,
            vec![],
            vec![],
        )
    }

    fn eth_down(idx: u32) -> AdapterInfo {
        adapter(
            idx,
            &format!("{{{idx}}}"),
            "Ethernet",
            InterfaceType::Ethernet,
            IfOperStatus::Down,
            vec![],
            vec![],
        )
    }

    fn loopback() -> AdapterInfo {
        adapter(
            1,
            "{LOOPBACK}",
            "Loopback",
            InterfaceType::Loopback,
            IfOperStatus::Up,
            vec![Ipv4Addr::new(127, 0, 0, 1)],
            vec![],
        )
    }

    fn hyper_v() -> AdapterInfo {
        adapter(
            2,
            "{HV}",
            "Hyper-V Virtual Ethernet",
            InterfaceType::Ethernet,
            IfOperStatus::Up,
            vec![Ipv4Addr::new(172, 16, 0, 1)],
            vec![Ipv4Addr::new(172, 16, 0, 254)],
        )
    }

    fn tunnel_vpn() -> AdapterInfo {
        adapter(
            3,
            "{VPN}",
            "WireGuard Tunnel",
            InterfaceType::Tunnel,
            IfOperStatus::Up,
            vec![Ipv4Addr::new(10, 0, 0, 2)],
            vec![Ipv4Addr::new(10, 0, 0, 1)],
        )
    }

    fn monitor(debounce: u64) -> (Arc<MockAdapterEventSource>, AdapterMonitor) {
        let src = Arc::new(MockAdapterEventSource::new());
        let mon = AdapterMonitor::new(Arc::clone(&src) as Arc<dyn AdapterEventSource>, debounce);
        (src, mon)
    }

    // ── classify_availability ─────────────────────────────────────────────

    #[test]
    fn available_adapter_classified_correctly() {
        let avail = classify_availability(&eth_up_with_ip(5)).unwrap();
        assert_eq!(avail, AdapterAvailability::Available);
    }

    #[test]
    fn up_with_no_ip_is_present_no_ip() {
        let avail = classify_availability(&eth_up_no_ip(5)).unwrap();
        assert_eq!(avail, AdapterAvailability::PresentNoIp);
    }

    #[test]
    fn down_adapter_is_present_down() {
        let avail = classify_availability(&eth_down(5)).unwrap();
        assert_eq!(avail, AdapterAvailability::PresentDown);
    }

    #[test]
    fn loopback_is_excluded() {
        assert!(classify_availability(&loopback()).is_none());
    }

    #[test]
    fn tunnel_is_excluded() {
        assert!(classify_availability(&tunnel_vpn()).is_none());
    }

    #[test]
    fn hyper_v_is_virtual_and_excluded() {
        assert!(is_virtual_adapter(&hyper_v()));
        assert!(classify_availability(&hyper_v()).is_none());
    }

    #[test]
    fn present_no_ip_needs_fail_closed() {
        assert!(AdapterAvailability::PresentNoIp.needs_fail_closed());
        assert!(!AdapterAvailability::Available.needs_fail_closed());
    }

    // ── AdapterMonitor read pacing ────────────────────────────────────────

    /// A monitor on a live change feed that has settled on one Available link.
    fn settled_on_feed(quiet_ms: u64) -> (Arc<MockAdapterEventSource>, AdapterMonitor) {
        let src = Arc::new(MockAdapterEventSource::new());
        let mon = AdapterMonitor::new(Arc::clone(&src) as Arc<dyn AdapterEventSource>, 500)
            .reading_on_change(Duration::from_millis(quiet_ms));
        mon.change_feed_live();
        src.set(vec![eth_up_with_ip(5)]);
        assert!(mon.update_if_due(0).is_empty());
        assert_eq!(mon.update_if_due(1_000).len(), 1, "the first link settles");
        (src, mon)
    }

    #[test]
    fn without_a_live_feed_every_call_reads() {
        let src = Arc::new(MockAdapterEventSource::new());
        let mon = AdapterMonitor::new(Arc::clone(&src) as Arc<dyn AdapterEventSource>, 500)
            .reading_on_change(Duration::from_secs(15));
        src.set(vec![eth_up_with_ip(5)]);
        assert!(mon.update_if_due(0).is_empty());
        assert_eq!(mon.update_if_due(600).len(), 1);
    }

    #[test]
    fn a_quiet_link_is_not_read_until_the_os_reports_a_change() {
        let (src, mon) = settled_on_feed(15_000);
        src.set(vec![eth_down(5)]);
        assert!(mon.update_if_due(2_000).is_empty());
        assert!(
            mon.update_if_due(3_000).is_empty(),
            "nothing read, nothing pending"
        );

        mon.note_os_change();
        assert!(
            mon.update_if_due(4_000).is_empty(),
            "the read starts the debounce"
        );
        let changes = mon.update_if_due(5_000);
        assert_eq!(changes.len(), 1, "a settling transition keeps being read");
        assert_eq!(changes[0].new, AdapterAvailability::PresentDown);
    }

    #[test]
    fn a_missed_event_is_caught_by_the_quiet_read() {
        let (src, mon) = settled_on_feed(15_000);
        src.set(vec![eth_down(5)]);
        assert!(mon.update_if_due(15_999).is_empty());
        assert!(
            mon.update_if_due(16_000).is_empty(),
            "quiet read starts the debounce"
        );
        assert_eq!(mon.update_if_due(17_000).len(), 1);
    }

    // ── AdapterMonitor debounce ───────────────────────────────────────────

    #[test]
    fn no_changes_emitted_within_debounce_window() {
        let (src, mon) = monitor(500);
        src.set(vec![eth_up_with_ip(5)]);
        let changes = mon.update(0);
        assert!(changes.is_empty(), "first poll must not emit immediately");
        let changes = mon.update(400); // 400ms < 500ms debounce
        assert!(changes.is_empty(), "within debounce window");
    }

    #[test]
    fn change_emitted_after_debounce_window() {
        let (src, mon) = monitor(500);
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0); // detect change
        let changes = mon.update(600); // 600ms > 500ms → emit
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].index, 5);
        assert_eq!(changes[0].new, AdapterAvailability::Available);
        assert_eq!(changes[0].old, AdapterAvailability::Absent);
    }

    #[test]
    fn rapid_toggle_resets_debounce_timer() {
        let (src, mon) = monitor(500);
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0); // detect → start timer

        // Change state again at t=300 → timer resets
        src.set(vec![eth_down(5)]);
        let changes = mon.update(300); // 300 < 500, and state changed again
        assert!(changes.is_empty(), "timer must reset on state change");

        // Now wait full 500ms from the reset (t=300+500=800)
        let changes = mon.update(800);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new, AdapterAvailability::PresentDown);
    }

    /// The clock the monitor is read with steps back by hours mid-transition:
    /// the link change still settles one window later, not once the clock has
    /// caught up again.
    #[test]
    fn a_clock_stepped_back_mid_transition_does_not_hold_the_change() {
        let (src, mon) = monitor(500);
        src.set(vec![eth_up_with_ip(5)]);
        let before = 4 * 60 * 60 * 1000;
        mon.update(before);
        assert!(mon.update(1_000).is_empty(), "the window restarts");
        let changes = mon.update(1_600);
        assert_eq!(changes.len(), 1, "the change waits for the old clock");
        assert_eq!(changes[0].new, AdapterAvailability::Available);
    }

    #[test]
    fn stable_state_cancels_pending_transition() {
        let (src, mon) = monitor(500);
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0); // detect change, start debounce

        // Revert to "confirmed" state (Absent) before debounce elapses
        src.set(vec![]); // adapter disappeared
                         // But then it comes back right away
        src.set(vec![eth_up_with_ip(5)]);
        let changes = mon.update(100);
        // State matches confirmed (Absent → Available → ... Absent again?)
        // Actually after update(0) confirmed=Absent, pending=Available@0
        // At t=100: source=Available; pending.candidate=Available, timer still running
        // No emit yet
        assert!(changes.is_empty());
    }

    #[test]
    fn adapter_disappears_becomes_absent() {
        let (src, mon) = monitor(100);
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0);
        mon.update(200); // confirm Available

        // Now adapter disappears
        src.set(vec![]);
        mon.update(200); // detect disappearance
        let changes = mon.update(400); // 200ms after detection > 100ms debounce
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new, AdapterAvailability::Absent);
    }

    #[test]
    fn multiple_adapters_tracked_independently() {
        let (src, mon) = monitor(100);
        src.set(vec![eth_up_with_ip(5), eth_up_with_ip(7)]);
        mon.update(0);
        let changes = mon.update(200);
        assert_eq!(changes.len(), 2);
    }

    #[test]
    fn secondary_no_ip_is_detected_as_present_no_ip() {
        let (src, mon) = monitor(100);
        src.set(vec![eth_up_no_ip(5)]);
        mon.update(0);
        let changes = mon.update(200);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new, AdapterAvailability::PresentNoIp);
        assert!(changes[0].new.needs_fail_closed());
    }

    #[test]
    fn force_refresh_skips_debounce() {
        let (src, mon) = monitor(5000); // very long debounce
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0); // detect, start debounce (would need 5000ms)
                       // force_refresh skips the window
        let changes = mon.force_refresh(0);
        assert_eq!(changes.len(), 1, "force_refresh must bypass debounce");
    }

    /// After a wake the state the monitor holds is from before the sleep. A
    /// requested refresh reads at once — paced by the OS change feed or not,
    /// debounce or not — and reports what changed, once.
    #[test]
    fn a_requested_refresh_reads_at_once_and_reports_once() {
        let (src, mon) = monitor(5000);
        let mon = mon.reading_on_change(Duration::from_secs(60));
        mon.change_feed_live();
        src.set(vec![eth_up_with_ip(5)]);
        assert!(mon.update_if_due(0).is_empty(), "first sighting debounces");
        assert!(mon.force_refresh(1).len() == 1, "baseline confirmed");

        // Slept: the link is gone, and no OS signal reported it.
        src.set(Vec::new());
        assert!(mon.update_if_due(2_000).is_empty(), "paced: not due");

        mon.request_refresh();
        let changes = mon.update_if_due(2_100);
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0].new, AdapterAvailability::Absent);
        assert!(
            mon.update_if_due(2_200).is_empty(),
            "one request, one forced read"
        );
    }

    /// A tunnel is the link a secondary route waits for: its arrival and its
    /// departure are reported by the monitor's own reads, with no OS signal.
    #[test]
    fn a_tunnel_coming_and_going_is_reported_without_an_os_signal() {
        let (src, mon) = monitor(100);
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0);
        mon.update(200);

        src.set(vec![eth_up_with_ip(5), tunnel_vpn()]);
        mon.update(300);
        let up = mon.update(500);
        assert_eq!(up.len(), 1, "tunnel arrival: {up:?}");
        assert_eq!(
            (up[0].index, up[0].new),
            (3, AdapterAvailability::Available)
        );

        src.set(vec![eth_up_with_ip(5)]);
        mon.update(600);
        let gone = mon.update(800);
        assert_eq!(gone.len(), 1, "tunnel departure: {gone:?}");
        assert_eq!(
            (gone[0].index, gone[0].new),
            (3, AdapterAvailability::Absent)
        );

        // Loopback and virtual-machine networks stay out, as before.
        src.set(vec![eth_up_with_ip(5), loopback(), hyper_v()]);
        mon.update(700);
        assert!(mon.update(900).is_empty());
    }

    #[test]
    fn availability_for_returns_absent_before_first_confirm() {
        let (_, mon) = monitor(100);
        assert_eq!(mon.availability_for(99), AdapterAvailability::Absent);
    }

    #[test]
    fn availability_for_returns_confirmed_state() {
        let (src, mon) = monitor(100);
        src.set(vec![eth_up_with_ip(5)]);
        mon.update(0);
        mon.update(200);
        assert_eq!(mon.availability_for(5), AdapterAvailability::Available);
    }

    // ── text_indicates_vpn_tunnel ────────────────────────────────────────────

    #[test]
    fn recognizes_common_vpn_adapter_strings() {
        // TAP-Windows presents its `Type` as plain Ethernet — only the name/
        // description text says "this is a VPN adapter".
        assert!(text_indicates_vpn_tunnel("TAP-Windows Adapter V9"));
        assert!(text_indicates_vpn_tunnel("WireGuard Tunnel"));
        assert!(text_indicates_vpn_tunnel("OpenVPN Data Channel Offload"));
        assert!(text_indicates_vpn_tunnel(
            "Local Area Connection* 9 (WAN Miniport PPP)"
        ));
        assert!(text_indicates_vpn_tunnel("My Company VPN"));
        // Case-insensitive.
        assert!(text_indicates_vpn_tunnel("wintun TUNNEL"));
    }

    #[test]
    fn ordinary_adapter_text_is_not_flagged() {
        assert!(!text_indicates_vpn_tunnel("Ethernet Connection"));
        assert!(!text_indicates_vpn_tunnel("Wi-Fi 6E Adapter"));
        assert!(!text_indicates_vpn_tunnel(""));
    }

    #[test]
    fn a_device_word_inside_an_ordinary_word_is_not_a_tunnel() {
        for name in [
            "Neptune Host-Only Network",
            "Stapler LAN",
            "Happpy NIC",
            "Fortune",
        ] {
            assert!(!text_indicates_vpn_tunnel(name), "{name}");
        }
    }

    #[test]
    fn device_names_with_an_index_or_an_embedded_marker_stay_tunnels() {
        for name in [
            "tun0",
            "tap1",
            "ppp0",
            "tap0901",
            "utun3",
            "tunl0",
            "ip6gretap0",
            "Wintun Userspace",
            "TAP-ExampleVPN Windows Adapter V9",
        ] {
            assert!(text_indicates_vpn_tunnel(name), "{name}");
        }
    }

    /// The built-in Windows VPN protocols are tunnels by their miniport name.
    #[test]
    fn built_in_windows_vpn_miniports_are_tunnels() {
        for name in [
            "WAN Miniport (L2TP)",
            "WAN Miniport (PPTP)",
            "WAN Miniport (SSTP)",
            "WAN Miniport (IKEv2)",
        ] {
            assert!(text_indicates_vpn_tunnel(name), "{name}");
        }
    }

    /// An uplink read as a tunnel is exempted from the kill-switch, and for
    /// many providers PPPoE is the internet link itself; mobile broadband and
    /// USB tethering are uplinks too.
    #[test]
    fn pppoe_mobile_broadband_and_tethering_are_not_tunnels() {
        for name in [
            "WAN Miniport (PPPOE)",
            "PPPoE",
            "PPPoE connection",
            "pppoe-wan",
            "Generic Mobile Broadband Adapter",
            "Mobile Broadband Connection",
            "Qualcomm Snapdragon X55 5G WWAN",
            "wwan0",
            "Remote NDIS based Internet Sharing Device",
            "Samsung Mobile USB Remote NDIS Network Device",
            "Android USB Ethernet/RNDIS",
            "rndis0",
            "usb0",
            "Apple Mobile Device Ethernet",
        ] {
            assert!(!text_indicates_vpn_tunnel(name), "{name}");
        }
    }

    /// PPPoE is an uplink even on a hypervisor host: the VM-network tie-break
    /// reads the same notion of "tunnel", so dropping PPPoE from it must not
    /// turn a PPPoE link into a VM network either.
    #[test]
    fn a_pppoe_link_is_neither_a_tunnel_nor_a_vm_network() {
        assert!(!names_indicate_virtual_machine_network(
            "WAN Miniport (PPPOE)",
            "Home Internet"
        ));
        // The tie-break still keeps a tunnel out of the VM exemption.
        assert!(!names_indicate_virtual_machine_network(
            "WAN Miniport (L2TP)",
            "Hyper-V Work VPN"
        ));
    }
}
