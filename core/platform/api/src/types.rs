//! Neutral platform-level network value types.
//!
//! These types represent the platform's view of the routing/packet-filter state
//! — they are **not** business-domain types. `CanonicalProfile` (from
//! `nrr-domain`) is converted to `ApplyActionPlan` by the service layer before
//! being handed to the OS enforcement backend (on Windows, the WFP one).
//! Per the policy/mechanism seam these DEFINITIONS live in the neutral
//! `nrr-platform-api`; each OS backend consumes them and implements the ports.
//!
//! Both families are enforced per destination: IPv6 hosts ride their own set
//! (`remote_ip_set_v6`) on the v6 layers, the twin of the IPv4 one. A plan names
//! IPv6 only while a link carries the family.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::dns::AddressFamily;
use crate::enforcement::RouteTableRef;

// ── WFP identity ────────────────────────────────────────────────────────────
//
// Stable byte-array identifiers for NetRuleRouter's own WFP provider/sub-layer.
// They are pure data (`[u8; 16]`), so they live in the neutral crate alongside
// the WFP value-types and the `snapshot` hashing logic that references them; the
// Windows backend re-exports them and converts to `windows::core::GUID`.

/// NetRuleRouter WFP provider GUID `{B4E0D8A2-3F7C-4E1B-9D5F-6C2A8B0E1F3D}`.
pub const WFP_PROVIDER_GUID: [u8; 16] = [
    0xB4, 0xE0, 0xD8, 0xA2, // Data1
    0x3F, 0x7C, // Data2
    0x4E, 0x1B, // Data3
    0x9D, 0x5F, 0x6C, 0x2A, 0x8B, 0x0E, 0x1F, 0x3D, // Data4
];

/// NetRuleRouter WFP sub-layer GUID `{C1D2E3F4-5A6B-7C8D-9E0F-1A2B3C4D5E6F}`.
pub const WFP_SUBLAYER_GUID: [u8; 16] = [
    0xC1, 0xD2, 0xE3, 0xF4, // Data1
    0x5A, 0x6B, // Data2
    0x7C, 0x8D, // Data3
    0x9E, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, // Data4
];

/// Base weight for individual WFP filters within our sub-layer; each filter's
/// weight = `FILTER_WEIGHT_BASE + canonical_position_index` for deterministic
/// evaluation order. Neutral numeric constant so the `fail_closed` planning
/// logic can reference it.
pub const FILTER_WEIGHT_BASE: u64 = 0x0010_0000;

// ── Route table ───────────────────────────────────────────────────────────────

/// One route entry in the host forwarding table, either address family.
/// Mirrors the relevant fields of `MIB_IPFORWARD_ROW2`.
///
/// `destination` and `next_hop` must belong to the SAME family — no route table
/// can hold a v4 prefix reached through a v6 gateway. The invariant is checked
/// by [`RouteEntry::family`], which the per-OS lowering consults before it
/// touches the kernel: a mismatch is a bug in our own planner, and it must
/// surface there rather than be handed to the OS.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Destination network address.
    pub destination: IpAddr,
    /// CIDR prefix length (0–32 for IPv4, 0–128 for IPv6).
    pub prefix_length: u8,
    /// Next-hop gateway address, same family as `destination`.
    pub next_hop: IpAddr,
    /// Interface index (`IfIndex`).
    pub interface_index: u32,
    /// Route metric. Lower = preferred.
    pub metric: u32,
    /// `true` when this entry was added by our apply layer.
    /// Used to distinguish our routes from system/DHCP/VPN routes.
    pub is_ours: bool,
    /// Which routing table this entry belongs to.
    /// Defaults to [`RouteTableRef::Main`]; the Windows lowering only ever
    /// produces `Main` and ignores the rest. `#[serde(skip)]` keeps the
    /// persisted / hashed RouteEntry shape unchanged (Windows snapshot + IPC
    /// are untouched), so no state-DB wipe is needed. The Linux lowering
    /// populates `Principal` / `Tagged`.
    #[serde(skip)]
    pub table: RouteTableRef,
}

impl RouteEntry {
    /// The family this route belongs to, or `None` when destination and next
    /// hop disagree — a shape no forwarding table can hold.
    #[must_use]
    pub fn family(&self) -> Option<AddressFamily> {
        let family = AddressFamily::of(self.destination);
        // An unspecified next hop is the on-link form: no gateway, so nothing
        // to disagree with.
        if self.next_hop.is_unspecified() || AddressFamily::of(self.next_hop) == family {
            Some(family)
        } else {
            None
        }
    }

    /// Widest prefix this route's family allows.
    #[must_use]
    pub fn max_prefix_length(&self) -> u8 {
        match self.destination {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    /// A single-host route (`/32` or `/128`) — what a resolved rule host gets.
    #[must_use]
    pub fn is_host_route(&self) -> bool {
        self.prefix_length == self.max_prefix_length()
    }
}

// ── WFP types ─────────────────────────────────────────────────────────────────

/// Opaque token representing an open packet-filter engine session.
///
/// Created by `WindowsApiPort::wfp_engine_open`. Must be closed via
/// `WindowsApiPort::wfp_engine_close`. In the Windows backend this wraps the raw
/// `HFWPENGINE` handle as a `u64`; in tests it is an opaque integer.
///
/// Design rule: no raw `HANDLE`/`HFWPENGINE` TYPE crosses the public
/// API — only the `u64` handle VALUE, which the OS backend that opened it turns
/// back into its native handle. `raw` is `pub` so the OS backend crate can
/// still build and read the token.
#[derive(Debug, Serialize, Deserialize)]
pub struct WfpEngineToken {
    /// Raw handle value. `u64` covers both 32-bit and 64-bit Windows.
    pub raw: u64,
}

/// Stable identifier for a WFP filter managed by this product.
///
/// Generated as UUIDv5(`PROVIDER_GUID || rule_id || layer_key`) so that
/// re-applying the same rule produces the same `WfpFilterId` —
/// enabling idempotency without enumerating existing filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WfpFilterId {
    pub raw: u64,
}

impl WfpFilterId {
    /// Construct from a precomputed `u64` seed. Used by the per-SID decision
    /// runner to derive deterministic ids from a `(sid, role, stable_id)`
    /// triple.
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }
}

/// The WFP layer a filter belongs to.
///
/// The ALE connect layers classify TCP/UDP flows; the packet layers catch the
/// protocols those cannot see.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpLayerKey {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` — outbound per-flow IPv4 (TCP connect
    /// + first UDP send). Does NOT classify ICMP/IGMP/GRE/ESP.
    AleAuthConnectV4,
    /// `FWPM_LAYER_OUTBOUND_IPPACKET_V4` — outbound IPv4 packet layer. Sees
    /// every outbound IP packet (incl. ICMP/IGMP/GRE/ESP), used by the
    /// multi-protocol kill-switch to block protocols the ALE connect layer
    /// can't see (e.g. ping). ⚠ This layer does NOT expose `ALE_USER_ID` or
    /// `ALE_APP_ID`: a filter here MUST have `user_sid = None` and
    /// `app_pattern = None`, or `FwpmFilterAdd0` fails `FWP_E_CONDITION_NOT_FOUND`.
    OutboundIpPacketV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6` — outbound per-flow IPv6 (TCP connect
    /// and first UDP send). The IPv6 twin of [`AleAuthConnectV4`]; does NOT
    /// classify ICMPv6 or other non-TCP/UDP protocols (that is the V6 packet
    /// layer's job). Used by the catch-all kill-switch to cut all outbound
    /// IPv6 TCP/UDP off-tunnel.
    AleAuthConnectV6,
    /// `FWPM_LAYER_OUTBOUND_IPPACKET_V6` — outbound IPv6 packet layer. Sees
    /// every outbound IPv6 packet (incl. ICMPv6/etc.), the IPv6 twin of
    /// [`OutboundIpPacketV4`] and where the catch-all kill-switch cuts IPv6
    /// protocols the ALE connect layer can't see. ⚠ Like the V4 packet layer,
    /// it does NOT expose `ALE_USER_ID` or `ALE_APP_ID`: a filter here MUST
    /// have `user_sid = None` and `app_pattern = None`, or `FwpmFilterAdd0`
    /// fails `FWP_E_CONDITION_NOT_FOUND`.
    OutboundIpPacketV6,
    /// `FWPM_LAYER_OUTBOUND_TRANSPORT_V4` — outbound IPv4 transport layer.
    /// Sits below ALE, above the packet layer; classifies every outbound
    /// transport-protocol send (TCP/UDP/ICMP and raw-socket protocols) and —
    /// unlike the packet layer — DOES expose `FWPM_CONDITION_IP_PROTOCOL`,
    /// so it is the only place a protocol-narrowed block with no ALE context
    /// can live. Caveats: stack-originated IGMP and kernel-injected
    /// GRE/ESP tunnels bypass this layer (they never traverse the transport
    /// stack), and like the packet layer it has NO `ALE_USER_ID` / `ALE_APP_ID`
    /// — `user_sid` and `app_pattern` MUST be `None` here.
    OutboundTransportV4,
    /// `FWPM_LAYER_OUTBOUND_TRANSPORT_V6` — the IPv6 twin of
    /// [`OutboundTransportV4`], where the blanket posture cuts ICMPv6, GRE and
    /// ESP by protocol. A protocol-less block at the packet layer would cut the
    /// system's IKE as well, which no user condition there can spare.
    ///
    /// [`OutboundTransportV4`]: WfpLayerKey::OutboundTransportV4
    OutboundTransportV6,
    /// `FWPM_LAYER_IPFORWARD_V4` — IPv4 packets the machine forwards for
    /// others (WSL, Docker Desktop, connection sharing). Locally originated
    /// traffic never reaches it, and nothing above it does either: no user,
    /// app, protocol or port condition — the destination, and the interface
    /// the packet is forwarded out of.
    IpForwardV4,
    /// `FWPM_LAYER_IPFORWARD_V6` — the IPv6 twin of [`IpForwardV4`].
    ///
    /// [`IpForwardV4`]: WfpLayerKey::IpForwardV4
    IpForwardV6,
}

impl WfpLayerKey {
    /// Whether `FWPM_CONDITION_IP_PROTOCOL` is a valid condition at this
    /// layer. Per the Win32 "Filtering conditions available at each filtering
    /// layer" reference: the ALE connect and transport layers expose it; the
    /// IPPACKET layers do NOT — a protocol-narrowed filter at the
    /// packet layer fails `FwpmFilterAdd0` with `FWP_E_CONDITION_NOT_FOUND`,
    /// silently voiding the multi-protocol kill-switch.
    pub fn supports_ip_protocol(self) -> bool {
        !matches!(
            self,
            WfpLayerKey::OutboundIpPacketV4
                | WfpLayerKey::OutboundIpPacketV6
                | WfpLayerKey::IpForwardV4
                | WfpLayerKey::IpForwardV6
        )
    }

    /// Whether this layer classifies IPv6. The layer fixes the family, so an
    /// address condition of the wrong family simply never matches — a filter
    /// that installs, reports success and enforces nothing.
    pub fn is_v6(self) -> bool {
        matches!(
            self,
            WfpLayerKey::AleAuthConnectV6
                | WfpLayerKey::OutboundIpPacketV6
                | WfpLayerKey::OutboundTransportV6
                | WfpLayerKey::IpForwardV6
        )
    }

    /// Whether this layer classifies forwarded packets, where a filter of ours
    /// may carry only the destination and the egress interface.
    pub fn is_forwarding(self) -> bool {
        matches!(self, WfpLayerKey::IpForwardV4 | WfpLayerKey::IpForwardV6)
    }

    /// Whether `FWPM_CONDITION_ALE_USER_ID` / `FWPM_CONDITION_ALE_APP_ID` are
    /// valid conditions at this layer (ALE layers only).
    pub fn supports_ale_scoping(self) -> bool {
        matches!(
            self,
            WfpLayerKey::AleAuthConnectV4 | WfpLayerKey::AleAuthConnectV6
        )
    }
}

/// Action a WFP filter takes when its conditions match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpAction {
    /// `FWP_ACTION_BLOCK` — drop the connection.
    Block,
    /// `FWP_ACTION_PERMIT` — allow the connection.
    Permit,
}

/// [`WfpFilterSpec::user_sid`] value that scopes an ALE filter to the
/// machine's service accounts instead of one user. Not a SID: the apply layer
/// expands it into one allow-ACE per [`SERVICE_ACCOUNT_SIDS`] entry, and
/// enumeration folds that descriptor back into this value.
pub const SERVICE_ACCOUNTS_PRINCIPAL: &str = "nrr:service-accounts";

/// The accounts [`SERVICE_ACCOUNTS_PRINCIPAL`] stands for: LocalSystem,
/// LocalService, NetworkService, the SERVICE logon group every
/// SCM-started process carries, and NT SERVICE\ALL SERVICES. The last two
/// cover the per-service `S-1-5-80-*` SIDs without naming each one.
pub const SERVICE_ACCOUNT_SIDS: [&str; 5] =
    ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-6", "S-1-5-80-0"];

/// Whether `principal` is a machine account: one of [`SERVICE_ACCOUNT_SIDS`]
/// or a per-service `S-1-5-80-*` SID. Its traffic follows the route-table
/// owner's rules.
#[must_use]
pub fn is_service_account_sid(principal: &str) -> bool {
    SERVICE_ACCOUNT_SIDS
        .iter()
        .any(|sid| sid.eq_ignore_ascii_case(principal))
        || principal.starts_with("S-1-5-80-")
}

/// Whether `sid` names a person: a local or domain account (`S-1-5-21-…`)
/// or a cloud (Entra ID) account (`S-1-12-1-…`). The one definition every
/// "is this a signed-in user" filter uses; service identities never match.
#[must_use]
pub fn is_user_account_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")
}

/// Who an ALE filter applies to, read from [`WfpFilterSpec::user_sid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfpPrincipal<'a> {
    /// No user condition.
    Anyone,
    /// One account, by SID.
    User(&'a str),
    /// [`SERVICE_ACCOUNT_SIDS`].
    ServiceAccounts,
}

impl<'a> WfpPrincipal<'a> {
    /// The scope a stored `user_sid` names.
    #[must_use]
    pub fn of(user_sid: Option<&'a str>) -> Self {
        match user_sid {
            None => Self::Anyone,
            Some(SERVICE_ACCOUNTS_PRINCIPAL) => Self::ServiceAccounts,
            Some(sid) => Self::User(sid),
        }
    }
}

/// Specification for a WFP filter to be added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterSpec {
    /// Which layer this filter belongs to.
    pub layer: WfpLayerKey,
    /// What to do when conditions match.
    pub action: WfpAction,
    /// Match condition: specific remote IPv4 address (None = any).
    pub remote_ip: Option<Ipv4Addr>,
    /// Match condition: a SET of remote IPv4 addresses. WFP joins multiple
    /// conditions on one field with OR, so a single filter guards the whole
    /// set — the packed form that keeps the standing filter count bounded by
    /// slots instead of addresses (see [`crate::wfp_slotting`]). Sorted,
    /// non-empty when used; empty = no set condition. Mutually exclusive with
    /// `remote_ip` (a one-address set is still a set — its id and lifecycle
    /// follow its chunk).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_set: Vec<Ipv4Addr>,
    /// Match condition: a SET of remote IPv6 hosts, each lowered as a `/128`
    /// `FWP_V6_ADDR_AND_MASK`. The IPv6 twin of [`Self::remote_ip_set`], and
    /// packed by the same partition: the remote-address field is one field
    /// whichever family the layer is, so an unpacked v6 half would grow the
    /// standing set linearly again. Mutually exclusive with
    /// [`Self::remote_subnet_v6`] (a host is a `/128`; the subnet form is for
    /// real prefixes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_set_v6: Vec<Ipv6Addr>,
    /// Match condition: specific remote port (None = any).
    pub remote_port: Option<u16>,
    /// Filter weight within our sub-layer.
    /// Deterministic: `BASE_WEIGHT + canonical_position_index`.
    pub weight: u64,
    /// Stable identifier seed — used to compute the filter's UUID key via
    /// UUIDv5. The same seed always produces the same UUID, enabling
    /// idempotent applies without enumerating existing filters.
    pub id: WfpFilterId,
    /// Match condition: connection's user SID
    /// (`FWPM_CONDITION_ALE_USER_ID`). `None` = any user (system-wide
    /// filter). `Some(sid)` = filter only matches connections from
    /// processes whose token user SID equals `sid`. Multi-active per-
    /// user routing sets one filter per (user-SID, decision) pair so
    /// concurrent users have independent routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Match condition: process executable
    /// (`FWPM_CONDITION_ALE_APP_ID`). `None` = any process.
    /// `Some(path)` = filter only matches connections initiated by the
    /// given executable. The path is the user-facing Win32 path
    /// (`C:\Path\app.exe`); the production apply layer converts it to
    /// the NT-format byte blob via `FwpmGetAppIdFromFileName0` before
    /// adding the filter. The `Application` rule kind uses this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_pattern: Option<String>,
    /// Match condition: the
    /// connection's **egress local interface**
    /// (`FWPM_CONDITION_IP_LOCAL_INTERFACE`, `FWP_UINT64` interface
    /// LUID). `None` = any interface (the default for every rule-driven
    /// filter). `Some(luid)` = the filter only matches connections the
    /// OS route lookup would send out the interface with this LUID.
    ///
    /// This is the primitive behind the leak-proof kill-switch: a
    /// `Permit` filter carrying `local_interface_luid = Some(secondary_luid)`
    /// over a lower-weight `Block` filter for the same destination means
    /// "permit only while the route egresses the secondary adapter; the instant the
    /// secondary adapter drops and traffic would fall back to another interface the
    /// permit stops matching and the block fires — with no reactive
    /// route reinstall and no race window".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_luid: Option<u64>,
    /// Match condition: a
    /// remote IPv4 **subnet** as `(network, prefix_len)`, mapped to
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` — the SUFFIX-LESS field key, the
    /// layer already fixes the address family — with an `FWP_V4_ADDR_AND_MASK`
    /// value. The `_V4`/`_V6` spellings exist in the headers but do not
    /// materialise a filter; that was a whole day of filters that silently
    /// never appeared. `None` = no subnet condition. Mutually exclusive with
    /// `remote_ip` (an exact host is a /32 — use `remote_ip` for that).
    ///
    /// The catch-all kill-switch uses this to carve the system exemptions
    /// the block must never cover: loopback `127.0.0.0/8`, link-local
    /// `169.254.0.0/16`, and the user's local subnet (so DHCP, the local
    /// router/DNS, and LAN keep working while everything else is blocked
    /// off-tunnel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_subnet: Option<(Ipv4Addr, u8)>,
    /// Match condition: a remote IPv6 **subnet** as `(network, prefix_len)`, mapped
    /// to `FWPM_CONDITION_IP_REMOTE_ADDRESS` — the same suffix-less field key
    /// as the IPv4 twin — with an `FWP_V6_ADDR_AND_MASK` value. `None` = no
    /// subnet condition. The IPv6 twin of [`remote_subnet`].
    ///
    /// The catch-all kill-switch uses this to carve the IPv6 system exemptions
    /// its block-everything must never cover: loopback `::1/128` and link-local
    /// `fe80::/10`. Single hosts go in [`Self::remote_ip_set_v6`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_subnet_v6: Option<(Ipv6Addr, u8)>,
    /// Match condition: SEVERAL remote subnets of the layer's family, one
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` condition each. WFP ORs conditions
    /// that share a field key, so one filter carries a whole tunnel's networks.
    /// Two or more entries; a single subnet uses [`Self::remote_subnet`] /
    /// [`Self::remote_subnet_v6`], and the three are mutually exclusive. Sorted
    /// and free of duplicates when emitted by codegen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_subnet_set: Vec<(IpAddr, u8)>,
    /// Match condition (multi-protocol kill-switch): IP protocol
    /// number (`FWPM_CONDITION_IP_PROTOCOL`, `FWP_UINT8`). Common values:
    /// ICMP=1, IGMP=2, TCP=6, UDP=17, GRE=47, ESP=50. `None` = any protocol.
    /// ⚠ Only valid at layers where
    /// [`WfpLayerKey::supports_ip_protocol`] is true (ALE connect, transport).
    /// The IPPACKET layers do NOT expose this condition — a protocol-narrowed
    /// packet-layer filter fails `FwpmFilterAdd0` with
    /// `FWP_E_CONDITION_NOT_FOUND`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_protocol: Option<u8>,
}

/// Most subnet conditions one filter carries (`remote_subnet_set`). The
/// engine accepts far more; this is the bound codegen and decode both keep.
pub const MAX_REMOTE_SUBNETS: usize = 256;

fn subnet_has_v4(net: Ipv4Addr, len: u8, ip: Ipv4Addr) -> bool {
    let len = u32::from(len.min(32));
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(net) & mask == u32::from(ip) & mask
}

fn subnet_has_v6(net: Ipv6Addr, len: u8, ip: Ipv6Addr) -> bool {
    let len = u32::from(len.min(128));
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    u128::from(net) & mask == u128::from(ip) & mask
}

fn set_has(set: &[(IpAddr, u8)], ip: IpAddr) -> bool {
    set.iter().any(|(net, len)| match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => subnet_has_v4(*n, *len, a),
        (IpAddr::V6(n), IpAddr::V6(a)) => subnet_has_v6(*n, *len, a),
        _ => false,
    })
}

impl WfpFilterSpec {
    /// The narrow, address-independent shape emitted for an app kill-switch
    /// permit or block. This alone does not establish that its peer exists.
    #[must_use]
    pub fn is_app_guard_candidate(&self) -> bool {
        self.layer.supports_ale_scoping()
            && self.user_sid.as_deref().is_some_and(|sid| !sid.is_empty())
            && self
                .app_pattern
                .as_deref()
                .is_some_and(|app| !app.is_empty())
            && self.remote_ip.is_none()
            && self.remote_ip_set.is_empty()
            && self.remote_ip_set_v6.is_empty()
            && self.remote_port.is_none()
            && self.remote_subnet.is_none()
            && self.remote_subnet_v6.is_none()
            && self.remote_subnet_set.is_empty()
            && self.ip_protocol.is_none()
            && match self.action {
                WfpAction::Permit => self.local_interface_luid.is_some_and(|luid| luid != 0),
                WfpAction::Block => self.local_interface_luid.is_none(),
            }
    }

    /// Who this filter applies to.
    #[must_use]
    pub fn principal(&self) -> WfpPrincipal<'_> {
        WfpPrincipal::of(self.user_sid.as_deref())
    }

    /// The connect half of each filter, moved onto the forwarding layers. The
    /// layers below it repeat a destination per protocol, which the forwarding
    /// path cannot tell apart; a port or user condition does not exist there.
    #[must_use]
    pub fn onto_forwarding_path(mut specs: Vec<Self>) -> Vec<Self> {
        specs.retain(|spec| spec.layer.supports_ale_scoping());
        for spec in &mut specs {
            spec.layer = if spec.layer.is_v6() {
                WfpLayerKey::IpForwardV6
            } else {
                WfpLayerKey::IpForwardV4
            };
            spec.user_sid = None;
            spec.ip_protocol = None;
            spec.remote_port = None;
        }
        let mut seen = std::collections::HashSet::new();
        specs.retain(|spec| seen.insert(spec.id));
        specs
    }

    /// Whether any destination condition is present, in either family.
    pub fn names_a_destination(&self) -> bool {
        self.remote_ip.is_some()
            || !self.remote_ip_set.is_empty()
            || !self.remote_ip_set_v6.is_empty()
            || self.remote_subnet.is_some()
            || self.remote_subnet_v6.is_some()
            || !self.remote_subnet_set.is_empty()
    }

    /// Whether leaving this filter out lets through traffic it exists to stop:
    /// any block but one scoped to an application alone, which covers no
    /// destination when its executable is absent.
    pub fn guards_traffic(&self) -> bool {
        self.action == WfpAction::Block
            && (self.app_pattern.is_none() || self.names_a_destination())
    }

    /// Whether this filter's v4 destination conditions cover `ip` — the
    /// single-address form or the packed set.
    pub fn covers_v4(&self, ip: Ipv4Addr) -> bool {
        self.remote_ip == Some(ip)
            || self.remote_ip_set.contains(&ip)
            || set_has(&self.remote_subnet_set, IpAddr::V4(ip))
    }

    /// Whether this filter's v6 destination conditions cover `ip` — the packed
    /// set or a `/128` subnet condition, the two spellings of one host.
    pub fn covers_v6(&self, ip: Ipv6Addr) -> bool {
        self.remote_ip_set_v6.contains(&ip)
            || self.remote_subnet_v6 == Some((ip, 128))
            || set_has(&self.remote_subnet_set, IpAddr::V6(ip))
    }

    pub fn validate_layer_conditions(&self) -> Result<(), &'static str> {
        if self.ip_protocol.is_some() && !self.layer.supports_ip_protocol() {
            return Err("FWPM_CONDITION_IP_PROTOCOL is not available at the IPPACKET layers");
        }
        if self.remote_ip.is_some() && !self.remote_ip_set.is_empty() {
            return Err("remote_ip and remote_ip_set are mutually exclusive");
        }
        if !self.remote_ip_set_v6.is_empty() {
            if self.remote_subnet_v6.is_some() {
                return Err("remote_ip_set_v6 and remote_subnet_v6 are mutually exclusive");
            }
            if !self.layer.is_v6() {
                return Err("an IPv6 address condition needs an IPv6 layer");
            }
        }
        if !self.remote_subnet_set.is_empty() {
            if self.remote_subnet.is_some() || self.remote_subnet_v6.is_some() {
                return Err("remote_subnet_set and a single remote subnet are mutually exclusive");
            }
            if self.remote_subnet_set.len() > MAX_REMOTE_SUBNETS {
                return Err("remote_subnet_set is over the per-filter cap");
            }
            let v6 = self.layer.is_v6();
            if self
                .remote_subnet_set
                .iter()
                .any(|(net, len)| net.is_ipv6() != v6 || *len > if v6 { 128 } else { 32 })
            {
                return Err("remote_subnet_set holds a subnet of the wrong family or length");
            }
        }
        if self.layer.is_forwarding() && self.remote_port.is_some() {
            return Err("the forwarding layers take no port condition");
        }
        if !self.layer.supports_ale_scoping() {
            if self.user_sid.is_some() {
                return Err("FWPM_CONDITION_ALE_USER_ID is only available at the ALE layers");
            }
            if self.app_pattern.is_some() {
                return Err("FWPM_CONDITION_ALE_APP_ID is only available at the ALE layers");
            }
        }
        Ok(())
    }
}

/// Maximum number of filters inspected by the diagnostic app-guard readback.
pub const MAX_APP_GUARD_READBACK_FILTERS: usize = 256;

/// Require a distinct permit and block for both ALE families for every app
/// and principal. A partial set cannot confirm an app guard.
pub fn app_guard_pairs_complete(specs: &[WfpFilterSpec]) -> bool {
    let mut ids = std::collections::HashSet::new();
    let mut pairs = std::collections::HashMap::<(&str, &str), u8>::new();
    for spec in specs {
        if !spec.is_app_guard_candidate() || !ids.insert(spec.id.raw) {
            return false;
        }
        let (Some(sid), Some(app)) = (spec.user_sid.as_deref(), spec.app_pattern.as_deref()) else {
            return false;
        };
        let bit = match (spec.layer, spec.action) {
            (WfpLayerKey::AleAuthConnectV4, WfpAction::Permit) => 1,
            (WfpLayerKey::AleAuthConnectV4, WfpAction::Block) => 2,
            (WfpLayerKey::AleAuthConnectV6, WfpAction::Permit) => 4,
            (WfpLayerKey::AleAuthConnectV6, WfpAction::Block) => 8,
            _ => return false,
        };
        let found = pairs.entry((sid, app)).or_default();
        if *found & bit != 0 {
            return false;
        }
        *found |= bit;
    }
    !pairs.is_empty() && pairs.values().all(|bits| *bits == 15)
}

/// A WFP filter as returned by enumeration (existing filter in the system).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WfpFilterRecord {
    pub id: WfpFilterId,
    pub layer: WfpLayerKey,
    pub action: WfpAction,
    /// The native row had the expected filter header and every condition was
    /// represented by this address-oriented projection. Missing, unsupported,
    /// or lossy conditions make this false even when the row is still useful
    /// for cleanup. It does not attest to packet classification.
    #[serde(default)]
    pub address_projection_complete: bool,
    pub remote_ip: Option<Ipv4Addr>,
    /// The packed remote-address set (multiple OR'd
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` conditions). Mirrors
    /// `WfpFilterSpec::remote_ip_set`; the enumeration path recovers every
    /// exact-host condition, so live records carry the whole set back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_set: Vec<Ipv4Addr>,
    /// The packed remote IPv6 host set. Mirrors
    /// `WfpFilterSpec::remote_ip_set_v6`; enumeration recovers every `/128`
    /// condition, so a live record carries the whole set back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_set_v6: Vec<Ipv6Addr>,
    pub remote_port: Option<u16>,
    pub weight: u64,
    /// `FWPM_CONDITION_ALE_USER_ID` value when the
    /// filter was added with a per-user condition. Production
    /// enumeration reads this from the live WFP filter; the mock
    /// `MockWindowsApi` carries through whatever `WfpFilterSpec.user_sid`
    /// the caller passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// `FWPM_CONDITION_ALE_APP_ID` source path the
    /// filter was added with. Mirrors `WfpFilterSpec::app_pattern`.
    /// Production enumeration cannot reverse the NT-format byte blob
    /// back to a user-facing path; live WFP records carry `None` and
    /// the apply layer cross-references against persisted state. Mock
    /// enumeration round-trips through `WfpFilterSpec::app_pattern`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_pattern: Option<String>,
    /// `FWPM_CONDITION_IP_LOCAL_INTERFACE`
    /// LUID the filter was added with. Mirrors
    /// `WfpFilterSpec::local_interface_luid`. Unlike `app_pattern` /
    /// `user_sid`, the LUID is a plain `FWP_UINT64` the enumeration path
    /// *can* recover, so live WFP records carry it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_luid: Option<u64>,
    /// The remote IPv4
    /// subnet `(network, prefix_len)` the filter was added with. Mirrors
    /// `WfpFilterSpec::remote_subnet`. The enumeration path *can* recover
    /// it from the `FWP_V4_ADDR_AND_MASK` condition value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_subnet: Option<(Ipv4Addr, u8)>,
    /// IPv6 catch-all kill-switch — the remote IPv6 subnet `(network,
    /// prefix_len)` the filter was added with. Mirrors
    /// `WfpFilterSpec::remote_subnet_v6`. The enumeration path recovers it
    /// from the `FWP_V6_ADDR_AND_MASK` condition value, so rollback re-adds the
    /// IPv6 exemption permits with their subnet condition intact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_subnet_v6: Option<(Ipv6Addr, u8)>,
    /// Mirrors `WfpFilterSpec::remote_subnet_set`; enumeration recovers every
    /// subnet condition beyond the first, so rollback re-adds the whole set
    /// rather than a filter that matches more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_subnet_set: Vec<(IpAddr, u8)>,
    /// Multi-protocol kill-switch: `FWPM_CONDITION_IP_PROTOCOL`
    /// (`FWP_UINT8`) value the filter was added with. The enumeration path
    /// recovers it, so rollback re-adds packet-layer kill-switch filters with
    /// their protocol narrowing intact. Mirrors `WfpFilterSpec::ip_protocol`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_protocol: Option<u8>,
}

impl WfpFilterRecord {
    /// Whether this record's v4 destination conditions cover `ip` — the
    /// single-address form or the packed set. Twin of
    /// [`WfpFilterSpec::covers_v4`].
    pub fn covers_v4(&self, ip: Ipv4Addr) -> bool {
        self.remote_ip == Some(ip)
            || self.remote_ip_set.contains(&ip)
            || set_has(&self.remote_subnet_set, IpAddr::V4(ip))
    }

    /// Twin of [`WfpFilterSpec::covers_v6`].
    pub fn covers_v6(&self, ip: Ipv6Addr) -> bool {
        self.remote_ip_set_v6.contains(&ip)
            || self.remote_subnet_v6 == Some((ip, 128))
            || set_has(&self.remote_subnet_set, IpAddr::V6(ip))
    }
}

// ── Apply action plan ─────────────────────────────────────────────────────────

/// Concrete actions to execute in one apply transaction.
///
/// Computed by `compute_action_plan(snapshot, candidate_profile)`.
/// The types here are intentionally platform-level — no
/// `CanonicalProfile` or domain types, just concrete route/filter mutations.
#[derive(Clone, Debug, Default)]
pub struct ApplyActionPlan {
    pub routing_actions: Vec<RoutingAction>,
    pub wfp_actions: Vec<WfpFilterAction>,
}

impl ApplyActionPlan {
    pub fn is_empty(&self) -> bool {
        self.routing_actions.is_empty() && self.wfp_actions.is_empty()
    }
}

/// A single routing table mutation.
#[derive(Clone, Debug)]
pub enum RoutingAction {
    AddRoute(RouteEntry),
    DeleteRoute(RouteEntry),
    UpdateRoute { old: RouteEntry, new: RouteEntry },
}

/// A single WFP filter mutation.
#[derive(Clone, Debug)]
pub enum WfpFilterAction {
    AddFilter(WfpFilterSpec),
    DeleteFilter(WfpFilterId),
}

#[cfg(test)]
mod service_account_tests {
    use super::*;

    #[test]
    fn machine_accounts_are_told_from_people() {
        for sid in ["S-1-5-18", "s-1-5-19", "S-1-5-20", "S-1-5-80-123-456"] {
            assert!(is_service_account_sid(sid), "{sid}");
        }
        for sid in ["S-1-5-21-1-2-3-1001", "S-1-12-1-5", "", "unix:uid:0"] {
            assert!(!is_service_account_sid(sid), "{sid}");
        }
    }

    #[test]
    fn local_domain_and_cloud_accounts_are_people() {
        for sid in ["S-1-5-21-1-2-3-1001", "S-1-12-1-1-2-3-4"] {
            assert!(is_user_account_sid(sid), "{sid}");
        }
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-80-1",
            "S-1-5-6",
            "",
            "S-1-12-",
        ] {
            assert!(!is_user_account_sid(sid), "{sid}");
        }
    }
}

#[cfg(test)]
mod subnet_set_tests {
    use super::*;

    fn permit(layer: WfpLayerKey, set: Vec<(IpAddr, u8)>) -> WfpFilterSpec {
        WfpFilterSpec {
            layer,
            action: WfpAction::Permit,
            remote_ip: None,
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: 1,
            id: WfpFilterId { raw: 1 },
            user_sid: None,
            app_pattern: None,
            local_interface_luid: Some(7),
            remote_subnet: None,
            remote_subnet_v6: None,
            remote_subnet_set: set,
            ip_protocol: None,
        }
    }

    fn v4(a: u8, b: u8, len: u8) -> (IpAddr, u8) {
        (IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)), len)
    }

    #[test]
    fn a_subnet_set_covers_its_members_and_nothing_else() {
        let f = permit(
            WfpLayerKey::AleAuthConnectV4,
            vec![v4(10, 1, 16), v4(172, 16, 12)],
        );
        assert!(f.names_a_destination());
        assert!(f.covers_v4(Ipv4Addr::new(10, 1, 200, 3)));
        assert!(f.covers_v4(Ipv4Addr::new(172, 31, 0, 1)));
        assert!(!f.covers_v4(Ipv4Addr::new(10, 2, 0, 1)));
        assert!(!f.covers_v4(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(!f.covers_v6(Ipv6Addr::LOCALHOST), "another family");
        assert!(f.validate_layer_conditions().is_ok());
    }

    #[test]
    fn a_subnet_set_is_refused_when_it_cannot_be_what_it_says() {
        let mut both = permit(WfpLayerKey::AleAuthConnectV4, vec![v4(10, 1, 16)]);
        both.remote_subnet = Some((Ipv4Addr::new(10, 9, 0, 0), 16));
        assert!(both.validate_layer_conditions().is_err(), "single and set");

        let wrong_family = permit(WfpLayerKey::AleAuthConnectV6, vec![v4(10, 1, 16)]);
        assert!(wrong_family.validate_layer_conditions().is_err());

        let too_long = permit(WfpLayerKey::AleAuthConnectV4, vec![v4(10, 1, 33)]);
        assert!(too_long.validate_layer_conditions().is_err());

        let many: Vec<_> = (0..=MAX_REMOTE_SUBNETS)
            .map(|n| {
                (
                    IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + ((n as u32) << 8))),
                    24,
                )
            })
            .collect();
        let over = permit(WfpLayerKey::AleAuthConnectV4, many);
        assert!(over.validate_layer_conditions().is_err(), "past the bound");
    }
}
